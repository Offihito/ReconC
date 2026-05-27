use std::collections::HashMap;
use std::fs;
use std::path::Path;
use regex::Regex;

pub fn get_sources_from_makefile(target_binary: &str) -> Vec<String> {
    let mut sources = Vec::new();
    let makefile_paths = ["Makefile", "makefile"];
    
    let mut makefile_content = String::new();
    let mut found = false;
    
    for path in makefile_paths {
        if let Ok(content) = fs::read_to_string(path) {
            makefile_content = content;
            found = true;
            break;
        }
    }
    
    if !found {
        return sources;
    }

    let binary_name = Path::new(target_binary)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(target_binary);

    let mut variables: HashMap<String, String> = HashMap::new();
    let var_re = Regex::new(r"^([a-zA-Z0-9_-]+)\s*([?:]?\+?=)\s*(.*)$").unwrap();
    let rule_re = Regex::new(r"^([a-zA-Z0-9_\./-]+)\s*:(.*)$").unwrap();

    for line in makefile_content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some(caps) = var_re.captures(line) {
            let name = caps[1].to_string();
            let op = &caps[2];
            let value = caps[3].to_string();
            
            if op.contains('+') {
                let old = variables.get(&name).cloned().unwrap_or_default();
                variables.insert(name, format!("{} {}", old, value).trim().to_string());
            } else {
                variables.insert(name, value);
            }
            continue;
        }

        if let Some(caps) = rule_re.captures(line) {
            let target = caps[1].trim();
            if target == binary_name || target == target_binary {
                let deps = caps[2].trim();
                for dep in deps.split_whitespace() {
                    let resolved = resolve_variables(dep, &variables);
                    for r in resolved.split_whitespace() {
                        if r.ends_with(".c") || r.ends_with(".cpp") || r.ends_with(".h") {
                            if !sources.contains(&r.to_string()) {
                                sources.push(r.to_string());
                            }
                        } else if r.ends_with(".o") {
                            // Try to find if this .o has its own rule or just guess the .c
                            let c_file = r.replace(".o", ".c");
                            if !sources.contains(&c_file) {
                                sources.push(c_file);
                            }
                        }
                    }
                }
            }
        }
    }

    // Secondary pass: look for compilation commands if no direct rules found
    // e.g. gcc -o binary_name src1.c src2.c
    if sources.is_empty() {
        let gcc_re = Regex::new(&format!(r"gcc.*-o\s+{}\s+(.*)", regex::escape(binary_name))).unwrap();
        for line in makefile_content.lines() {
            if let Some(caps) = gcc_re.captures(line) {
                let files = caps[1].trim();
                for file in files.split_whitespace() {
                    if file.ends_with(".c") || file.ends_with(".cpp") {
                        let resolved = resolve_variables(file, &variables);
                        if !sources.contains(&resolved) {
                            sources.push(resolved);
                        }
                    }
                }
            }
        }
    }

    sources
}

fn resolve_variables(input: &str, variables: &HashMap<String, String>) -> String {
    let mut result = input.to_string();
    let var_usage_re = Regex::new(r"\$\(([a-zA-Z0-9_-]+)\)").unwrap();
    
    for _ in 0..5 { // Limit recursions
        let current = result.clone();
        if let Some(caps) = var_usage_re.captures(&current) {
            let var_name = &caps[1];
            if let Some(val) = variables.get(var_name) {
                result = result.replace(&format!("$({})", var_name), val);
            } else {
                break;
            }
        } else {
            break;
        }
        if result == current { break; }
    }
    result
}
