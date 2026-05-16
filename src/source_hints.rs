use std::collections::HashMap;
use std::process::Command;
use regex::Regex;
use std::path::Path;

pub fn get_source_hints(binary_path: &str) -> HashMap<String, Vec<String>> {
    let mut hints = HashMap::new();
    let mut source_files = Vec::new();
    
    // 1. Try to find source filename from symbols
    let output = Command::new("readelf")
        .args(["-s", binary_path])
        .output();
        
    if let Ok(res) = output {
        let stdout = String::from_utf8_lossy(&res.stdout);
        for line in stdout.lines() {
            if line.contains("FILE") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 8 {
                    let f = parts[7].to_string();
                    if f.ends_with(".c") || f.ends_with(".cpp") {
                        source_files.push(f);
                    }
                }
            }
        }
    }
    
    // 2. Fallback: check files in current directory with similar names
    if source_files.is_empty() {
        let base = Path::new(binary_path).file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let variants = vec![format!("{}.c", base), format!("{}.cpp", base), base.to_string()];
        for v in variants {
            if Path::new(&v).exists() {
                source_files.push(v);
            }
        }
    }

    let fn_re = Regex::new(r"(?s)([a-zA-Z0-9_]+)\s*\([^)]*\)\s*\{([^}]*)\}").unwrap();
    let var_decl_re = Regex::new(r"(?:int|char|long|float|double|uint[0-9]+_t|size_t)\s+([a-zA-Z0-9_]+)").unwrap();

    for source_file in source_files {
        if let Ok(content) = std::fs::read_to_string(&source_file) {
            for cap in fn_re.captures_iter(&content) {
                let fn_name = cap[1].to_string();
                let body = &cap[2];
                let mut vars = Vec::new();
                for v_cap in var_decl_re.captures_iter(body) {
                    let v_name = v_cap[1].to_string();
                    if !["if", "while", "for", "switch", "return"].contains(&v_name.as_str()) && !vars.contains(&v_name) {
                        vars.push(v_name);
                    }
                }
                hints.entry(fn_name).or_insert(vars);
            }
        }
    }
    hints
}
