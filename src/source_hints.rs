use std::collections::HashMap;
use std::process::Command;
use regex::Regex;
use std::path::Path;
use crate::makefile::get_sources_from_makefile;

pub fn get_function_file_mapping(binary_path: &str) -> HashMap<String, String> {
    let mut mapping = HashMap::new();
    
    // 1. Try DWARF info (most reliable)
    let output = Command::new("readelf")
        .args(["--debug-dump=info", binary_path])
        .output();
        
    if let Ok(res) = output {
        let stdout = String::from_utf8_lossy(&res.stdout);
        let mut current_file = String::new();
        let name_re = Regex::new(r"DW_AT_name\s*:\s*(?:\(.*\):\s*)?([a-zA-Z0-9_\.\-/]+)").unwrap();
        
        let chunks: Vec<&str> = stdout.split("DW_TAG_").collect();
        for chunk in chunks {
            if chunk.starts_with("compile_unit") {
                if let Some(m) = name_re.captures(chunk) {
                    let full_path = m[1].to_string();
                    current_file = Path::new(&full_path).file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&full_path)
                        .to_string();
                }
            } else if chunk.starts_with("subprogram") {
                if let Some(m) = name_re.captures(chunk) {
                    let fn_name = m[1].to_string();
                    if !current_file.is_empty() && !fn_name.is_empty() {
                        mapping.insert(fn_name, current_file.clone());
                    }
                }
            }
        }
    }
    
    // 2. Fallback to symbol table order if DWARF failed
    if mapping.is_empty() {
        let output = Command::new("readelf")
            .args(["-W", "-s", binary_path])
            .output();
            
        if let Ok(res) = output {
            let stdout = String::from_utf8_lossy(&res.stdout);
            let mut last_valid_c_file = "unknown.c".to_string();
            let mut last_file = "unknown.c".to_string();
            
            // Common compiler/runtime internal files to ignore
            let internal_files = ["crtbegin", "crtend", "crtstuff", "init", "fini", "interpose", "dl-", "elf-", "glibc-"];

            for line in stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 8 { continue; }
                
                if parts[3] == "FILE" {
                    let fname = parts[7].to_string();
                    last_file = fname.clone();
                    
                    // If it's a real source file and NOT an internal compiler file
                    if (fname.ends_with(".c") || fname.ends_with(".cpp") || fname.ends_with(".h")) && 
                       !internal_files.iter().any(|&internal| fname.contains(internal)) {
                        last_valid_c_file = fname;
                    }
                } else if parts[3] == "FUNC" {
                    let name = parts[7].split('@').next().unwrap_or("");
                    if !name.is_empty() && !["_start", "frame_dummy", "register_tm_clones", "deregister_tm_clones", "__do_global_dtors_aux"].contains(&name) {
                        let bind = parts[4];
                        if bind == "GLOBAL" || bind == "WEAK" {
                            // Global functions often appear at the end, so assign them to the last seen VALID source file
                            mapping.entry(name.to_string()).or_insert(last_valid_c_file.clone());
                        } else {
                            mapping.entry(name.to_string()).or_insert(last_file.clone());
                        }
                    }
                }
            }
        }
    }
    mapping
}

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
                        if !source_files.contains(&f) {
                            source_files.push(f);
                        }
                    }
                }
            }
        }
    }
    
    // 2. Try to find sources in Makefile
    let makefile_sources = get_sources_from_makefile(binary_path);
    for f in makefile_sources {
        if !source_files.contains(&f) {
            source_files.push(f);
        }
    }
    
    // 3. Fallback: check files in current directory with similar names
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
    let full_decl_re = Regex::new(r"(?m)^(?:[ \t]*(?:int|char|long|float|double|uint[0-9]+_t|size_t))\s+([^;]+);").unwrap();

    for source_file in source_files {
        if let Ok(content) = std::fs::read_to_string(&source_file) {
            for cap in fn_re.captures_iter(&content) {
                let fn_name = cap[1].to_string();
                let body = &cap[2];
                let mut vars = Vec::new();
                
                for d_cap in full_decl_re.captures_iter(body) {
                    let decl_list = &d_cap[1];
                    for v_part in decl_list.split(',') {
                        let v_name = v_part.trim().split(|c: char| !c.is_alphanumeric() && c != '_').next().unwrap_or("").to_string();
                        if !v_name.is_empty() && !["if", "while", "for", "switch", "return"].contains(&v_name.as_str()) && !vars.contains(&v_name) {
                            vars.push(v_name);
                        }
                    }
                }
                hints.entry(fn_name).or_insert(vars);
            }
        }
    }
    hints
}
