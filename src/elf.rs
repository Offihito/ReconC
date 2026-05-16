use std::collections::HashMap;
use std::process::Command;
use regex::Regex;

pub fn get_rodata_bytes(binary_path: &str) -> HashMap<u64, u8> {
    let mut rodata_bytes = HashMap::new();
    
    let output = Command::new("objdump")
        .args(["-s", "-j", ".rodata", binary_path])
        .output();

    if let Ok(res) = output {
        let stdout = String::from_utf8_lossy(&res.stdout);
        
        for line in stdout.lines() {
            if line.len() < 10 { continue; }
            let parts: Vec<&str> = line.split("  ").collect();
            if parts.is_empty() { continue; }
            let hex_part = parts[0];
            let chunks: Vec<&str> = hex_part.split_whitespace().collect();
            if chunks.is_empty() { continue; }
            
            if let Ok(base) = u64::from_str_radix(chunks[0], 16) {
                let mut offset = 0u64;
                for chunk in chunks.iter().skip(1) {
                    let mut i = 0;
                    while i + 1 < chunk.len() {
                        if let Ok(byte) = u8::from_str_radix(&chunk[i..i+2], 16) {
                            rodata_bytes.insert(base + offset, byte);
                        }
                        offset += 1;
                        i += 2;
                    }
                }
            }
        }
    }
    rodata_bytes
}

pub fn get_string_map(binary_path: &str) -> HashMap<String, String> {
    let mut string_map = HashMap::new();
    let rodata_bytes = get_rodata_bytes(binary_path);
        let mut sorted_addrs: Vec<u64> = rodata_bytes.keys().cloned().collect();
        sorted_addrs.sort();
        
        let mut current_string_bytes = Vec::new();
        let mut current_string_start = 0;
        
        for &addr in &sorted_addrs {
            let byte = rodata_bytes[&addr];
            if current_string_bytes.is_empty() {
                current_string_start = addr;
            }
            if byte == 0 {
                if current_string_bytes.len() >= 2 {
                    if let Ok(s) = String::from_utf8(current_string_bytes.clone()) {
                        // Keep UTF-8 valid characters, just escape control chars
                        let mut final_str = String::new();
                        for c in s.chars() {
                            match c {
                                '\n' => final_str.push_str("\\n"),
                                '\r' => final_str.push_str("\\r"),
                                '\t' => final_str.push_str("\\t"),
                                '"' => final_str.push_str("\\\""),
                                _ if c.is_control() => (),
                                _ => final_str.push(c),
                            }
                        }
                        string_map.insert(format!("{:x}", current_string_start), format!("\"{}\"", final_str));
                    }
                }
                current_string_bytes.clear();
            } else {
                current_string_bytes.push(byte);
        }
    }
    string_map
}

pub fn get_symbol_map(binary_path: &str) -> HashMap<String, HashMap<String, String>> {
    let mut full_map = HashMap::new();
    let output = Command::new("readelf")
        .args(["--debug-dump=info", binary_path])
        .output();

    if let Ok(res) = output {
        let stdout = String::from_utf8_lossy(&res.stdout);
        let name_re = Regex::new(r"DW_AT_name\s*:\s*(?:\(.*\):\s*)?([a-zA-Z0-9_]+)").unwrap();
        let loc_re = Regex::new(r"fbreg\s*[:\s]\s*(-?\d+)").unwrap();

        let subprogram_chunks: Vec<&str> = stdout.split("DW_TAG_subprogram").collect();
        for chunk in subprogram_chunks.iter().skip(1) {
            let func_name = name_re.captures(chunk)
                .map(|m| m[1].to_string())
                .unwrap_or_else(|| "unknown".to_string());

            let mut symbol_map = HashMap::new();
            let var_chunks: Vec<&str> = chunk.split("DW_TAG_").collect();
            for var_chunk in var_chunks.iter().skip(1) {
                if !var_chunk.starts_with("variable") && !var_chunk.starts_with("formal_parameter") {
                    continue;
                }
                
                let name_match = name_re.captures(var_chunk);
                let loc_match = loc_re.captures(var_chunk);

                if let (Some(name_m), Some(loc_m)) = (name_match, loc_match) {
                    let name = name_m[1].trim().to_string();
                    if ["int", "char", "long", "float", "double", "res", "void", "size_t"].contains(&name.as_str()) {
                        continue;
                    }
                    let offset: i32 = loc_m[1].parse().unwrap_or(0);
                    symbol_map.insert(format!("{:x}", offset.abs()), name.clone());
                    symbol_map.insert(format!("{:x}", (offset + 16).abs()), name);
                }
            }
            full_map.insert(func_name, symbol_map);
        }
    }
    full_map
}

pub fn get_globals(binary_path: &str) -> HashMap<String, Vec<String>> {
    let mut file_globals: HashMap<String, Vec<String>> = HashMap::new();
    let mut current_file = "unknown.c".to_string();
    let internal_files = ["crtbegin", "crtend", "crtstuff", "init", "fini", "interpose", "dl-", "elf-", "glibc-"];

    // Read .data section for initial values
    let mut data_bytes: HashMap<u64, Vec<u8>> = HashMap::new();
    let data_output = Command::new("objdump")
        .args(["-s", "-j", ".data", binary_path])
        .output();
    if let Ok(res) = data_output {
        let stdout = String::from_utf8_lossy(&res.stdout);
        let hex_line_re = Regex::new(r"^\s*([0-9a-f]+)\s+([0-9a-f ]{8})\s+([0-9a-f ]{8})\s+([0-9a-f ]{8})\s+([0-9a-f ]{8})").unwrap();
        for line in stdout.lines() {
            if let Some(cap) = hex_line_re.captures(line) {
                let base = u64::from_str_radix(cap[1].trim(), 16).unwrap_or(0);
                let hex_str = format!("{}{}{}{}", &cap[2], &cap[3], &cap[4], &cap[5]).replace(' ', "");
                let mut offset = 0u64;
                let mut i = 0;
                while i + 1 < hex_str.len() {
                    if let Ok(byte) = u8::from_str_radix(&hex_str[i..i+2], 16) {
                        data_bytes.entry(base + offset).or_insert_with(Vec::new).push(byte);
                    }
                    offset += 1;
                    i += 2;
                }
            }
        }
    }

    let output = Command::new("readelf")
        .args(["-W", "-s", binary_path])
        .output();

    if let Ok(res) = output {
        let stdout = String::from_utf8_lossy(&res.stdout);
        let mut last_valid_c_file = "unknown.c".to_string();

        for line in stdout.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 8 { continue; }
            
            if parts[3] == "FILE" {
                let fname = parts[7].to_string();
                current_file = fname.clone();
                if (fname.ends_with(".c") || fname.ends_with(".cpp")) && 
                   !internal_files.iter().any(|&internal| fname.contains(internal)) {
                    last_valid_c_file = fname;
                }
                continue;
            }

            if parts[3] != "OBJECT" { continue; }
            if parts[4] == "HIDDEN" { continue; }
            // GLOBAL or LOCAL is fine
            
            let name = parts[7].split('@').next().unwrap_or("");
            let size_str = parts[2];
            let addr_str = parts[1];

            if name.starts_with('_') || name.is_empty() { continue; }
            if ["stdin", "stdout", "stderr", "completed"].contains(&name) { continue; }

            let size = match size_str.parse::<u64>() {
                Ok(s) if s > 0 => s,
                _ => continue,
            };
            let addr = u64::from_str_radix(addr_str, 16).unwrap_or(0);

            let decl = if size == 4 {
                let mut init_val = 0i32;
                for byte_off in 0..4u64 {
                    if let Some(bytes) = data_bytes.get(&(addr + byte_off)) {
                        if let Some(&b) = bytes.first() {
                            init_val |= (b as i32) << (byte_off * 8);
                        }
                    }
                }
                format!("int {} = {};", name, init_val)
            } else {
                format!("char {}[{}] = \"\";", name, size)
            };

            let bind = parts[4];
            let file_to_assign = if bind == "GLOBAL" { last_valid_c_file.clone() } else { current_file.clone() };
            file_globals.entry(file_to_assign).or_default().push(decl);
        }
    }
    file_globals
}

pub fn get_functions(lines: &[String]) -> Vec<String> {
    let mut funcs = Vec::new();
    let re = Regex::new(r"^[0-9a-f]+ <(.*?)>:$").unwrap();
    for line in lines {
        if let Some(cap) = re.captures(line) {
            let full_name = &cap[1];
            if full_name.contains('@') { continue; }
            if !["_start", "deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux", "frame_dummy", "_fini", "_init"].contains(&full_name) {
                funcs.push(full_name.to_string());
            }
        }
    }
    funcs
}
