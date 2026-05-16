use std::collections::{HashMap, HashSet};
use std::process::Command;
use regex::Regex;
use crate::elf::*;
use crate::source_hints::*;

fn resolve(val: &str, registers: &HashMap<String, String>) -> String {
    let val = val.trim();
    if let Some(mapped) = registers.get(val) {
        return resolve(mapped, registers);
    }
    if val.starts_with("0x") {
        if let Ok(v) = u64::from_str_radix(&val[2..], 16) {
            if v == 0 { return "0".to_string(); }
            if v < 1000 { return v.to_string(); }
        }
    }
    val.to_string()
}

pub fn decompile_function(
    fname: &str,
    lines: &[String],
    symbol_map: &HashMap<String, String>,
    string_map: &HashMap<String, String>,
    hints: &HashMap<String, Vec<String>>,
    custom_args_map: &HashMap<String, usize>,
) -> Vec<String> {
    let mut in_func = false;
    let mut func_lines = Vec::new();
    for line in lines {
        if line.contains(&format!("<{}>:", fname)) { in_func = true; continue; }
        if in_func {
            if line.is_empty() { break; }
            func_lines.push(line.clone());
        }
    }

    let addr_re = Regex::new(r"^\s*([0-9a-f]+):").unwrap();
    let jump_re = Regex::new(r"(j[a-z]+)\s+([0-9a-f]+)").unwrap();
    let whitespace_re = Regex::new(r"\s+").unwrap();
    
    let mut jump_info: HashMap<String, Vec<String>> = HashMap::new();
    let jcc_map: HashMap<&str, &str> = [
        ("e", "=="), ("ne", "!="), ("l", "<"), ("le", "<="), ("g", ">"), ("ge", ">="),
        ("b", "<"), ("be", "<="), ("a", ">"), ("ae", ">="), ("z", "=="), ("nz", "!="),
    ].iter().cloned().collect();
    
    let inv_jcc_map: HashMap<&str, &str> = [
        ("e", "!="), ("ne", "=="), ("l", ">="), ("le", ">"), ("g", "<="), ("ge", "<"),
        ("b", ">="), ("be", ">"), ("a", "<="), ("ae", "<"), ("z", "!="), ("nz", "=="),
    ].iter().cloned().collect();

    // Simplified Control Flow recovery (Pass 1: CFG Edges)
    for (idx, line) in func_lines.iter().enumerate() {
        if let Some(addr_cap) = addr_re.captures(line) {
            let addr = addr_cap[1].trim_start_matches('0');
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() >= 3 {
                let instr = parts[2].trim();
                if let Some(m) = jump_re.captures(instr) {
                    let op = &m[1];
                    let target = m[2].trim_start_matches('0').to_string();
                    let addr_val = u64::from_str_radix(addr, 16).unwrap_or(0);
                    let target_val = u64::from_str_radix(&target, 16).unwrap_or(0);
                    
                    if op != "jmp" {
                        if target_val < addr_val { // Loop
                            let mut cond = "/* condition */".to_string();
                            for i in 1..=4 {
                                if idx >= i {
                                    let prev = &func_lines[idx-i];
                                    if prev.contains("cmp") || prev.contains("test") {
                                        cond = format!("cmp_at:{}|{}", idx-i, op);
                                        break;
                                    }
                                }
                            }
                            jump_info.entry(target.clone()).or_default().push(format!("loop_header:{}", cond));
                            jump_info.entry(addr.to_string()).or_default().push("loop_end".to_string());
                        } else { // Forward conditional
                            jump_info.entry(target.clone()).or_default().push("if_false".to_string());
                        }
                    } else { // Unconditional jump
                        if target_val > addr_val { // Forward skip (Else / Merge)
                            if idx + 1 < func_lines.len() {
                                let ft = &func_lines[idx + 1];
                                if let Some(ft_cap) = addr_re.captures(ft) {
                                    let ft_addr = ft_cap[1].trim_start_matches('0').to_string();
                                    jump_info.entry(ft_addr).or_default().push("else_start".to_string());
                                }
                            }
                            jump_info.entry(target.clone()).or_default().push("if_merge".to_string());
                        }
                    }
                }
            }
        }
    }

    let smov_re = Regex::new(r"mov (?:DWORD PTR )?\[rbp-0x([0-9a-f]+)\],([a-z0-9| ]+|0x[0-9a-f]+)").unwrap();
    let rmov_re = Regex::new(r"mov ([a-z0-9]+),([a-z0-9]+|0x[0-9a-f]+)").unwrap();
    let gmov_re = Regex::new(r"mov ([a-z0-9]+),(?:DWORD|QWORD) PTR \[rip\+0x([0-9a-f]+)\].*# ([0-9a-f]+)(?:\s+<(.*?)>)?").unwrap();
    let lmov_re = Regex::new(r"mov ([a-z0-9]+),(?:DWORD PTR )?\[rbp-0x([0-9a-f]+)\]").unwrap();
    let arith_re = Regex::new(r"(add|sub|imul|and|or|xor) ([a-z0-9]+),([a-z0-9]+|0x[0-9a-f]+)").unwrap();
    let imul3_re = Regex::new(r"imul ([a-z0-9]+),([a-z0-9]+),(0x[0-9a-f]+|-?[0-9]+)").unwrap();
    let arith_mem_re = Regex::new(r"(add|sub|imul) (?:DWORD PTR )?\[rbp-0x([0-9a-f]+)\],([a-z0-9]+|0x[0-9a-f]+)").unwrap();
    let arith_reg_mem_re = Regex::new(r"(add|sub|imul|and|or|xor) ([a-z0-9]+),(?:DWORD|QWORD)? ?PTR \[rbp-0x([0-9a-f]+)\]").unwrap();
    let ret_re = Regex::new(r"ret").unwrap();
    let call_re = Regex::new(r"call\s+[0-9a-f]+ <(.*?)>").unwrap();
    let lea_re = Regex::new(r"lea ([a-z0-9]+),\[rip\+0x([0-9a-f]+)\].*# ([0-9a-f]+)(?:\s+<(.*?)>)?").unwrap();
    let lea_reg_re = Regex::new(r"lea ([a-z0-9]+),\[([a-z0-9]+)\+(0x[0-9a-f]+)\]").unwrap();
    let rbp_off_re = Regex::new(r"rbp-0x([0-9a-f]+)").unwrap();
    let arg_re = Regex::new(r"mov (?:DWORD PTR )?\[rbp-0x([0-9a-f]+)\],(edi|esi|edx|ecx|rdi|rsi|rdx|rcx)").unwrap();

    let mut c_code = Vec::new();
    let mut stack_vars = HashMap::new();
    let mut registers = HashMap::new();
    let mut last_cond = "/* condition */".to_string();
    let mut indent = 4;
    let mut dirty_regs = HashSet::new();
    let mut args = Vec::new();
    let mut discovered_order = Vec::new();
    let arg_mapping: HashMap<&str, &str> = [
        ("edi", "a"), ("esi", "b"), ("edx", "c"), ("ecx", "d"),
    ].iter().cloned().collect();

    let libc_args: HashMap<&str, usize> = [
        ("printf", 2), ("scanf", 2), ("__isoc23_scanf", 2), ("puts", 1), 
        ("gets", 1), ("fgets", 3), ("exit", 1), ("malloc", 1), ("free", 1),
        ("time", 1), ("srand", 1), ("rand", 0),
    ].iter().cloned().collect();

    // Instructions that are compiler internals (div/mod magic) — suppress
    let suppress_re = Regex::new(r"^(movsxd|shr|sar|cdq|cqo|nop|endbr64)").unwrap();

    for line in &func_lines {
        let addr_m = addr_re.captures(line);
        if addr_m.is_none() { continue; }
        let line_addr = addr_m.unwrap()[1].trim_start_matches('0').to_string();

        if let Some(tags) = jump_info.get(&line_addr) {
            for tt in tags {
                if tt.starts_with("loop_header") {
                    let mut cond_str = last_cond.clone();
                    if tt.contains("cmp_at:") {
                        if let Some(parts) = tt.split(':').last() {
                            let p: Vec<&str> = parts.split('|').collect();
                            if p.len() == 2 {
                                if let Ok(c_idx) = p[0].parse::<usize>() {
                                    if let Some(cmp_line) = func_lines.get(c_idx) {
                                        let cmp_parts: Vec<&str> = cmp_line.split('\t').collect();
                                        if cmp_parts.len() >= 3 {
                                            let cmp_instr_raw = cmp_parts[2].trim().replace('\n', "").replace('\r', "");
                                            let cmp_instr = whitespace_re.replace_all(&cmp_instr_raw, " ");
                                            let cmp_gen_re = Regex::new(r"cmp\s+([^,]+),\s*(.*)").unwrap();
                                            if let Some(mc) = cmp_gen_re.captures(&cmp_instr) {
                                                let left_raw = mc[1].trim();
                                                let right_raw = mc[2].trim();
                                                let left = if let Some(mo) = rbp_off_re.captures(left_raw) {
                                                    symbol_map.get(&mo[1].to_string()).cloned().unwrap_or_else(|| format!("var_{}", &mo[1]))
                                                } else {
                                                    resolve(&left_raw.replace('r', "e"), &registers)
                                                };
                                                let right = resolve(&right_raw.replace('r', "e"), &registers);
                                                let jop = p[1].replace('j', "");
                                                let mut op_sym = jcc_map.get(jop.as_str()).unwrap_or(&"/* condition */").to_string();
                                                let mut final_right = right.clone();
                                                if op_sym == "<=" {
                                                    if let Ok(n) = right.parse::<i32>() {
                                                        op_sym = "<".to_string();
                                                        final_right = (n + 1).to_string();
                                                    }
                                                }
                                                cond_str = format!("{} {} {}", left, op_sym, final_right);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    c_code.push(format!("{:indent$}while ({}) {{", "", cond_str, indent = indent));
                    indent += 4;
                } else if *tt == "loop_end" {
                    if indent > 4 {
                        indent -= 4;
                        c_code.push(format!("{:indent$}}}", "", indent = indent));
                    }
                } else if *tt == "if_false" {
                    if tags.contains(&"else_start".to_string()) {
                        indent -= 4;
                        c_code.push(format!("{:indent$}}} else {{", "", indent = indent));
                        indent += 4;
                    } else {
                        indent -= 4;
                        c_code.push(format!("{:indent$}}}", "", indent = indent));
                    }
                } else if *tt == "if_merge" {
                    indent -= 4;
                    c_code.push(format!("{:indent$}}}", "", indent = indent));
                }
            }
        }

        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 3 { continue; }
        let instr_raw = parts[2].trim().replace('\n', "").replace('\r', "");
        let instr = whitespace_re.replace_all(&instr_raw, " ").to_string();

        // Skip compiler-internal instructions
        if suppress_re.is_match(&instr) { continue; }

        if let Some(m_arg) = arg_re.captures(&instr) {
            if c_code.len() < 10 {
                let off = m_arg[1].to_string();
                let reg = &m_arg[2];
                let an = symbol_map.get(&off).cloned().unwrap_or_else(|| {
                    if !discovered_order.contains(&off) { discovered_order.push(off.clone()); }
                    arg_mapping.get(reg).map(|s| s.to_string()).unwrap_or_else(|| format!("arg_{}", reg))
                });
                args.push(format!("int {}", an));
                stack_vars.insert(off, an);
                continue;
            }
        }

        if instr.contains("cmp") {
            let p: Vec<&str> = instr.split(',').collect();
            if p.len() >= 2 {
                let left_s = p[0].replace("cmp", "");
                let left_raw = left_s.trim();
                let left = if let Some(mo) = rbp_off_re.captures(left_raw) {
                    symbol_map.get(&mo[1].to_string()).cloned().unwrap_or_else(|| format!("var_{}", &mo[1]))
                } else {
                    let lr = left_raw.replace('r', "e");
                    resolve(&lr, &registers)
                };
                let rr = p[1].replace('r', "e");
                let right = resolve(&rr, &registers);
                last_cond = format!("{} ? {}", left, right);
            }
        }

        if let Some(m_j) = jump_re.captures(&instr) {
            let op = &m_j[1];
            let target = m_j[2].trim_start_matches('0');
            let target_val = u64::from_str_radix(target, 16).unwrap_or(0);
            let addr_val = u64::from_str_radix(&line_addr, 16).unwrap_or(0);
            
            if op != "jmp" && last_cond.contains('?') && target_val > addr_val {
                let jop = op.replace('j', "");
                let op_sym = inv_jcc_map.get(jop.as_str()).unwrap_or(&"/* condition */");
                last_cond = last_cond.replace("?", op_sym);
                c_code.push(format!("{:indent$}if ({}) {{", "", last_cond, indent = indent));
                indent += 4;
            }
        }

        if let Some(m_gmov) = gmov_re.captures(&instr) {
            let reg = m_gmov[1].replace('r', "e");
            let addr = m_gmov[3].trim_start_matches('0').to_string();
            let val = m_gmov.get(4).map(|m| m.as_str().split('@').next().unwrap_or("").to_string())
                .unwrap_or_else(|| string_map.get(&addr).cloned().unwrap_or(addr));
            registers.insert(reg.clone(), val);
            dirty_regs.insert(reg);
            continue;
        }

        if let Some(m_smov) = smov_re.captures(&instr) {
            let off = m_smov[1].to_string();
            let val_raw = m_smov[2].trim();
            let val = if val_raw.starts_with("0x") {
                u64::from_str_radix(&val_raw[2..], 16).map(|v| v.to_string()).unwrap_or_else(|_| val_raw.to_string())
            } else {
                resolve(&val_raw.replace('r', "e"), &registers)
            };
            let vn = symbol_map.get(&off).cloned().unwrap_or_else(|| {
                if !discovered_order.contains(&off) { discovered_order.push(off.clone()); }
                format!("var_{}", off)
            });
            let decl = if !stack_vars.contains_key(&off) { "int " } else { "" };
            c_code.push(format!("{:indent$}{}{} = {};", "", decl, vn, val, indent = indent));
            stack_vars.insert(off, vn);
            continue;
        }

        if let Some(m_lmov) = lmov_re.captures(&instr) {
            let reg = m_lmov[1].to_string();
            let off = m_lmov[2].to_string();
            let vn = stack_vars.get(&off).cloned().unwrap_or_else(|| {
                symbol_map.get(&off).cloned().unwrap_or_else(|| format!("var_{}", off))
            });
            registers.insert(reg.clone(), vn);
            dirty_regs.insert(reg.replace('r', "e"));
            continue;
        }

        if let Some(m_lea) = lea_re.captures(&instr) {
            let reg = m_lea[1].replace('r', "e");
            let addr = m_lea[3].trim_start_matches('0').to_string();
            // Prioritize string_map over generic labels
            let val = string_map.get(&addr).cloned()
                .or_else(|| m_lea.get(4).map(|m| m.as_str().to_string()))
                .unwrap_or(addr);
            registers.insert(reg.clone(), val);
            dirty_regs.insert(reg);
            continue;
        }

        // lea eax,[rdx+0x1] => eax = rdx + 1
        if let Some(m_lea_r) = lea_reg_re.captures(&instr) {
            let dst = m_lea_r[1].replace('r', "e");
            let src = m_lea_r[2].replace('r', "e");
            let imm = resolve(&m_lea_r[3], &registers);
            let src_val = registers.get(&src).cloned().unwrap_or(src);
            registers.insert(dst.clone(), format!("{} + {}", src_val, imm));
            dirty_regs.insert(dst);
            continue;
        }

        if let Some(m_rmov) = rmov_re.captures(&instr) {
            let reg = m_rmov[1].replace('r', "e");
            let val = m_rmov[2].to_string();
            if val.starts_with("0x") {
                let off = val[2..].trim_start_matches('0').to_string();
                if let Some(s) = string_map.get(&off) {
                    registers.insert(reg.clone(), s.clone());
                } else {
                    registers.insert(reg.clone(), val);
                }
            } else {
                let val_e = val.replace('r', "e");
                registers.insert(reg.clone(), resolve(&val_e, &registers));
            }
            dirty_regs.insert(reg);
            continue;
        }

        if let Some(m_arith_mem) = arith_mem_re.captures(&instr) {
            let op = match &m_arith_mem[1] { "add" => "+", "sub" => "-", "imul" => "*", _ => "=" };
            let off = m_arith_mem[2].to_string();
            let val = resolve(&m_arith_mem[3].replace('r', "e"), &registers);
            let vn = stack_vars.get(&off).cloned().unwrap_or_else(|| format!("var_{}", off));
            c_code.push(format!("{:indent$}{} = {} {} {};", "", vn, vn, op, val, indent = indent));
            continue;
        }

        if let Some(m_imul3) = imul3_re.captures(&instr) {
            let reg = m_imul3[1].replace('r', "e");
            let imm = resolve(&m_imul3[3], &registers);
            registers.insert(reg.clone(), format!("MOD_MAGIC_{}", imm));
            dirty_regs.insert(reg);
            continue;
        }

        if let Some(m_reg_mem) = arith_reg_mem_re.captures(&instr) {
            let op = match &m_reg_mem[1] { "add" => "+", "sub" => "-", "imul" => "*", _ => "=" };
            let reg = m_reg_mem[2].replace('r', "e");
            let off = m_reg_mem[3].to_string();
            let val = stack_vars.get(&off).cloned().unwrap_or_else(|| format!("var_{}", off));
            let cur = registers.get(&reg).cloned().unwrap_or_else(|| reg.clone());
            
            let display_expr = if (op == "+" || op == "*") && !cur.contains(' ') && val.contains(' ') {
                format!("{} {} {}", val, op, cur)
            } else {
                format!("{} {} {}", cur, op, val)
            };
            registers.insert(reg.clone(), display_expr);
            dirty_regs.insert(reg);
            continue;
        }

        if let Some(m_arith) = arith_re.captures(&instr) {
            let op = match &m_arith[1] { "add" => "+", "sub" => "-", "imul" => "*", _ => "=" };
            let reg = m_arith[2].to_string();
            let val = resolve(&m_arith[3].replace('r', "e"), &registers);
            let cur = registers.get(&reg).cloned().unwrap_or_else(|| reg.clone());
            
            if op == "-" && val.starts_with("MOD_MAGIC_") {
                let imm = val.replace("MOD_MAGIC_", "");
                // Use standard decimal for modulo
                let dec_imm = if imm.starts_with("0x") {
                    u64::from_str_radix(&imm[2..], 16).unwrap_or(0).to_string()
                } else {
                    imm
                };
                registers.insert(reg.clone(), format!("{} % {}", cur, dec_imm));
            } else {
                let display_expr = if (op == "+" || op == "*") && !cur.contains(' ') && val.contains(' ') {
                    format!("{} {} {}", val, op, cur)
                } else {
                    format!("{} {} {}", cur, op, val)
                };
                registers.insert(reg.clone(), display_expr);
            }
            dirty_regs.insert(reg.replace('r', "e"));
            continue;
        }

        if let Some(m_call) = call_re.captures(&instr) {
            let callee = m_call[1].split('@').next().unwrap_or("");
            
            // Variadic or Custom Arg Counting
            let max_args = if ["printf", "fprintf", "sprintf"].contains(&callee) {
                let fmt = registers.get("edi").or(registers.get("rsi")).cloned().unwrap_or_default();
                1 + fmt.matches("%").count() - fmt.matches("%%").count()
            } else if let Some(&c) = custom_args_map.get(callee) {
                c
            } else {
                libc_args.get(callee).cloned().unwrap_or(6)
            };
            
            // Use standard x86_64 ABI argument registers
            let mut call_args: Vec<String> = Vec::new();
            let arg_regs = ["edi", "esi", "edx", "ecx", "r8", "r9"];
            for (i, &r) in arg_regs.iter().enumerate() {
                if i >= max_args { break; }
                let r_e = r.replace('r', "e");
                if dirty_regs.contains(&r_e) {
                    let mut val = registers.get(&r_e).cloned().unwrap_or_else(|| r_e);
                    val = resolve(&val, &registers);
                    // Replace 0 with NULL for pointer-expecting functions
                    if val == "0" && ["time", "fopen", "freopen"].contains(&callee) {
                        val = "NULL".to_string();
                    }
                    call_args.push(val);
                }
            }
            
            let call_expr = format!("{}({})", callee, call_args.join(", "));
            registers.insert("eax".to_string(), call_expr.clone());
            dirty_regs.insert("eax".to_string());
            
            // Statement-only functions (no meaningful return value used in C)
            let stmt_funcs = ["printf", "scanf", "__isoc23_scanf", "puts", "fgets",
                              "srand", "free", "exit", "fclose"];
            if stmt_funcs.contains(&callee) {
                c_code.push(format!("{:indent$}{};", "", call_expr, indent = indent));
            }

            // Clear argument registers after call
            for r in arg_regs {
                dirty_regs.remove(&r.replace('r', "e"));
            }
            continue;
        }

        if ret_re.is_match(&instr) {
            let rv_raw = registers.get("eax").cloned().unwrap_or_else(|| "0".to_string());
            let rv = resolve(&rv_raw, &registers);
            c_code.push(format!("{:indent$}return {};", "", rv, indent = indent));
        }
    }

    while indent > 4 {
        indent -= 4;
        c_code.push(format!("{:indent$}}}", "", indent = indent));
    }

    if let Some(hint_list) = hints.get(fname) {
        for (i, off) in discovered_order.iter().enumerate() {
            if i < hint_list.len() {
                let hint_name = &hint_list[i];
                let old_name = format!("var_{}", off);
                for line in c_code.iter_mut() {
                    *line = line.replace(&old_name, hint_name);
                }
            }
        }
    }

    let header = format!("int {}({}) {{", fname, args.join(", "));
    let mut result = vec![header];
    
    // Formatting pass: Add blank lines after declarations and before returns
    let mut formatted_c_code = Vec::new();
    let mut last_was_decl = false;
    
    for (i, line) in c_code.iter().enumerate() {
        let trimmed = line.trim();
        let is_decl = trimmed.starts_with("int ") || trimmed.starts_with("char ");
        let is_return = trimmed.starts_with("return ");
        
        if !is_decl && last_was_decl && i > 0 && !is_return {
            formatted_c_code.push("".to_string());
        }
        
        last_was_decl = is_decl;
        formatted_c_code.push(line.clone());
    }

    result.extend(formatted_c_code);
    result.push("}".to_string());
    result
}

pub fn decompile(binary_path: &str) -> String {
    if !std::path::Path::new(binary_path).exists() {
        return format!("Error: File '{}' not found.", binary_path);
    }

    let globals = get_globals(binary_path);
    let symbol_map_full = get_symbol_map(binary_path);
    let string_map = get_string_map(binary_path);
    let hints = get_source_hints(binary_path);
    
    let output = Command::new("objdump")
        .args(["-d", "-M", "intel", binary_path])
        .output();
        
    match output {
        Ok(res) => {
            if !res.status.success() {
                return format!("Error: objdump failed: {}", String::from_utf8_lossy(&res.stderr).trim());
            }
            let stdout = String::from_utf8_lossy(&res.stdout);
            let lines: Vec<String> = stdout.lines().map(|s| s.to_string()).collect();
            let funcs = get_functions(&lines);
            
            let mut final_code = Vec::new();
            let mut needs_stdio = false;
            let mut needs_stdlib = false;
            let mut needs_time = false;
            
            let stdio_funcs = ["printf", "scanf", "fgets", "fputs", "puts", "gets", 
                               "fprintf", "fscanf", "fopen", "fclose", "fread", "fwrite",
                               "getchar", "putchar", "sscanf", "sprintf"];
            let stdlib_funcs = ["rand", "srand", "malloc", "calloc", "realloc", "free",
                                "exit", "atoi", "atof", "abs", "system"];
            let time_funcs = ["time", "clock", "difftime", "mktime", "localtime", "gmtime"];

            // Normalize glibc internal names
            let func_aliases: HashMap<&str, &str> = [
                ("__isoc23_scanf", "scanf"),
                ("__isoc23_sscanf", "sscanf"),
                ("__isoc23_fscanf", "fscanf"),
                ("__isoc99_scanf", "scanf"),
                ("__isoc99_sscanf", "sscanf"),
                ("__isoc99_fscanf", "fscanf"),
                ("__printf_chk", "printf"),
                ("__fprintf_chk", "fprintf"),
            ].iter().cloned().collect();
            
            // Check which headers are needed
            for line in &lines {
                for &sf in &stdio_funcs {
                    if line.contains(&format!("<{}@plt>", sf)) || line.contains(&format!("<{}>", sf)) {
                        needs_stdio = true;
                    }
                }
                for &sf in &stdlib_funcs {
                    if line.contains(&format!("<{}@plt>", sf)) || line.contains(&format!("<{}>", sf)) {
                        needs_stdlib = true;
                    }
                }
                for &sf in &time_funcs {
                    if line.contains(&format!("<{}@plt>", sf)) || line.contains(&format!("<{}>", sf)) {
                        needs_time = true;
                    }
                }
                for (alias, _) in &func_aliases {
                    if line.contains(alias) {
                        needs_stdio = true;
                    }
                }
            }

            // Precompute custom functions max arguments
            let mut custom_args_map: HashMap<String, usize> = HashMap::new();
            let func_re = Regex::new(r"^[0-9a-f]+ <(.*?)>:$").unwrap();
            let arg_re_detect = Regex::new(r"mov\s+(?:(?:DWORD|QWORD) PTR\s*)?\[rbp-0x[0-9a-f]+\],(edi|esi|edx|ecx|r8|r9|rdi|rsi|rdx|rcx)").unwrap();
            let mut current_func = String::new();
            
            for line in &lines {
                if let Some(m) = func_re.captures(line) {
                    current_func = m[1].split('@').next().unwrap_or("").to_string();
                } else if !current_func.is_empty() {
                    if let Some(m_arg) = arg_re_detect.captures(line) {
                        let reg = m_arg[1].to_string();
                        let idx = match reg.as_str() {
                            "edi" | "rdi" => 1,
                            "esi" | "rsi" => 2,
                            "edx" | "rdx" => 3,
                            "ecx" | "rcx" => 4,
                            "r8" => 5,
                            "r9" => 6,
                            _ => 0,
                        };
                        let entry = custom_args_map.entry(current_func.clone()).or_insert(0);
                        if idx > *entry { *entry = idx; }
                    }
                }
            }

            if needs_stdio {
                final_code.push("#include <stdio.h>".to_string());
            }
            if needs_stdlib {
                final_code.push("#include <stdlib.h>".to_string());
            }
            if needs_time {
                final_code.push("#include <time.h>".to_string());
            }
            if needs_stdio || needs_stdlib || needs_time {
                final_code.push("".to_string());
            }

            for g in &globals {
                final_code.push(g.clone());
            }
            if !globals.is_empty() {
                final_code.push("".to_string());
            }
            
            for fn_name in funcs {
                let empty_map = HashMap::new();
                let symbol_map = symbol_map_full.get(&fn_name).unwrap_or(&empty_map);
                let mut func_lines = decompile_function(&fn_name, &lines, symbol_map, &string_map, &hints, &custom_args_map);
                
                // Apply function name normalization
                for line in func_lines.iter_mut() {
                    for (alias, canonical) in &func_aliases {
                        *line = line.replace(alias, canonical);
                    }
                }
                
                for line in &func_lines {
                    final_code.push(line.clone());
                }
                final_code.push("".to_string());
            }
            final_code.join("\n")
        }
        Err(e) => format!("Error running objdump: {}", e),
    }
}
