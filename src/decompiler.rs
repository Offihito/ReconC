use std::collections::{HashMap, HashSet, BTreeMap};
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

struct JumpTableInfo {
    switch_reg: String,
    max_case: u64,
    default_addr: String,
    case_targets: Vec<(u64, u64)>,
    dispatcher_range: (usize, usize),
}

fn detect_jump_tables(
    func_lines: &[String],
    _addr_re: &Regex,
    rodata_bytes: &HashMap<u64, u8>,
) -> Vec<JumpTableInfo> {
    let mut tables = Vec::new();
    let cmp_imm_re = Regex::new(r"cmp\s+(e?[a-z][a-z0-9]*),0x([0-9a-f]+)").unwrap();
    let ja_re = Regex::new(r"^ja\s+([0-9a-f]+)").unwrap();
    let lea_table_re = Regex::new(r"lea\s+([a-z0-9]+),\[rip\+0x[0-9a-f]+\]\s*#\s*([0-9a-f]+)").unwrap();
    let movsxd_re = Regex::new(r"movsxd\s+[a-z0-9]+,DWORD PTR \[[a-z0-9]+\+[a-z0-9]+\*4\]").unwrap();
    let jmp_reg_re = Regex::new(r"^jmp\s+(rax|rbx|rcx|rdx|rsi|rdi|r[0-9]+)$").unwrap();

    for i in 0..func_lines.len() {
        let parts: Vec<&str> = func_lines[i].split('\t').collect();
        if parts.len() < 3 { continue; }
        let instr = parts[2].trim();

        let cmp_m = match cmp_imm_re.captures(instr) {
            Some(m) => m,
            None => continue,
        };
        let switch_reg = cmp_m[1].to_string();
        let max_case = match u64::from_str_radix(&cmp_m[2], 16) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if max_case > 256 { continue; }

        let mut ja_target_addr = String::new();
        let mut ja_idx = 0;
        for j in (i + 1)..std::cmp::min(i + 3, func_lines.len()) {
            let p: Vec<&str> = func_lines[j].split('\t').collect();
            if p.len() < 3 { continue; }
            if let Some(ja_m) = ja_re.captures(p[2].trim()) {
                ja_target_addr = ja_m[1].to_string();
                ja_idx = j;
                break;
            }
        }
        if ja_target_addr.is_empty() { continue; }

        let mut table_base: Option<u64> = None;
        for j in (ja_idx + 1)..std::cmp::min(ja_idx + 4, func_lines.len()) {
            let p: Vec<&str> = func_lines[j].split('\t').collect();
            if p.len() < 3 { continue; }
            if let Some(lea_m) = lea_table_re.captures(p[2].trim()) {
                table_base = u64::from_str_radix(&lea_m[2], 16).ok();
                break;
            }
        }
        let base = match table_base {
            Some(b) => b,
            None => continue,
        };

        let mut found_movsxd = false;
        let mut jmp_idx = 0;
        for j in (ja_idx + 1)..std::cmp::min(ja_idx + 8, func_lines.len()) {
            let p: Vec<&str> = func_lines[j].split('\t').collect();
            if p.len() < 3 { continue; }
            let ins = p[2].trim();
            if movsxd_re.is_match(ins) { found_movsxd = true; }
            if jmp_reg_re.is_match(ins) { jmp_idx = j; break; }
        }
        if !found_movsxd || jmp_idx == 0 { continue; }

        let num_entries = max_case + 1;
        let mut case_targets = Vec::new();
        let mut valid = true;
        for case_val in 0..num_entries {
            let entry_addr = base + case_val * 4;
            let mut bytes = [0u8; 4];
            for b in 0..4u64 {
                match rodata_bytes.get(&(entry_addr + b)) {
                    Some(&byte) => bytes[b as usize] = byte,
                    None => { valid = false; break; }
                }
            }
            if !valid { break; }
            let offset = i32::from_le_bytes(bytes);
            let target = (base as i64 + offset as i64) as u64;
            case_targets.push((case_val, target));
        }
        if !valid || case_targets.is_empty() { continue; }

        let default_norm = ja_target_addr.trim_start_matches('0').to_string();
        tables.push(JumpTableInfo {
            switch_reg,
            max_case,
            default_addr: if default_norm.is_empty() { "0".into() } else { default_norm },
            case_targets,
            dispatcher_range: (i, jmp_idx),
        });
    }
    tables
}

pub fn decompile_function(
    fname: &str,
    lines: &[String],
    symbol_map: &HashMap<String, String>,
    string_map: &HashMap<String, String>,
    hints: &HashMap<String, Vec<String>>,
    custom_args_map: &HashMap<String, usize>,
    rodata_bytes: &HashMap<u64, u8>,
    has_printf: bool,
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

    // ── Jump Table Detection (before CFG edges) ──
    let jump_tables = detect_jump_tables(&func_lines, &addr_re, rodata_bytes);

    // Build dispatcher suppression set (line indices to skip entirely)
    let mut dispatcher_lines: HashSet<usize> = HashSet::new();
    // Map: normalized address -> list of case values that land here
    let mut case_label_map: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    // Map: normalized address -> (switch_var, max_case) for where to open "switch {"
    let mut switch_start_map: HashMap<String, (String, u64)> = HashMap::new();
    // Set of normalized default-case addresses
    let mut default_addr_set: HashSet<String> = HashSet::new();
    // Set of all case/default target addresses (for break detection)
    let mut all_case_addrs: HashSet<String> = HashSet::new();
    // Track which ja targets belong to jump tables so CFG pass skips them
    let mut jt_ja_indices: HashSet<usize> = HashSet::new();

    for jt in &jump_tables {
        // Mark dispatcher instructions for suppression
        for li in jt.dispatcher_range.0..=jt.dispatcher_range.1 {
            dispatcher_lines.insert(li);
        }
        // Also mark the line after jmp rax (nop padding) if present
        if jt.dispatcher_range.1 + 1 < func_lines.len() {
            let next = &func_lines[jt.dispatcher_range.1 + 1];
            if next.contains("nop") {
                dispatcher_lines.insert(jt.dispatcher_range.1 + 1);
            }
        }
        // Mark ja index so CFG edge pass skips it
        for j in (jt.dispatcher_range.0 + 1)..=std::cmp::min(jt.dispatcher_range.0 + 2, jt.dispatcher_range.1) {
            jt_ja_indices.insert(j);
        }

        // Record switch start at the cmp instruction's address
        if let Some(addr_cap) = addr_re.captures(&func_lines[jt.dispatcher_range.0]) {
            let cmp_addr = addr_cap[1].trim_start_matches('0').to_string();
            let cmp_addr = if cmp_addr.is_empty() { "0".to_string() } else { cmp_addr };
            switch_start_map.insert(cmp_addr, (jt.switch_reg.clone(), jt.max_case));
        }

        // Record case labels
        for &(case_val, target) in &jt.case_targets {
            let norm = format!("{:x}", target).trim_start_matches('0').to_string();
            let norm = if norm.is_empty() { "0".to_string() } else { norm };
            case_label_map.entry(norm.clone()).or_default().push(case_val);
            all_case_addrs.insert(norm);
        }

        // Record default label
        default_addr_set.insert(jt.default_addr.clone());
        all_case_addrs.insert(jt.default_addr.clone());
    }
    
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
        // Skip lines inside jump table dispatchers
        if dispatcher_lines.contains(&idx) || jt_ja_indices.contains(&idx) { continue; }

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
                    
                    // Skip canary checks
                    if idx > 0 && func_lines[idx-1].contains("fs:0x28") { continue; }

                    // Skip jumps whose targets are inside switch case blocks
                    if all_case_addrs.contains(&target) || all_case_addrs.contains(addr) { continue; }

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

    let fmov_smem_re = Regex::new(r"(movss|movsd) (?:DWORD PTR |QWORD PTR )?\[rbp-0x([0-9a-f]+)\],(xmm[0-9]+)").unwrap();
    let fmov_lmem_re = Regex::new(r"(movss|movsd) (xmm[0-9]+),(?:DWORD PTR |QWORD PTR )?\[rbp-0x([0-9a-f]+)\]").unwrap();
    let fmov_gmem_re = Regex::new(r"(movss|movsd) (xmm[0-9]+),(?:DWORD PTR |QWORD PTR )?\[rip\+0x([0-9a-f]+)\].*# ([0-9a-f]+)(?:\s+<(.*?)>)?").unwrap();
    let farith_mem_re = Regex::new(r"(addss|subss|mulss|divss|addsd|subsd|mulsd|divsd) (xmm[0-9]+),(?:DWORD PTR |QWORD PTR )?\[rbp-0x([0-9a-f]+)\]").unwrap();
    let farith_reg_re = Regex::new(r"(addss|subss|mulss|divss|addsd|subsd|mulsd|divsd) (xmm[0-9]+),(xmm[0-9]+)").unwrap();
    let fcvt_mem_re = Regex::new(r"(cvtss2sd|cvtsd2ss|cvtsi2ss|cvtsi2sd) (xmm[0-9]+),(?:DWORD PTR |QWORD PTR )?\[rbp-0x([0-9a-f]+)\]").unwrap();
    let fmov_rmov_re = Regex::new(r"(movaps|movapd) (xmm[0-9]+),(xmm[0-9]+)").unwrap();
    let movq_rx_re = Regex::new(r"movq ([a-z0-9]+),(xmm[0-9]+)").unwrap();
    let movq_xr_re = Regex::new(r"movq (xmm[0-9]+),([a-z0-9]+)").unwrap();
    let lea_rbp_re = Regex::new(r"lea ([a-z0-9]+),\[rbp-0x([0-9a-f]+)\]").unwrap();
    let canary_re = Regex::new(r"(mov|sub) ([a-z0-9]+),(?:QWORD PTR )?fs:0x28").unwrap();

    let normalize_hex = |s: &str| -> String {
        let res = s.trim_start_matches('0').to_lowercase();
        if res.is_empty() { "0".to_string() } else { res }
    };

    let mut c_code: Vec<String> = Vec::new();
    let mut stack_vars: HashMap<String, String> = HashMap::new();
    let mut stack_var_types: HashMap<String, String> = HashMap::new();
    let mut stack_var_sizes: HashMap<String, String> = HashMap::new();
    let mut declared_inline_offsets: HashSet<String> = HashSet::new();
    let mut registers: HashMap<String, String> = HashMap::new();
    let mut last_cond = "/* condition */".to_string();
    let mut indent = 4;
    let mut block_stack = Vec::new(); // Track which blocks are actually opened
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
    let suppress_re = Regex::new(r"^(movsxd|shr|sar|cdq|cqo|nop|endbr64|leave|push rbp|mov rbp,rsp|sub rsp|add rsp|xor eax,eax|push 0x|lea 0x)").unwrap();

    // Track whether we are currently inside a switch block for indentation
    let mut in_switch = false;

    for (line_idx, line) in func_lines.iter().enumerate() {
        let addr_m = addr_re.captures(line);
        if addr_m.is_none() { continue; }
        let line_addr = addr_m.unwrap()[1].trim_start_matches('0').to_string();
        let line_addr = if line_addr.is_empty() { "0".to_string() } else { line_addr };

        // ── Switch/Case label emission (before dispatcher skip) ──
        if let Some((switch_var, _max)) = switch_start_map.get(&line_addr) {
            // Resolve switch variable: check DWARF, check if it's a known arg register
            let var_name = symbol_map.get(switch_var.as_str()).cloned()
                .or_else(|| {
                    let e = switch_var.replace('r', "e");
                    registers.get(&e).cloned()
                })
                .or_else(|| {
                    // For arg registers (edi=1st param, esi=2nd, etc.), use arg_mapping
                    arg_mapping.get(switch_var.as_str()).map(|s| s.to_string())
                })
                .unwrap_or_else(|| switch_var.to_string());
            c_code.push(format!("{:indent$}switch ({}) {{", "", var_name, indent = indent));
            indent += 4;
            in_switch = true;
            block_stack.push("switch");
            continue; // the cmp instruction itself is consumed
        }

        // Close previous case/default block before opening a new one
        if case_label_map.contains_key(&line_addr) || default_addr_set.contains(&line_addr) {
            if block_stack.last() == Some(&"case") {
                block_stack.pop();
                indent -= 4;
            }
        }

        if let Some(case_vals) = case_label_map.get(&line_addr) {
            let mut sorted_vals = case_vals.clone();
            sorted_vals.sort();
            for cv in &sorted_vals {
                c_code.push(format!("{:indent$}case {}:", "", cv, indent = indent));
            }
            indent += 4;
            block_stack.push("case");
        }

        if default_addr_set.contains(&line_addr) {
            c_code.push(format!("{:indent$}default:", "", indent = indent));
            indent += 4;
            block_stack.push("case");
        }

        // Skip dispatcher instructions entirely (after labels are emitted)
        if dispatcher_lines.contains(&line_idx) { continue; }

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
                    if block_stack.last() == Some(&"if") {
                        block_stack.pop();
                        if tags.contains(&"else_start".to_string()) {
                            indent -= 4;
                            c_code.push(format!("{:indent$}}} else {{", "", indent = indent));
                            indent += 4;
                            block_stack.push("else");
                        } else {
                            indent -= 4;
                            c_code.push(format!("{:indent$}}}", "", indent = indent));
                        }
                    }
                } else if *tt == "if_merge" {
                    if block_stack.last() == Some(&"if") || block_stack.last() == Some(&"else") {
                        block_stack.pop();
                        indent -= 4;
                        c_code.push(format!("{:indent$}}}", "", indent = indent));
                    }
                }
            }
        }

        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 3 { continue; }
        let instr_raw = parts[2].trim().replace('\n', "").replace('\r', "");
        let instr = whitespace_re.replace_all(&instr_raw, " ").to_string();

        // Skip compiler-internal instructions
        if suppress_re.is_match(&instr) { continue; }
        if canary_re.is_match(&instr) { continue; }
        if instr.contains("stack_chk_fail") { continue; }
        if instr.contains("fs:0x28") { continue; }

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
            let target_norm = if target.is_empty() { "0" } else { target };
            let target_val = u64::from_str_radix(target_norm, 16).unwrap_or(0);
            let addr_val = u64::from_str_radix(&line_addr, 16).unwrap_or(0);

            // Inside a switch: jmp to @plt is a tail call (part of case body);
            // jmp to another case or default address means end-of-case (break).
            if in_switch && op == "jmp" {
                if all_case_addrs.contains(target_norm) || default_addr_set.contains(target_norm) {
                    // This is a break (jump to next case / merge)
                    c_code.push(format!("{:indent$}break;", "", indent = indent));
                    continue;
                }
                // Check if this is a tail call to a PLT function (jmp to <func@plt>)
                // The instruction text will contain the PLT label
                if instr.contains("@plt") || instr.contains("<") {
                    // Extract the callee from the full line (which has the <name@plt> label)
                    let tail_call_re = Regex::new(r"jmp\s+[0-9a-f]+ <(.*?)>").unwrap();
                    if let Some(m_call) = tail_call_re.captures(&instr) {
                        let callee = m_call[1].split('@').next().unwrap_or("");
                        let max_args = libc_args.get(callee).cloned().unwrap_or(1);
                        let arg_regs_list: Vec<String> = vec!["edi".into(), "esi".into(), "edx".into(), "ecx".into()];
                        let mut call_args: Vec<String> = Vec::new();
                        for (ai, r) in arg_regs_list.iter().enumerate() {
                            if ai >= max_args { break; }
                            let r_e = r.replace('r', "e");
                            let val = registers.get(r).or_else(|| registers.get(&r_e))
                                .cloned().unwrap_or_else(|| r.to_string());
                            call_args.push(resolve(&val, &registers));
                        }
                        
                        let mut final_callee = callee.to_string();
                        let mut final_args = call_args.clone();
                        if callee == "puts" && has_printf && call_args.len() == 1 {
                            let arg = &call_args[0];
                            if arg.starts_with('"') && arg.ends_with('"') {
                                final_callee = "printf".to_string();
                                let content = &arg[1..arg.len()-1];
                                final_args[0] = format!("\"{}\\n\"", content);
                            }
                        }
                        c_code.push(format!("{:indent$}{}({});", "", final_callee, final_args.join(", "), indent = indent));
                        c_code.push(format!("{:indent$}break;", "", indent = indent));
                        // Clear dirty regs for arg registers
                        for r in &arg_regs_list {
                            dirty_regs.remove(&r.replace('r', "e"));
                            dirty_regs.remove(r.as_str());
                        }
                    }
                }
                continue;
            }
            
            if op != "jmp" && last_cond.contains('?') && target_val > addr_val {
                let jop = op.replace('j', "");
                let op_sym = inv_jcc_map.get(jop.as_str()).unwrap_or(&"/* condition */");
                last_cond = last_cond.replace("?", op_sym);
                c_code.push(format!("{:indent$}if ({}) {{", "", last_cond, indent = indent));
                indent += 4;
                block_stack.push("if");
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
            if !stack_vars.contains_key(&off) {
                let ty = stack_var_types.get(&off).cloned().unwrap_or_else(|| "int".to_string());
                c_code.push(format!("{:indent$}{} {} = {};", "", ty, vn, val, indent = indent));
                stack_vars.insert(off.clone(), vn.clone());
                declared_inline_offsets.insert(off.clone());
            } else {
                c_code.push(format!("{:indent$}{} = {};", "", vn, val, indent = indent));
            }
            continue;
        }

        if let Some(m) = fmov_smem_re.captures(&instr) {
            let ty = if &m[1] == "movss" { "float" } else { "double" };
            let off = normalize_hex(&m[2]);
            let reg = m[3].to_string();
            let val = resolve(&reg, &registers);
            let vn = symbol_map.get(&off).cloned().unwrap_or_else(|| {
                if !discovered_order.contains(&off) { discovered_order.push(off.clone()); }
                format!("var_{}", off)
            });
            let decl = if !stack_vars.contains_key(&off) {
                stack_var_types.insert(off.clone(), ty.to_string());
                declared_inline_offsets.insert(off.clone());
                format!("{} ", ty)
            } else { "".to_string() };
            c_code.push(format!("{:indent$}{}{} = {};", "", decl, vn, val, indent = indent));
            stack_vars.insert(off, vn);
            continue;
        }

        if let Some(m) = fmov_lmem_re.captures(&instr) {
            let ty = if &m[1] == "movss" { "float" } else { "double" };
            let reg = m[2].to_string();
            let off = normalize_hex(&m[3]);
            stack_var_types.entry(off.clone()).or_insert_with(|| ty.to_string());
            let vn = stack_vars.get(&off).cloned().unwrap_or_else(|| {
                symbol_map.get(&off).cloned().unwrap_or_else(|| format!("var_{}", off))
            });
            registers.insert(reg.clone(), vn);
            dirty_regs.insert(reg);
            continue;
        }

        if let Some(m) = fmov_gmem_re.captures(&instr) {
            let op = m[1].to_string();
            let reg = m[2].to_string();
            let addr = m[4].trim_start_matches('0').to_string();
            let val = string_map.get(&addr).cloned().unwrap_or_else(|| {
                if let Ok(addr_val) = u64::from_str_radix(&addr, 16) {
                    if op == "movss" {
                        let mut b = [0u8; 4];
                        let mut ok = true;
                        for i in 0..4 {
                            if let Some(&byte) = rodata_bytes.get(&(addr_val + i)) {
                                b[i as usize] = byte;
                            } else { ok = false; break; }
                        }
                        if ok { return format!("{}f", f32::from_le_bytes(b)); }
                    } else if op == "movsd" {
                        let mut b = [0u8; 8];
                        let mut ok = true;
                        for i in 0..8 {
                            if let Some(&byte) = rodata_bytes.get(&(addr_val + i)) {
                                b[i as usize] = byte;
                            } else { ok = false; break; }
                        }
                        if ok { return format!("{}", f64::from_le_bytes(b)); }
                    }
                }
                format!("*(float*)0x{}", addr)
            });
            registers.insert(reg.clone(), val);
            dirty_regs.insert(reg);
            continue;
        }

        if let Some(m) = farith_mem_re.captures(&instr) {
            let op = match &m[1][..3] { "add" => "+", "sub" => "-", "mul" => "*", "div" => "/", _ => "=" };
            let reg = m[2].to_string();
            let off = normalize_hex(&m[3]);
            let val = stack_vars.get(&off).cloned().unwrap_or_else(|| format!("var_{}", off));
            let cur = registers.get(&reg).cloned().unwrap_or_else(|| reg.clone());
            registers.insert(reg.clone(), format!("{} {} {}", cur, op, val));
            dirty_regs.insert(reg);
            continue;
        }

        if let Some(m) = farith_reg_re.captures(&instr) {
            let op = match &m[1][..3] { "add" => "+", "sub" => "-", "mul" => "*", "div" => "/", _ => "=" };
            let dst = m[2].to_string();
            let src = resolve(&m[3].to_string(), &registers);
            let cur = registers.get(&dst).cloned().unwrap_or_else(|| dst.clone());
            registers.insert(dst.clone(), format!("{} {} {}", cur, op, src));
            dirty_regs.insert(dst);
            continue;
        }

        if let Some(m) = fcvt_mem_re.captures(&instr) {
            let reg = m[2].to_string();
            let off = normalize_hex(&m[3]);
            let val = stack_vars.get(&off).cloned().unwrap_or_else(|| format!("var_{}", off));
            registers.insert(reg.clone(), val);
            dirty_regs.insert(reg);
            continue;
        }
        
        if let Some(m) = fmov_rmov_re.captures(&instr) {
            let dst = m[2].to_string();
            let src = resolve(&m[3].to_string(), &registers);
            registers.insert(dst.clone(), src);
            dirty_regs.insert(dst);
            continue;
        }

        if let Some(m) = movq_rx_re.captures(&instr) {
            let dst = m[1].replace('r', "e"); 
            let src = m[2].to_string();
            let src_val = resolve(&src, &registers);
            registers.insert(dst.clone(), src_val.clone());
            registers.insert(m[1].to_string(), src_val);
            dirty_regs.insert(dst);
            continue;
        }

        if let Some(m) = movq_xr_re.captures(&instr) {
            let dst = m[1].to_string();
            let src = m[2].replace('r', "e");
            let src_val = resolve(&src, &registers);
            registers.insert(dst.clone(), src_val);
            dirty_regs.insert(dst);
            continue;
        }

        if let Some(m_lmov) = lmov_re.captures(&instr) {
            let reg = m_lmov[1].to_string();
            let off = normalize_hex(&m_lmov[2]);
            let vn = stack_vars.get(&off).cloned().unwrap_or_else(|| {
                symbol_map.get(&off).cloned().unwrap_or_else(|| format!("var_{}", off))
            });
            registers.insert(reg.clone(), vn);
            dirty_regs.insert(reg.replace('r', "e"));
            continue;
        }

        if let Some(m_lea) = lea_re.captures(&instr) {
            let reg = m_lea[1].to_string();
            let reg_e = reg.replace('r', "e");
            let addr = m_lea[3].trim_start_matches('0').to_string();
            // Prioritize string_map over generic labels
            let val = string_map.get(&addr).cloned()
                .or_else(|| m_lea.get(4).map(|m| m.as_str().to_string()))
                .unwrap_or(addr);
            registers.insert(reg.clone(), val.clone());
            registers.insert(reg_e.clone(), val);
            dirty_regs.insert(reg);
            dirty_regs.insert(reg_e);
            continue;
        }

        if let Some(m) = lea_rbp_re.captures(&instr) {
            let reg = m[1].to_string();
            let reg_e = reg.replace('r', "e");
            let off = normalize_hex(&m[2]);
            let vn = symbol_map.get(&off).cloned().unwrap_or_else(|| {
                if !discovered_order.contains(&off) { discovered_order.push(off.clone()); }
                format!("var_{}", off)
            });
            
            if !stack_vars.contains_key(&off) {
                stack_vars.insert(off.clone(), vn.clone());
            }

            // NOTE: lea on a stack variable is taking its address, so we prepand &
            // This ensures scanf("%d", &var) uses the correct pointer.
            let addr_vn = format!("&{}", vn);
            registers.insert(reg.clone(), addr_vn.clone());
            registers.insert(reg_e.clone(), addr_vn);
            dirty_regs.insert(reg);
            dirty_regs.insert(reg_e);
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
            let off = normalize_hex(&m_arith_mem[2]);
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
            let off = normalize_hex(&m_reg_mem[3]);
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
            let mut arg_regs: Vec<String> = vec!["edi".into(), "esi".into(), "edx".into(), "ecx".into(), "r8".into(), "r9".into(), "xmm0".into(), "xmm1".into(), "xmm2".into(), "xmm3".into()];
            let mut custom_max_args = None;
            
            if ["printf", "fprintf", "sprintf"].contains(&callee) {
                let fmt_reg = if callee == "printf" { "edi" } else { "esi" };
                let fmt = registers.get(fmt_reg).cloned().unwrap_or_default();
                let mut dynamic_regs = Vec::new();
                
                if callee == "printf" { dynamic_regs.push("edi".into()); }
                else if callee == "fprintf" { dynamic_regs.push("edi".into()); dynamic_regs.push("esi".into()); }
                else if callee == "sprintf" { dynamic_regs.push("edi".into()); dynamic_regs.push("esi".into()); }
                
                let mut int_idx = if callee == "printf" { 1 } else { 2 };
                let mut float_idx = 0;
                let std_ints = ["edi", "esi", "edx", "ecx", "r8", "r9"];
                let std_floats = ["xmm0", "xmm1", "xmm2", "xmm3"];
                
                let mut in_fmt = false;
                for c in fmt.chars() {
                    if in_fmt {
                        if c == 'f' || c == 'F' || c == 'g' || c == 'G' || c == 'e' || c == 'E' {
                            if float_idx < std_floats.len() { dynamic_regs.push(std_floats[float_idx].into()); float_idx += 1; }
                            in_fmt = false;
                        } else if c == 'd' || c == 'i' || c == 'u' || c == 'x' || c == 'X' || c == 'p' || c == 'c' || c == 's' {
                            if int_idx < std_ints.len() { dynamic_regs.push(std_ints[int_idx].into()); int_idx += 1; }
                            in_fmt = false;
                        } else if c == '%' {
                            in_fmt = false;
                        } else if c.is_alphabetic() {
                            if c != 'l' && c != 'h' && c != 'z' && c != 'j' && c != 't' && c != 'L' {
                                if int_idx < std_ints.len() { dynamic_regs.push(std_ints[int_idx].into()); int_idx += 1; }
                                in_fmt = false;
                            }
                        }
                    } else if c == '%' {
                        in_fmt = true;
                    }
                }
                arg_regs = dynamic_regs;
                custom_max_args = Some(arg_regs.len());
            }
            
            let max_args = custom_max_args.unwrap_or_else(|| {
                if let Some(&c) = custom_args_map.get(callee) {
                    c
                } else {
                    libc_args.get(callee).cloned().unwrap_or(6)
                }
            });
            
            let mut call_args: Vec<String> = Vec::new();
            let mut _count = 0;
            for r in arg_regs.iter() {
                if _count >= max_args { break; }
                let r_e = r.replace('r', "e");
                // For custom dynamic parsing, we assume it MUST be an argument even if not marked dirty, 
                // but we also check if it's dirty. If it's dynamically enforced, we push it.
                if custom_max_args.is_some() || dirty_regs.contains(&r_e) || dirty_regs.contains(r.as_str()) {
                    _count += 1;
                    let target_reg = if dirty_regs.contains(r.as_str()) { r.to_string() } else { r_e.clone() };
                    let mut val = registers.get(&target_reg).cloned().unwrap_or_else(|| target_reg);
                    val = resolve(&val, &registers);
                    if val == "0" && ["time", "fopen", "freopen"].contains(&callee) {
                        val = "NULL".to_string();
                    }
                    call_args.push(val);
                }
            }
            
            let is_puts = callee == "puts";
            let mut final_callee = callee.to_string();
            let mut final_call_args = call_args.clone();

            if is_puts && has_printf && call_args.len() == 1 {
                let arg = call_args[0].clone();
                if arg.starts_with('"') && arg.ends_with('"') {
                    // Convert puts("foo") to printf("foo\n")
                    final_callee = "printf".to_string();
                    let content = &arg[1..arg.len()-1];
                    final_call_args[0] = format!("\"{}\\n\"", content);
                } else {
                    // Fallback for non-literal strings: printf("%s\n", var)
                    final_callee = "printf".to_string();
                    final_call_args.insert(0, "\"%s\\n\"".to_string());
                }
            }

            let call_expr = format!("{}({})", final_callee, final_call_args.join(", "));
            registers.insert("eax".to_string(), call_expr.clone());
            dirty_regs.insert("eax".to_string());
            
            // Statement-only functions (no meaningless return value used in C)
            let stmt_funcs = ["printf", "scanf", "__isoc23_scanf", "puts", "fgets",
                              "srand", "free", "exit", "fclose"];
            
            // Check if NEXT instruction clobbers eax/rax immediately with a mov to stack
            // If so, we'll let the mov handle it as an assignment.
            // Check if NEXT instruction clobbers eax/rax immediately with a mov to stack or another arg reg
            let mut is_assigned = false;
            let current_idx = func_lines.iter().position(|l| l.contains(&line_addr)).unwrap_or(0);
            if current_idx + 1 < func_lines.len() {
                let next = &func_lines[current_idx + 1];
                if next.contains("mov") && (next.contains("rbp-") || next.contains("rdi") || next.contains("rsi") || next.contains("rdx")) && (next.contains("eax") || next.contains("rax")) {
                    is_assigned = true;
                }
            }

            if !is_assigned && (stmt_funcs.contains(&callee) || final_callee == "printf" || (!callee.starts_with("__") && callee != "rand" && callee != "time")) {
                c_code.push(format!("{:indent$}{};", "", call_expr, indent = indent));
                
                // If it's fgets(buffer, size, ...), infer buffer size and type
                if callee == "fgets" && call_args.len() >= 2 {
                    let buf_name = &call_args[0];
                    let size_val = &call_args[1];
                    for (off, name) in &stack_vars {
                        if name == buf_name {
                            stack_var_sizes.insert(off.clone(), format!("[{}]", size_val));
                            stack_var_types.insert(off.clone(), "char".to_string());
                        }
                    }
                }
            }

            // Clear argument registers after call
            for r in arg_regs {
                dirty_regs.remove(&r.replace('r', "e"));
                dirty_regs.remove(r.as_str());
            }
            continue;

        }

        if ret_re.is_match(&instr) {
            if fname == "main" {
                let rv_raw = registers.get("eax").cloned().unwrap_or_else(|| "0".to_string());
                let rv = resolve(&rv_raw, &registers);
                c_code.push(format!("{:indent$}return {};", "", rv, indent = indent));
            } else {
                let rv_raw = registers.get("eax").cloned().unwrap_or_default();
                if !rv_raw.is_empty() && rv_raw != "0" {
                    let rv = resolve(&rv_raw, &registers);
                    
                    // Don't "return" a call that was already added as a statement
                    let mut already_stmt = false;
                    let stmt = format!("{};", rv);
                    for line in c_code.iter().rev().take(3) {
                        if line.trim() == stmt { already_stmt = true; break; }
                    }

                    if !already_stmt {
                        c_code.push(format!("{:indent$}return {};", "", rv, indent = indent));
                    }
                }
            }
        }
    }

    // Close any remaining switch case indentation
    if in_switch {
        // Close last case block and switch
        while indent > 4 {
            indent -= 4;
            c_code.push(format!("{:indent$}}}", "", indent = indent));
        }
    } else {
        while indent > 4 {
            indent -= 4;
            c_code.push(format!("{:indent$}}}", "", indent = indent));
        }
    }

    // Apply source hints if available, before building declarations
    if let Some(hint_list) = hints.get(fname) {
        for (i, off) in discovered_order.iter().enumerate() {
            if i < hint_list.len() {
                let hint_name = hint_list[i].clone();
                let old_var = format!("var_{}", off);
                
                // Update stack_vars map so declarations use the hint name
                if let Some(vn) = stack_vars.get_mut(off) {
                    *vn = hint_name.clone();
                }

                // Update c_code lines
                for line in c_code.iter_mut() {
                    *line = line.replace(&old_var, &hint_name);
                }
                
                // Update args (function parameters)
                for arg in args.iter_mut() {
                    *arg = arg.replace(&old_var, &hint_name);
                }
            }
        }
    }

    let mut has_return = false;
    let mut finalized_body: Vec<String> = Vec::new();
    
    for line in &c_code {
        if line.trim().starts_with("return ") { has_return = true; }
    }

    let mut declarations: Vec<String> = Vec::new();
    let mut sorted_offsets: Vec<String> = stack_vars.keys().cloned().collect();
    sorted_offsets.sort_by_key(|a| u64::from_str_radix(a, 16).unwrap_or(0));
    
    for off in &sorted_offsets {
        if declared_inline_offsets.contains(off) { continue; }
        
        if let Some(vn) = stack_vars.get(off) {
            if args.iter().any(|arg| arg.contains(vn)) { continue; }

            let ty = stack_var_types.get(off).cloned().unwrap_or_else(|| "int".to_string());
            let size = stack_var_sizes.get(off).cloned().unwrap_or_else(|| "".to_string());
            declarations.push(format!("    {} {}{};", ty, vn, size));
        }
    }

    for (idx, line) in c_code.iter().enumerate() {
        let trimmed = line.trim();
        let is_block_start = trimmed.contains('{') && !trimmed.contains('}');
        let is_control = trimmed.starts_with("if") || trimmed.starts_with("while") || trimmed.starts_with("else");
        let is_return = trimmed.starts_with("return");

        if idx > 0 && (is_block_start || is_control || is_return) {
            let prev = finalized_body.last().map(|s| s.trim()).unwrap_or("");
            if !prev.is_empty() && prev != "{" && !prev.ends_with('{') {
                finalized_body.push("".to_string());
            }
        }
        finalized_body.push(line.clone());
    }

    let ret_type = if fname == "main" || has_return { "int" } else { "void" };
    let mut result = vec![format!("{} {}({}) {{", ret_type, fname, args.join(", "))];
    result.extend(declarations);
    if result.len() > 1 && !finalized_body.is_empty() {
        result.push("".to_string());
    }
    result.extend(finalized_body);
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
    let rodata_bytes = get_rodata_bytes(binary_path);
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
            
            let mut has_printf = false;
            for line in &lines {
                if line.contains("<printf@plt>") || line.contains("<printf>") {
                    has_printf = true;
                    break;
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

            let file_mapping = get_function_file_mapping(binary_path);
            let mut file_order = Vec::new();
            let mut grouped_funcs: HashMap<String, Vec<String>> = HashMap::new();
            
            for fn_name in funcs {
                let file_name = file_mapping.get(&fn_name).cloned().unwrap_or_else(|| "unknown.c".to_string());
                if !file_order.contains(&file_name) {
                    file_order.push(file_name.clone());
                }
                grouped_funcs.entry(file_name).or_default().push(fn_name);
            }

            let stdio_funcs = ["printf", "scanf", "fgets", "fputs", "puts", "gets", 
                               "fprintf", "fscanf", "fopen", "fclose", "fread", "fwrite",
                               "getchar", "putchar", "sscanf", "sprintf"];
            let stdlib_funcs = ["rand", "srand", "malloc", "calloc", "realloc", "free",
                                "exit", "atoi", "atof", "abs", "system"];
            let time_funcs = ["time", "clock", "difftime", "mktime", "localtime", "gmtime"];

            for file_name in &file_order {
                final_code.push(format!("/* --- Source File: {} --- */", file_name));
                
                let mut f_needs_stdio = false;
                let mut f_needs_stdlib = false;
                let mut f_needs_time = false;
                
                // 1. Identify needed headers for this specific file
                if let Some(fns) = grouped_funcs.get(file_name) {
                    for fn_name in fns {
                        let mut in_f = false;
                        for line in &lines {
                            if line.contains(&format!("<{}>:", fn_name)) { in_f = true; continue; }
                            if in_f {
                                if line.is_empty() { break; }
                                for &sf in &stdio_funcs {
                                    if line.contains(&format!("<{}@plt>", sf)) || line.contains(&format!("<{}>", sf)) {
                                        f_needs_stdio = true;
                                    }
                                }
                                for &sf in &stdlib_funcs {
                                    if line.contains(&format!("<{}@plt>", sf)) || line.contains(&format!("<{}>", sf)) {
                                        f_needs_stdlib = true;
                                    }
                                }
                                for &sf in &time_funcs {
                                    if line.contains(&format!("<{}@plt>", sf)) || line.contains(&format!("<{}>", sf)) {
                                        f_needs_time = true;
                                    }
                                }
                            }
                        }
                    }
                }

                if f_needs_stdio { final_code.push("#include <stdio.h>".to_string()); }
                if f_needs_stdlib { final_code.push("#include <stdlib.h>".to_string()); }
                if f_needs_time { final_code.push("#include <time.h>".to_string()); }
                if f_needs_stdio || f_needs_stdlib || f_needs_time { final_code.push("".to_string()); }

                // 2. Add globals associated with this file
                if let Some(f_globals) = globals.get(file_name) {
                    for g in f_globals {
                        final_code.push(g.clone());
                    }
                    if !f_globals.is_empty() {
                        final_code.push("".to_string());
                    }
                }

                // 3. Decompile functions for this file
                if let Some(fns) = grouped_funcs.get(file_name) {
                    for fn_name in fns {
                        let empty_map = HashMap::new();
                        let symbol_map = symbol_map_full.get(fn_name).unwrap_or(&empty_map);
                        let mut func_lines = decompile_function(fn_name, &lines, symbol_map, &string_map, &hints, &custom_args_map, &rodata_bytes, has_printf);
                        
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
                }
            }

            // 4. Generate reconstructed Makefile
            if !file_order.is_empty() {
                final_code.push("".to_string());
                final_code.push("/* --- Reconstructed Makefile --- */".to_string());
                let binary_name = std::path::Path::new(binary_path).file_name().and_then(|s| s.to_str()).unwrap_or("target");
                let c_files: Vec<String> = file_order.iter()
                    .filter(|f| (f.ends_with(".c") || f.ends_with(".cpp")) && *f != "unknown.c")
                    .cloned()
                    .collect();
                
                let target_sources = if c_files.is_empty() { "main.c".to_string() } else { c_files.join(" ") };
                
                final_code.push(format!("TARGET = {}", binary_name));
                final_code.push(format!("SOURCES = {}", target_sources));
                final_code.push("OBJS = $(SOURCES:.c=.o)".to_string());
                final_code.push("".to_string());
                final_code.push("all: $(TARGET)".to_string());
                final_code.push("".to_string());
                final_code.push("$(TARGET): $(SOURCES)".to_string());
                final_code.push("\tgcc -g -o $(TARGET) $(SOURCES)".to_string());
                final_code.push("".to_string());
                final_code.push("clean:".to_string());
                final_code.push("\trm -f $(TARGET) $(OBJS)".to_string());
            }

            final_code.join("\n")
        }
        Err(e) => format!("Error running objdump: {}", e),
    }
}
