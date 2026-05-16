# Project: Archaeological Decompiler

A high-performance, AI-free (currently), algorithmic C source recovery engine. 
This project aims to bridge the gap between raw binary blobs and human-authored source code by leveraging DWARF metadata and pattern-matching analysis.

## Current Status: Level 2 (The Architect)
- [x] Basic ELF section parsing (`.text`, `.debug_info`, `.rodata` UTF-8 strings).
- [x] Variable initialization, integer math, and modulo magic recovery.
- [x] **DWARF Symbol Extraction:** Recovery of original variable names from debug symbols.
- [x] Advanced Control Flow: `if/else` and `while` blocks via tokenized CFG edge mapping.
- [x] Custom ABI Signatures: Dynamic argument detection for variadic (`printf`) and local functions.
- [ ] Type Inference: Discovering pointers and structures.

---

## Roadmap

### Phase 1: Structural Integrity & Flow
- [x] **Advanced Loop Detection:** Natural loop analysis for `while` and backward JCC structures.
- [x] **CFG (Control Flow Graph) Engine:** Multi-pass edge and merge detection for nested logic.
- [x] **Function Signature Recovery:** Mapping ABI registers dynamically based on caller footprint constraints.
- [x] **String Reassembly:** Raw hex extraction to bypass binary locale destruction (UTF-8 safe).

### Phase 2: Type Reconstruction (Current Focus )
- [ ] **Type Inference:** Distinguishing between `float`, `char`, `pointers`, and `int`.
- [ ] **Struct & Array Analysis:** Reconstructing complex data structures based on contiguous memory access patterns.
- [ ] **Contextual Types:** Reading libc behaviors like `%s` format specifiers to strongly imply `char*`.

### Phase 3: The Social & Visual Layer
- [ ] **Aesthetic Web UI:** A modern, side-by-side view (Assembly vs. Recovered C) using Monaco Editor.
- [ ] **Project Generator:** Exporting the recovered code as a buildable `Makefile` project.
- [ ] **AI-Assisted Metadata:** An optional LLM layer to suggest variable names for "stripped" binaries (no DWARF).

### Phase 4: Mastery
- [ ] **Multi-Arch Support:** Adding backends for `ARM64` and `RISC-V`.
- [ ] **Interactive Refactoring:** Renaming variables in the decompiler UI and propagating changes.

---

## Tech Stack
- **Engine:** Rust (High-performance, ported from Python)
- **Tooling:** `objdump`, `readelf` (GNU Binutils)
- **Target:** x86_64 Linux ELF Binaries
