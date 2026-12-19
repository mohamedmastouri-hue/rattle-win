# rattle-win Loop Log

Goal: Build `rattle-win` — a native Windows user-mode static-PIE Linux x86-64 ELF loader, instruction-boundary syscall rewriter, single-file PE bundler (`rattle2exe`), and a formally verified ELF64 validator module written in Rattle itself — verified end-to-end with differential testing against WSL Linux and an independent reviewer/test subagent loop.

## Standards
- Zero WSL dependency when executing Windows outputs (`rattle-win.exe`, `rattle.exe`, or bundled `.exe`).
- Clean C11 + GAS x86-64 assembly (`-Wall -Wextra -Werror -O2`), no placeholder code or TODOs.
- Strict bounds checks and overflow-safe arithmetic on all ELF/memory/syscall inputs.
- Instruction-boundary x86-64 decoding (never blind `0F 05` byte scanning).
- Differential testing: compare stdout, stderr, and exit codes byte-for-byte against native WSL Linux execution.
- Every milestone requires a `PASS` verdict from `rattle-win-reviewer`.

## Hardware Context
- Host: Windows x86-64, 16 logical CPUs, 15.7 GB RAM, 314 GB free disk (`C:`).
- WSL Ubuntu: 16 logical CPUs, 7.6 GiB RAM (+2 GiB swap), prebuilt `rattle` at `~/.rattle/bin/rattle`.
- Note: Full upstream `anthropics/rattle` bootstrap requires >=32 GiB RAM, so running Rattle's static-PIE ELF64 compiler and output binaries natively on Windows via a user-mode loader/syscall shim + single-file PE bundler (plus dogfooding Rattle for verified helper code) is the viable, self-contained engineering path on this PC.

## Milestones (All Complete)
- [x] Milestone 1: ELF64 parser (`src/elf64.{h,c}`) + x86-64 length decoder & `syscall` patcher (`src/x86_scan.{h,c}`) + unit tests + differential check against `objdump -d` (324/324 exact match on `hello.elf`).
- [x] Milestone 2: Trampoline (`src/trampoline.S`), Windows syscall shim & VEH (`src/win_sys.{h,c}`), runner (`src/main.c`) + differential tests on `hello.rt` & proved `width`.
- [x] Milestone 3: Single-file PE bundler (`src/bundle_fmt.h`, `src/bundler.c` -> `build/rattle2exe.exe`) + standalone `.exe` verification with zero MSYS2/MinGW DLL dependencies.
- [x] Milestone 4: Formally verified `#![total]` ELF64 header/segment validator written in Rattle (`rattle-core/src/main.rt` + `rattle-core/proofs/Lib.antt`), proved via `rattle` in WSL, bundled into standalone `.exe`, and executed natively on Windows.
- [x] Milestone 5: Extended syscall/OS tests (`args_env`, `stdin_echo` 70,001 binary bytes, `heap_stress`, `fs_roundtrip`, `exit_codes`, corrupt-bundle-with-args, double-bundle rejection).
- [x] Milestone 6: Threading (`SYS_clone`, `CREATE_SUSPENDED`, `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID`, `CLONE_CHILD_CLEARTID`, `futex`/`WaitOnAddress`, deferred self-stack `munmap`), `WRFSBASE` (`arch_prctl(ARCH_SET_FS/GET_FS)`), `PF_X` gap scanning (zero-size asm labels like musl `__set_thread_area`), `threads_test.exe` (4 threads matching WSL `sum=5005000`), and bundled standalone `build/rattle.exe` running `--help` and compiling `rattle-core/src/main.rt` natively on Windows with no WSL.

## Review Loop Results (`rattle-win-reviewer`)
- **Round 1 (M1):** `CHANGES_REQUESTED` — 8 findings (incl. `F2 0F 78` `INSERTQ`, prefixed `0F 05` RIP recording, adjacent `STT_FUNC` merge, `PT_PHDR`/`PT_DYNAMIC`/`PT_TLS`/`p_align` validation, `Makefile` `build/` rule). All fixed; `test_m1_extra.exe`: 1421/1421 pass.
- **Round 2 (M2–M5):** `CHANGES_REQUESTED` — 19 findings (incl. `MAP_FIXED` crash/leak/overflow, `munmap` split failure, `pread64` pointer drift, corrupt-bundle CLI fallthrough, unvalidated guest pointers in VEH, `open(dir, O_RDONLY)`, vacuous PowerShell DLL check). All fixed alongside M6.
- **Round 2b (M2–M6 audit):** `CHANGES_REQUESTED` — 1 High (`MAP_FIXED` overlapping VMA double `ref_pages` decrement) + 5 Medium (`seg_eager_ends[]` mismatch, `rt_sigprocmask`/`rt_sigaction` aliasing, main `SYS_exit` while threaded, `CLONE_PARENT_SETTID` race + `CLONE_CHILD_CLEARTID`, disk-fd lock gap) + Low items. All fixed.
- **Round 3 (Final Sign-off):** `PASS`
  - `test_m1.exe`: PASS
  - `test_m1_extra.exe`: 1421 checks, 0 failed
  - `test_win_helpers.exe`: 72 passed, 0 failed
  - `test_win_regressions.exe`: 25 passed, 0 failed
  - `tests/run_all.ps1`: 36 passed, 0 failed
  - `build/rattle.exe --help`: exit 0 (139 lines)
  - `build/rattle.exe build --unproved --crate-name rattle_core ...` -> `build/rattle-win.exe`: exit 0
