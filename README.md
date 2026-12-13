# qnx-audit

Host tool for QNX 8.0 developers: audit built artifacts and project
readiness **before** you submit — no QNX SDP, no target hardware needed.
Pure Python 3 stdlib; runs on Linux/macOS/Windows hosts.

## What it checks
- **Real ELF parsing**: program headers, `PT_INTERP`, `PT_DYNAMIC`
  (`DT_NEEDED`, `DT_SONAME`, `DT_RPATH`/`DT_RUNPATH`, `DT_FLAGS`) —
  not string scraping. 32/64-bit, little/big endian.
- **QNX-specific**: `ldqnx` interpreter detection, Linux `ld-linux`
  mix-up warning, QNX 8.0 target arch (x86-64/AArch64/ARM),
  linked QNX libs (libc/libpps/libslog2/libsocket…), API evidence
  (pps_/slog2_/ChannelCreate/MsgSend/name_attach), RPATH build-host
  path leaks.
- **Project readiness**: LICENSE present, README naming QNX version,
  target and toolchain (qcc/SDP/Momentics), build file, ELF artifact
  with plausible QNX arch. Scored 0–100%.

## Usage
    python3 qnx_audit.py <binary-or-project-dir> [--html report.html]
    python3 test_qnx_audit.py        # 16 tests, synthetic ELF builder

Exit codes: 0 clean, 1 errors found, 2 bad input. JSON on stdout,
optional standalone HTML report.

## Why
QNX builds happen on a host; the most common submission-killers —
wrong-arch artifact, Linux binary uploaded by mistake, missing
license, README that never says which QNX/target/toolchain — are all
visible from the host. qnx-audit catches them in one command.

Category: QNX Global Hackathon — Developer Tooling & Host Tools.
License: MIT.
