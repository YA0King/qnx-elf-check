# qnx-elf-check

Binary-first host checker for QNX 8.0 artifacts: point it at a built
ELF or a whole project directory and it tells you — before a judge or
a target board does — whether the artifact really looks like QNX,
whether its libraries resolve, and whether the project is ready to
submit. No QNX SDP, no target hardware, pure Python 3 stdlib, single
file, runs on Linux/macOS/Windows hosts.

Renamed from an earlier working title after a same-name project was
found; this tool is deliberately **binary-first**, not a source
scanner or buildfile linter.

## What it checks
- **Real ELF parsing**: program headers, `PT_INTERP`, `PT_DYNAMIC`
  (`DT_NEEDED`, `DT_SONAME`, `DT_RPATH`/`DT_RUNPATH`, `DT_FLAGS`),
  section headers — not string scraping. 32/64-bit, little/big endian.
- **QNX evidence, layered**: `ldqnx` interpreter, `.QNX_info`
  provenance section (`TARGET_OS=QNX`, CPU, build host), linked QNX
  libs (libc/libpps/libslog2/libsocket…), API evidence
  (pps_/slog2_/ChannelCreate/MsgSend/name_attach). A Linux
  `ld-linux` interpreter is flagged as a mix-up even on the right arch.
- **Dependency closure** (project mode): every `DT_NEEDED` resolved
  against the SONAMEs the project itself provides; unresolved
  externals listed, provided-but-wrong-arch libraries called out,
  mixed target arches in one project flagged.
- **Hardening**: NX stack (`GNU_STACK`), RELRO, PIE/shared type,
  `BIND_NOW`; executable stack warns.
- **Fingerprint**: SHA-256 + size per artifact, so a report can be
  tied to the exact binary that was checked.
- **Project readiness**: LICENSE, README naming QNX version/target/
  toolchain, build file, plausible QNX artifact, single target arch,
  clean dependency closure. Scored 0–100%.

## Usage
    python3 qnx_elf_check.py <binary-or-project-dir> [--html report.html]
    python3 qnx_elf_check.py <path> --expect-arch AArch64 --require-qnx
    python3 qnx_elf_check.py <path> --sarif report.sarif   # GitHub code scanning
    python3 test_qnx_elf_check.py        # 24 tests, synthetic ELF builder

Exit codes: 0 clean, 1 errors (or gate failure), 2 bad input.
JSON on stdout; `--fail-on-warning` turns warnings into a CI gate.

## Why
QNX builds happen on a host; the submission-killers — wrong-arch
artifact, a Linux binary uploaded by mistake, a library the image
does not provide, missing license, a README that never says which
QNX/target/toolchain — are all visible from the host. Source
scanners tell you code *might* port; qnx-elf-check inspects the
artifact you actually built.

Category: QNX Global Hackathon — Developer Tooling & Host Tools.
License: MIT. QNX is a trademark of BlackBerry Limited; this project
is not affiliated with or endorsed by BlackBerry or QNX.
