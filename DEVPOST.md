# Devpost submission draft — QNX Global Hackathon
Category: Developer Tooling & Host Tools · Deadline: 2026-12-16 03:00 Beijing

## Project name
qnx-elf-check — is that artifact really QNX?

## Tagline
One stdlib-only, binary-first command that parses your built ELF,
proves (or refutes) its QNX evidence, resolves its library closure,
and scores project readiness. No SDP, no hardware.

## Inspiration
QNX builds happen on a host, yet the failures that sink submissions —
wrong-arch artifact, a Linux binary uploaded by mistake, a library
the image does not provide, missing license, a README that never
names the QNX version/target/toolchain — are all visible from the
host. Source scanners say code might port; nobody inspects the
artifact actually built until a judge does.

## What it does
- Real ELF parsing: program headers, PT_INTERP, PT_DYNAMIC
  (DT_NEEDED/SONAME/RPATH/RUNPATH/FLAGS), section headers,
  32/64-bit, both endians.
- Layered QNX evidence: ldqnx interpreter, .QNX_info provenance
  (TARGET_OS/CPU/build host), linked QNX libs, pps/slog2/IPC API
  evidence; ld-linux mix-up warning on the same arch.
- Dependency closure: DT_NEEDED resolved against project SONAMEs,
  unresolved externals listed, wrong-arch provided libs and mixed
  target arches flagged.
- Hardening (NX stack, RELRO, PIE, BIND_NOW), SHA-256 fingerprint
  per artifact, RPATH build-host leaks.
- Project readiness score; JSON, HTML and SARIF (GitHub code
  scanning) output; CI gates --expect-arch / --require-qnx /
  --fail-on-warning; exit codes 0/1/2.

## How we built it
Pure Python 3 standard library, single file. Tests build synthetic
ELF64 binaries with a real PT_DYNAMIC + section-header layout
(24/24 pass), including a .QNX_info section and a two-binary
dependency closure, plus the host Python binary as a
Linux-interpreter negative case.

## Challenges
Translating DT_STRTAB virtual addresses to file offsets across
PT_LOAD segments; distinguishing QNX from Linux binaries that share
the same arch and libc name — solved with layered evidence instead
of any single string.

## Accomplishments
24/24 tests; demo project scores 100% readiness (10/10 checks) with
AArch64 + ldqnx + libpps correctly identified; runs anywhere
Python does. Renamed mid-hackathon after finding a same-name
project, and repositioned binary-first to stay distinct from
source-scanner and buildfile-linter entries.

## What's next
Dynsym-level API verification, mkifs image manifest cross-check,
GitHub Action wrapper.

## Built with
python, elf, qnx-8.0, sarif

## Links (fill after repo rename — NOT yet pushed)
- Repo: https://github.com/YA0King/qnx-elf-check (pending rename/push)
- Demo video: demo.mp4 is the OLD cut (old name, 16 tests in
  subtitles) — must be re-rendered before upload.

## Demo video script (burned subtitles, 8 slides x ~4s)
1. QNX builds happen on a host. The mistakes that kill a submission are visible there.
2. Wrong arch, a Linux binary by mistake, a missing library, no license.
3. One command. Binary-first. Pure Python standard library. No SDP, no hardware.
4. It really parses ELF: headers, interpreter, dynamic section, QNX_info provenance.
5. Layered QNX evidence: ldqnx, target arch, pps and slog2, dependency closure.
6. Live result: one hundred percent ready, AArch64, ldqnx, libpps resolved.
7. JSON, HTML and SARIF for CI, and twenty-four of twenty-four tests passing.
8. qnx-elf-check. Is that artifact really QNX? Check it on the host.
