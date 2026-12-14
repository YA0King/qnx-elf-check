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
- Layered, scored QNX evidence with named points: ldqnx interpreter
  (+40), .QNX_info provenance (TARGET_OS/CPU/build host, +30),
  libpps/libslog2 (+15), dynsym-level undefined QNX API symbols
  (pps_/slog2_/ChannelCreate/MsgSend/name_attach… from DT_SYMTAB,
  +15); verdict strong/moderate/weak/none, ld-linux forces not-qnx.
- Dependency closure: DT_NEEDED resolved against project SONAMEs,
  unresolved externals listed, wrong-arch provided libs and mixed
  target arches flagged.
- Hardening (NX stack, RELRO, PIE, BIND_NOW, RWX PT_LOAD, TEXTREL),
  SHA-256 fingerprint
  per artifact, RPATH build-host leaks.
- Project readiness score; JSON, human text, HTML and SARIF (GitHub
  code scanning) output; mkifs image-manifest cross-check
  (--manifest: DT_NEEDED vs libraries the image ships); CI gates
  --expect-arch / --require-qnx / --fail-on-warning; composite
  GitHub Action (action.yml) + selftest workflow; exit codes 0/1/2.

## How we built it
Pure Python 3 standard library, single file. Tests build synthetic
ELF64 binaries with a real PT_DYNAMIC + DT_SYMTAB/DT_HASH +
section-header layout (32/32 pass), including .QNX_info, dynsym
QNX API symbols, manifest cross-check and a two-binary dependency
closure, plus the host Python binary as a Linux-interpreter
negative case (verdict not-qnx).

## Challenges
Translating DT_STRTAB virtual addresses to file offsets across
PT_LOAD segments; distinguishing QNX from Linux binaries that share
the same arch and libc name — solved with layered evidence instead
of any single string.

## Accomplishments
32/32 tests; demo project scores 100% readiness (10/10 checks) with
AArch64 + ldqnx + libpps correctly identified; runs anywhere
Python does. Renamed mid-hackathon after finding a same-name
project, and repositioned binary-first to stay distinct from
source-scanner and buildfile-linter entries.

## What's next
Real SDP-built artifact corpus, IFS image parsing beyond manifest
text, Momentics/CMake integration.

## Built with
python, elf, qnx-8.0, sarif

## Links
- Repo: https://github.com/YA0King/qnx-elf-check (public, MIT)
- Demo video: demo.mp4 re-rendered 2026-12-14 (new name, 32/32 tests, 32s) — upload to YouTube for Devpost embed.

## Demo video script (burned subtitles, 8 slides x ~4s)
1. QNX builds happen on a host. The mistakes that kill a submission are visible there.
2. Wrong arch, a Linux binary by mistake, a missing library, no license.
3. One command. Binary-first. Pure Python standard library. No SDP, no hardware.
4. It really parses ELF: headers, interpreter, dynamic section, QNX_info provenance.
5. Layered QNX evidence: ldqnx, target arch, pps and slog2, dependency closure.
6. Live result: one hundred percent ready, AArch64, ldqnx, libpps resolved.
7. JSON, HTML and SARIF for CI, and thirty-two of thirty-two tests passing.
8. qnx-elf-check. Is that artifact really QNX? Check it on the host.
