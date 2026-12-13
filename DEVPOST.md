# Devpost submission draft — QNX Global Hackathon
Category: Developer Tooling & Host Tools · Deadline: 2026-12-16 03:00 Beijing

## Project name
qnx-audit — catch QNX submission-killers on your host

## Tagline
One stdlib-only command that really parses your QNX ELF artifacts and
scores project readiness before you submit. No SDP, no hardware.

## Inspiration
QNX builds happen on a host, yet the failures that sink submissions —
wrong-arch artifact, a Linux binary uploaded by mistake, missing
license, a README that never names the QNX version/target/toolchain —
are all visible from the host. Nobody checks until a judge does.

## What it does
- Real ELF parsing: program headers, PT_INTERP, PT_DYNAMIC
  (DT_NEEDED/SONAME/RPATH/RUNPATH/FLAGS), 32/64-bit, both endians.
- QNX-specific checks: ldqnx interpreter, ld-linux mix-up warning,
  QNX 8.0 target arch, linked QNX libs (libc/libpps/libslog2…),
  API evidence (pps_/slog2_/ChannelCreate/MsgSend), RPATH host leaks.
- Project readiness score: license, README naming QNX version/target/
  toolchain, build file, plausible QNX artifact.
- JSON for CI, standalone HTML report, exit codes 0/1/2.

## How we built it
Pure Python 3 standard library, single file. Tests build synthetic
ELF64 binaries with a real PT_DYNAMIC layout (16/16 pass) plus audit
the host Python binary as a Linux-interpreter negative case.

## Challenges
Translating DT_STRTAB virtual addresses to file offsets across
PT_LOAD segments; distinguishing QNX from Linux binaries that share
the same arch and libc name.

## Accomplishments
16/16 tests; demo project scores 100% readiness with AArch64 +
ldqnx + libpps correctly identified; runs anywhere Python does.

## What's next
Section-header/symbol checks, QNX image (mkifs) manifest linting,
CI action wrapper.

## Built with
python, elf, qnx-8.0

## Links (fill after repo creation)
- Repo: https://github.com/YA0King/qnx-audit
- Demo video: demo.mp4 (36s, burned-in subtitles; upload to YouTube)

## Demo video script (burned subtitles, 8 slides x ~4s)
1. QNX builds happen on a host. The mistakes that kill a submission are visible there.
2. Wrong arch, a Linux binary by mistake, no license, an empty README.
3. One command. Pure Python standard library. No SDP, no hardware.
4. It really parses ELF: program headers, interpreter, dynamic section.
5. QNX checks: ldqnx, target arch, pps and slog2 evidence.
6. Live result: one hundred percent ready, AArch64, ldqnx, libpps linked.
7. JSON for CI, an HTML report, and sixteen of sixteen tests passing.
8. qnx-audit. Catch submission-killers on the host, in one command.
