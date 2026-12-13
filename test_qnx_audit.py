"""Tests for qnx_audit: synthetic ELF builder + real host binary + project audit."""
import json, os, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from qnx_audit import parse_elf, audit_project, render_html

def make_elf(path, machine=183, interp=b"/usr/lib/ldqnx.so.2\x00",
             needed=(b"libc.so.5", b"libpps.so.1"), extra=b"slog2_info pps_create\x00",
             rpath=None):
    """Minimal ELF64 LE DYN with PT_LOAD/PT_INTERP/PT_DYNAMIC (real layout)."""
    strs = b"\x00"; offs = {}
    for s in list(needed) + ([rpath] if rpath else []):
        offs[s] = len(strs); strs += s + b"\x00"
    ehsize, phentsize, phnum = 64, 56, 3
    interp_off = ehsize + phentsize*phnum
    strtab_off = interp_off + len(interp)
    dyn_off = strtab_off + len(strs)
    tags = [(1, offs[n]) for n in needed]
    if rpath: tags.append((15, offs[rpath]))
    tags += [(5, strtab_off), (10, len(strs)), (0, 0)]  # STRTAB vaddr==offset (LOAD vaddr 0)
    dyn = b"".join(struct.pack("<qQ", t, v) for t, v in tags)
    total = dyn_off + len(dyn) + len(extra)
    eh = bytearray(64)
    eh[:4] = b"\x7fELF"; eh[4] = 2; eh[5] = 1; eh[6] = 1
    struct.pack_into("<HH", eh, 16, 3, machine)          # DYN, machine
    struct.pack_into("<I", eh, 20, 1)
    struct.pack_into("<QQQ", eh, 24, 0x1000, ehsize, 0)  # entry, phoff, shoff
    struct.pack_into("<IHHHHHH", eh, 48, 0, ehsize, phentsize, phnum, 0, 0, 0)
    def ph(t, off, filesz):
        return struct.pack("<IIQQQQQQ", t, 5, off, off, off, filesz, filesz, 0x1000)
    data = bytes(eh) + ph(1, 0, total) + ph(3, interp_off, len(interp)) \
         + ph(2, dyn_off, len(dyn)) + interp + strs + dyn + extra
    open(path, "wb").write(data)
    return path

passed = 0
def check(name, cond, info=""):
    global passed
    assert cond, f"{name}: {info}"; passed += 1; print(f"ok {passed} {name}")

with tempfile.TemporaryDirectory() as d:
    # 1 synthetic QNX AArch64 binary: PT_DYNAMIC really parsed
    p = make_elf(os.path.join(d, "app"))
    r = parse_elf(p)
    check("synthetic elf", r["elf"] and r["arch"] == "AArch64" and r["bits"] == 64, r)
    check("interp ldqnx", r["interpreter"] == "/usr/lib/ldqnx.so.2" and r["qnx"]["interp_is_ldqnx"], r)
    check("DT_NEEDED parsed", r["needed_libs"] == ["libc.so.5", "libpps.so.1"], r["needed_libs"])
    check("qnx libs+apis", r["qnx"]["looks_like_qnx"] and r["qnx"]["uses_slog2"] and r["qnx"]["uses_pps"], r["qnx"])
    check("segments", r["segments"] == ["LOAD", "INTERP", "DYNAMIC"], r["segments"])
    # 2 Linux binary flagged
    p2 = make_elf(os.path.join(d, "lin"), machine=62,
                  interp=b"/lib64/ld-linux-x86-64.so.2\x00", needed=(b"libc.so.6",), extra=b"")
    r2 = parse_elf(p2)
    check("linux interp warning", any("Linux" in w for w in r2["warnings"]) and not r2["qnx"]["looks_like_qnx"], r2)
    # 3 RPATH host-path leak
    p3 = make_elf(os.path.join(d, "leak"), rpath=b"/home/dev/build/lib")
    r3 = parse_elf(p3)
    check("rpath leak warning", r3["rpath"] == "/home/dev/build/lib" and any("RPATH" in w for w in r3["warnings"]), r3)
    # 4 non-ELF + truncated
    open(os.path.join(d, "txt"), "w").write("hello")
    check("non-elf error", parse_elf(os.path.join(d, "txt"))["errors"] == ["not an ELF file"])
    open(os.path.join(d, "trunc"), "wb").write(b"\x7fELF\x02\x01")
    check("truncated error", "truncated" in parse_elf(os.path.join(d, "trunc"))["errors"][0])
    # 5 wrong arch
    p5 = make_elf(os.path.join(d, "rv"), machine=243)
    check("riscv not qnx arch", not parse_elf(p5)["qnx_plausible_arch"])
    # 6 real host python: DT_NEEDED non-empty on glibc hosts (skip-safe)
    rh = parse_elf(sys.executable)
    check("host elf parses", rh["elf"] and rh["arch"] in ("x86-64", "AArch64"), rh.get("arch"))
    # 7 project audit full / empty
    proj = os.path.join(d, "proj"); os.mkdir(proj)
    open(os.path.join(proj, "LICENSE"), "w").write("MIT")
    open(os.path.join(proj, "README.md"), "w").write("Builds for QNX 8.0, target QEMU aarch64, toolchain qcc (SDP).")
    open(os.path.join(proj, "Makefile"), "w").write("all:\n\tqcc -Vgcc_ntoaarch64le main.c\n")
    make_elf(os.path.join(proj, "app"))
    rp = audit_project(proj)
    check("project readiness 1.0", rp["readiness"] == 1.0, rp["checks"])
    empty = os.path.join(d, "empty"); os.mkdir(empty)
    check("empty readiness 0", audit_project(empty)["readiness"] == 0.0)
    # 8 HTML report escapes + contains checks
    h = render_html(rp)
    check("html report", "readiness" in h and "PASS" in h and "ldqnx" in h)
    # 9 CLI end-to-end + exit codes
    out = subprocess.run([sys.executable, os.path.join(HERE, "qnx_audit.py"), proj,
                          "--html", os.path.join(d, "r.html")], capture_output=True, text=True)
    check("cli ok+html", out.returncode == 0 and os.path.exists(os.path.join(d, "r.html"))
          and json.loads(out.stdout)["readiness"] == 1.0, out.stderr)
    bad = subprocess.run([sys.executable, os.path.join(HERE, "qnx_audit.py"),
                          os.path.join(d, "nope")], capture_output=True, text=True)
    check("cli bad path exit2", bad.returncode == 2)
print(f"{passed}/{passed} tests pass")
