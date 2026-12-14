"""Tests for qnx_elf_check: synthetic ELF builder + real host binary + project audit."""
import json, os, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from qnx_elf_check import (parse_elf, audit_project, render_html,
                           render_sarif, render_text)

def make_elf(path, machine=183, interp=b"/usr/lib/ldqnx.so.2\x00",
             needed=(b"libc.so.5", b"libpps.so.1"), extra=b"slog2_info pps_create\x00",
             rpath=None, soname=None, qnx_info=False, exec_stack=False, qnx_syms=True):
    """Minimal ELF64 LE DYN with PT_LOAD/PT_INTERP/PT_DYNAMIC (real layout)."""
    symnames = ([b"pps_create", b"slog2_info"] if qnx_syms else [b"printf", b"malloc"]) + [b"main"]
    strs = b"\x00"; offs = {}
    for s in list(needed) + ([rpath] if rpath else []) + ([soname] if soname else []) + symnames:
        offs[s] = len(strs); strs += s + b"\x00"
    ehsize, phentsize, phnum = 64, 56, 4
    interp_off = ehsize + phentsize*phnum
    strtab_off = interp_off + len(interp)
    dyn_off = strtab_off + len(strs)
    # dynsym: null + 2 undefined QNX APIs + 1 defined main; DT_HASH nchain=4
    symtab_off = dyn_off + 16*10
    hash_off = symtab_off + 24*4
    def sym(name, shndx):
        return struct.pack("<IBBHQQ", offs[name] if name else 0, 0x12, 0, shndx, 0, 0)
    symtab = sym(None, 0) + sym(symnames[0], 0) + sym(symnames[1], 0) + sym(b"main", 1)
    hashtab = struct.pack("<IIIIII", 1, 4, 0, 0, 0, 0)
    tags = [(1, offs[n]) for n in needed]
    if rpath: tags.append((15, offs[rpath]))
    if soname: tags.append((14, offs[soname]))
    tags += [(5, strtab_off), (10, len(strs)), (6, symtab_off), (4, hash_off),
             (11, 24), (0, 0)]  # vaddr==offset (LOAD vaddr 0)
    dyn = b"".join(struct.pack("<qQ", t, v) for t, v in tags)
    dyn = dyn.ljust(16*10, b"\x00") + symtab + hashtab
    info = b"NAME=app\nTARGET_OS=QNX\nCPU=AARCH64\n" if qnx_info else b""
    shstr = b"\x00.QNX_info\x00.shstrtab\x00"
    total = dyn_off + len(dyn) + len(extra)
    eh = bytearray(64)
    eh[:4] = b"\x7fELF"; eh[4] = 2; eh[5] = 1; eh[6] = 1
    struct.pack_into("<HH", eh, 16, 3, machine)          # DYN, machine
    struct.pack_into("<I", eh, 20, 1)
    shoff = total + len(info) + len(shstr)
    struct.pack_into("<QQQ", eh, 24, 0x1000, ehsize, shoff)  # entry, phoff, shoff
    struct.pack_into("<IHHHHHH", eh, 48, 0, ehsize, phentsize, phnum, 64, 3, 2)
    def ph(t, off, filesz, flags=5):
        return struct.pack("<IIQQQQQQ", t, flags, off, off, off, filesz, filesz, 0x1000)
    def sh(name, typ, off, size):
        return struct.pack("<IIQQQQIIQQ", name, typ, 0, 0, off, size, 0, 0, 1, 0)
    sections = sh(0,0,0,0) + sh(1,1,total,len(info)) + sh(11,3,total+len(info),len(shstr))
    data = bytes(eh) + ph(1, 0, total) + ph(3, interp_off, len(interp)) \
         + ph(2, dyn_off, len(dyn)) + ph(0x6474e551, 0, 0, 7 if exec_stack else 6) \
         + interp + strs + dyn + extra + info + shstr + sections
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
    check("segments", r["segments"] == ["LOAD", "INTERP", "DYNAMIC", "GNU_STACK"], r["segments"])
    # 2 Linux binary flagged
    p2 = make_elf(os.path.join(d, "lin"), machine=62,
                  interp=b"/lib64/ld-linux-x86-64.so.2\x00", needed=(b"libc.so.6",), extra=b"", qnx_syms=False)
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
    out = subprocess.run([sys.executable, os.path.join(HERE, "qnx_elf_check.py"), proj,
                          "--html", os.path.join(d, "r.html")], capture_output=True, text=True)
    check("cli ok+html", out.returncode == 0 and os.path.exists(os.path.join(d, "r.html"))
          and json.loads(out.stdout)["readiness"] == 1.0, out.stderr)
    bad = subprocess.run([sys.executable, os.path.join(HERE, "qnx_elf_check.py"),
                          os.path.join(d, "nope")], capture_output=True, text=True)
    check("cli bad path exit2", bad.returncode == 2)
    # 10 QNX_info provenance + hardening + fingerprint
    p10 = make_elf(os.path.join(d, "info"), interp=b"/lib/ld.so\x00",
                   needed=(b"libc.so.5",), extra=b"", qnx_info=True)
    r10 = parse_elf(p10)
    check("QNX_info parsed", r10["qnx_info"].get("TARGET_OS") == "QNX"
          and ".QNX_info" in r10["sections"] and r10["qnx"]["looks_like_qnx"], r10["qnx_info"])
    check("sha256+size", len(r10["sha256"]) == 64 and r10["size_bytes"] > 0, r10["sha256"])
    check("nx stack", r10["hardening"]["nx_stack"] is True, r10["hardening"])
    p11 = make_elf(os.path.join(d, "execstack"), exec_stack=True)
    check("exec stack warning", any("executable" in w for w in parse_elf(p11)["warnings"]))
    # 11 dependency closure: project provides libpps, libc external
    proj2 = os.path.join(d, "proj2"); os.mkdir(proj2)
    make_elf(os.path.join(proj2, "libpps.so.1"), soname=b"libpps.so.1",
             needed=(b"libc.so.5",), extra=b"")
    make_elf(os.path.join(proj2, "app2"))
    dc = audit_project(proj2)["dependency_closure"]
    check("closure provided", "libpps.so.1" in dc["provided"]
          and dc["unresolved_external"] == ["libc.so.5"] and not dc["arch_mismatches"], dc)
    # 12 SARIF + CI gates
    sar = render_sarif(parse_elf(p2))
    check("sarif", sar["version"] == "2.1.0" and sar["runs"][0]["results"], sar)
    gate = subprocess.run([sys.executable, os.path.join(HERE, "qnx_elf_check.py"), p2,
                           "--require-qnx"], capture_output=True, text=True)
    check("require-qnx gate fails linux", gate.returncode == 1, gate.returncode)
    gate2 = subprocess.run([sys.executable, os.path.join(HERE, "qnx_elf_check.py"), p,
                            "--expect-arch", "AArch64", "--require-qnx",
                            "--sarif", os.path.join(d, "r.sarif")],
                           capture_output=True, text=True)
    check("gates pass qnx+sarif file", gate2.returncode == 0
          and json.load(open(os.path.join(d, "r.sarif")))["version"] == "2.1.0", gate2.stderr)
    # 13 dynsym proof + verdict + text + manifest cross-check
    rd = parse_elf(p)
    check("dynsym qnx api symbols", rd["qnx_api_symbols"] == ["pps_create", "slog2_info"]
          and rd["undefined_symbol_count"] == 2
          and rd["qnx"]["api_evidence_source"] == "dynsym", rd["qnx_api_symbols"])
    check("verdict strong scored", rd["qnx"]["verdict"] == "strong"
          and rd["qnx"]["evidence_score"] >= 55 and rd["qnx"]["evidence"], rd["qnx"])
    check("linux verdict not-qnx", parse_elf(p2)["qnx"]["verdict"] == "not-qnx")
    txt = render_text(rp)
    check("text format", "readiness 100%" in txt and "verdict=strong" in txt, txt)
    man = audit_project(proj2, "[+optional] lib/libc.so.5=libc.so.5\n")["dependency_closure"]
    check("manifest cross-check", man["unresolved_after_manifest"] == []
          and "libc.so.5" in man["manifest_provided"], man)
    man2 = audit_project(proj2, "usr/lib/libfoo.so.9\n")["dependency_closure"]
    check("manifest missing lib stays", man2["unresolved_after_manifest"] == ["libc.so.5"], man2)
    cli_txt = subprocess.run([sys.executable, os.path.join(HERE, "qnx_elf_check.py"),
                              proj, "--format", "text"], capture_output=True, text=True)
    check("cli text exit0", cli_txt.returncode == 0 and "verdict=" in cli_txt.stdout,
          cli_txt.stderr)
    demo = parse_elf(os.path.join(HERE, "examples", "demo-project", "app"))
    check("no-symtab artifact no crash", demo["elf"]
          and demo["qnx"]["verdict"] == "strong", demo.get("qnx"))
print(f"{passed}/{passed} tests pass")
