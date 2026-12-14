#!/usr/bin/env python3
"""qnx-elf-check: host tool that checks QNX 8.0 project artifacts before submission.

Real ELF parsing (program headers, PT_INTERP, PT_DYNAMIC with DT_NEEDED /
DT_SONAME / DT_RPATH / DT_RUNPATH / DT_FLAGS), QNX-specific checks
(ldqnx interpreter, libc/pps/slog2 usage, plausible target arch), and
project readiness (license, README naming QNX version/target/toolchain).
Pure stdlib; runs on Linux/macOS/Windows hosts. No QNX SDP required.

Usage:
    python3 qnx_elf_check.py <binary-or-project-dir> [--html report.html]
Exit code: 0 = no errors, 1 = errors found, 2 = bad input.
"""
import argparse, hashlib, html, json, os, struct, sys

MACHINES = {3:"x86",62:"x86-64",40:"ARM",183:"AArch64",243:"RISC-V",20:"PPC",21:"PPC64"}
QNX_ARCH = {"x86-64","AArch64","ARM"}
QNX_LIBS = {"libc.so","libpps.so","libslog2.so","libsocket.so","libm.so",
            "libpthread.so","libdl.so","librt.so","libstdc++.so"}
PT = {0:"NULL",1:"LOAD",2:"DYNAMIC",3:"INTERP",4:"NOTE",6:"PHDR",7:"TLS",
      0x6474e550:"GNU_EH_FRAME",0x6474e551:"GNU_STACK",0x6474e552:"GNU_RELRO"}
DT = {0:"NULL",1:"NEEDED",14:"SONAME",15:"RPATH",29:"RUNPATH",30:"FLAGS",
      10:"STRSZ",5:"STRTAB",6:"SYMTAB",3:"PLTGOT",2:"PLTRELSZ",4:"HASH",
      11:"SYMENT",22:"TEXTREL",0x6ffffef5:"GNU_HASH",0x6ffffffb:"FLAGS_1"}
QNX_APIS = ("pps_","slog2_","ChannelCreate","MsgSend","MsgReceive",
            "name_attach","ConnectAttach","InterruptAttach")
ET = {0:"NONE",1:"REL",2:"EXEC",3:"DYN",4:"CORE"}

def _cstr(data, off):
    if off < 0 or off >= len(data): return None
    end = data.find(b"\x00", off)
    if end < 0: return None
    return data[off:end].decode("utf-8", "replace")

def parse_elf(path):
    with open(path, "rb") as f: data = f.read()
    r = {"file": path, "elf": False, "errors": [], "warnings": []}
    if data[:4] != b"\x7fELF":
        r["errors"].append("not an ELF file"); return r
    if len(data) < 64:
        r["errors"].append("truncated ELF header"); return r
    r["elf"] = True
    cls, endian, version = data[4], data[5], data[6]
    fmt = "<" if endian == 1 else ">"
    is64 = cls == 2
    r.update(bits=64 if is64 else 32, endian="little" if endian == 1 else "big",
             elf_version=version, osabi=data[7])
    etype, machine = struct.unpack_from(fmt+"HH", data, 16)
    r["type"] = ET.get(etype, f"type-{etype}")
    r["arch"] = MACHINES.get(machine, f"machine-{machine}")
    r["qnx_plausible_arch"] = r["arch"] in QNX_ARCH
    if not r["qnx_plausible_arch"]:
        r["warnings"].append(f"arch {r['arch']} is not a QNX 8.0 target (x86-64/AArch64/ARM)")
    if is64:
        entry, phoff, shoff = struct.unpack_from(fmt+"QQQ", data, 24)
        ehsize, phentsize, phnum = struct.unpack_from(fmt+"HHH", data, 52)
    else:
        entry, phoff, shoff = struct.unpack_from(fmt+"III", data, 24)
        ehsize, phentsize, phnum = struct.unpack_from(fmt+"HHH", data, 40)
    r["entry"] = hex(entry)
    interp, dyn_off, dyn_filesz, segments = None, None, 0, []
    loads = []
    segment_flags = {}
    rwx_load = False
    for i in range(min(phnum, 256)):
        off = phoff + i*phentsize
        if off + phentsize > len(data): break
        if is64:
            p_type, p_flags, p_offset, p_vaddr, _pa, p_filesz, _ms, _al = \
                struct.unpack_from(fmt+"IIQQQQQQ", data, off)
        else:
            p_type, p_offset, p_vaddr, _pa, p_filesz, _ms, p_flags, _al = \
                struct.unpack_from(fmt+"IIIIIIII", data, off)
        segments.append(PT.get(p_type, hex(p_type)))
        segment_flags[PT.get(p_type, hex(p_type))] = p_flags
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))
            if p_flags & 7 == 7: rwx_load = True
        if p_type == 3: interp = _cstr(data, p_offset)
        if p_type == 2: dyn_off, dyn_filesz = p_offset, p_filesz
    # Section headers: names via shstrtab; QNX toolchains may embed a
    # QNX_info section (KEY=value build provenance: TARGET_OS, CPU, ...).
    sections, qnx_info = [], {}
    try:
        if is64:
            shentsize, shnum, shstrndx = struct.unpack_from(fmt+"HHH", data, 58)
        else:
            shentsize, shnum, shstrndx = struct.unpack_from(fmt+"HHH", data, 46)
        raw = []
        for i in range(min(shnum, 512)):
            o = shoff + i*shentsize
            if not shoff or o + shentsize > len(data): break
            if is64:
                nm, typ, _fl, _ad, off, size = struct.unpack_from(fmt+"IIQQQQ", data, o)[:6]
            else:
                nm, typ, _fl, _ad, off, size = struct.unpack_from(fmt+"IIIIII", data, o)
            raw.append((nm, typ, off, size))
        strbase = raw[shstrndx][2] if 0 <= shstrndx < len(raw) else None
        for nm, typ, off, size in raw:
            name = _cstr(data, strbase + nm) if strbase is not None else None
            if name: sections.append(name)
            if name and "qnx_info" in name.lower() and off + size <= len(data):
                for line in data[off:off+size].decode("utf-8", "replace").splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1); qnx_info[k.strip()] = v.strip()
    except (struct.error, IndexError):
        pass
    r["sections"] = sections
    r["qnx_info"] = qnx_info
    r["sha256"] = hashlib.sha256(data).hexdigest()
    r["size_bytes"] = len(data)
    r["segments"] = segments
    r["interpreter"] = interp
    needed, soname, rpath, runpath, flags = [], None, None, None, None
    if dyn_off is not None:
        entsz = 16 if is64 else 8
        tags, strtab_vaddr = [], None
        for j in range(dyn_filesz // entsz if dyn_filesz else 0):
            o = dyn_off + j*entsz
            if o + entsz > len(data): break
            if is64: tag, val = struct.unpack_from(fmt+"qQ", data, o)
            else:    tag, val = struct.unpack_from(fmt+"iI", data, o)
            tags.append((tag, val))
            if tag == 5: strtab_vaddr = val
            if tag == 0: break
        def v2o(v):
            for va, po, fs in loads:
                if va <= v < va + max(fs, 1): return po + (v - va)
            return v if v < len(data) else None
        strtab_off = v2o(strtab_vaddr) if strtab_vaddr is not None else None
        for tag, val in tags:
            name = DT.get(tag)
            if name in ("NEEDED","SONAME","RPATH","RUNPATH") and strtab_off is not None:
                s = _cstr(data, strtab_off + val)
                if name == "NEEDED" and s: needed.append(s)
                elif name == "SONAME": soname = s
                elif name == "RPATH": rpath = s
                elif name == "RUNPATH": runpath = s
            if name == "FLAGS": flags = val
    # Dynsym-level API evidence: undefined symbols the loader must resolve.
    # Count comes from DT_HASH nchain, else DT_GNU_HASH bucket/chain walk.
    undef_syms, flags1, textrel = [], None, False
    if dyn_off is not None:
        tagmap = {}
        for tag, val in tags: tagmap.setdefault(tag, val)
        flags1 = tagmap.get(0x6ffffffb); textrel = 22 in tagmap
        def _off(v):
            if v is None: return None
            for va, po, fs in loads:
                if va <= v < va + max(fs, 1): return po + (v - va)
            return v if v is not None and v < len(data) else None
        sym_off = _off(tagmap.get(6)); syment = tagmap.get(11) or (24 if is64 else 16)
        count = 0
        try:
            if 4 in tagmap:
                count = struct.unpack_from(fmt+"I", data, _off(tagmap[4]) + 4)[0]
            elif 0x6ffffef5 in tagmap:
                go = _off(tagmap[0x6ffffef5])
                nbuck, symoff, bloom = struct.unpack_from(fmt+"III", data, go)
                buck = go + 16 + bloom * (8 if is64 else 4)
                last = max(struct.unpack_from(fmt+"I", data, buck + 4*i)[0]
                           for i in range(min(nbuck, 65536))) if nbuck else 0
                if last >= symoff:
                    chain = buck + 4*nbuck + 4*(last - symoff); count = last + 1
                    while chain + 4 <= len(data) and count < 100000:
                        if struct.unpack_from(fmt+"I", data, chain)[0] & 1: break
                        chain += 4; count += 1
        except (struct.error, TypeError, ValueError):
            count = 0
        if sym_off is not None and strtab_off is not None:
            for i in range(min(count, 100000)):
                o = sym_off + i*syment
                if o + syment > len(data): break
                try:
                    if is64:
                        nm, _info, _oth, shndx = struct.unpack_from(fmt+"IBBH", data, o)
                    else:
                        nm, _val, _sz, _info, _oth, shndx = \
                            struct.unpack_from(fmt+"IIIBBH", data, o)
                except struct.error: break
                if shndx == 0 and nm:
                    s = _cstr(data, strtab_off + nm)
                    if s: undef_syms.append(s)
    r["undefined_symbol_count"] = len(undef_syms)
    r["qnx_api_symbols"] = sorted({s for s in undef_syms
                                    if s.startswith(QNX_APIS)})
    r["dynamic_flags_1"] = flags1
    r.update(needed_libs=needed, soname=soname, rpath=rpath, runpath=runpath,
             dynamic_flags=flags, has_dynamic=dyn_off is not None)
    q = {}
    q["interp_is_ldqnx"] = bool(interp and "ldqnx" in interp)
    q["interp_mentions_qnx"] = bool(interp and "qnx" in interp.lower())
    base = [os.path.basename(n) for n in needed]
    q["links_libc"] = any(b.startswith("libc.so") for b in base)
    q["qnx_libs"] = sorted({b for b in base if b in QNX_LIBS or
                            any(b.startswith(x[:-3]) for x in QNX_LIBS)})
    # Prefer dynsym proof; substring scan is only a labelled weak fallback
    # for stripped artifacts with no usable symbol table.
    q["api_evidence_source"] = "dynsym" if undef_syms else "substring-fallback"
    for api in QNX_APIS:
        key = "uses_" + api.rstrip("_")
        q[key] = (any(s.startswith(api) for s in undef_syms) if undef_syms
                  else api.encode() in data)
    q["looks_like_qnx"] = bool(q["interp_is_ldqnx"] or q["interp_mentions_qnx"]
                               or any(b.startswith(("libpps.so","libslog2.so"))
                                      for b in q["qnx_libs"]))
    if qnx_info.get("TARGET_OS", "").upper() == "QNX":
        q["qnx_info_target_os"] = True
        q["looks_like_qnx"] = True
    else:
        q["qnx_info_target_os"] = False
    if r["qnx_api_symbols"]:
        q["looks_like_qnx"] = True
    # Transparent evidence score: every point is named, nothing hidden.
    evidence, score = [], 0
    if q["interp_is_ldqnx"]: evidence.append("ldqnx interpreter (+40)"); score += 40
    if q["qnx_info_target_os"]: evidence.append(".QNX_info TARGET_OS=QNX (+30)"); score += 30
    if any(b.startswith(("libpps.so","libslog2.so")) for b in q["qnx_libs"]):
        evidence.append("links libpps/libslog2 (+15)"); score += 15
    if r["qnx_api_symbols"]:
        evidence.append(f"QNX API undefined symbols {r['qnx_api_symbols'][:4]} (+15)")
        score += 15
    if interp and "ld-linux" in interp:
        evidence.append("ld-linux interpreter: Linux mix-up (verdict forced)")
        q["verdict"] = "not-qnx"
    else:
        q["verdict"] = ("strong" if score >= 40 else "moderate" if score >= 15
                        else "weak" if score else "none")
    q["evidence_score"] = score; q["evidence"] = evidence
    r["qnx"] = q
    stack_flags = segment_flags.get("GNU_STACK")
    r["hardening"] = {
        "nx_stack": None if stack_flags is None else not bool(stack_flags & 1),
        "relro": "GNU_RELRO" in segment_flags,
        "pie_or_shared": r["type"] == "DYN",
        "bind_now": bool(flags and flags & 0x8) or bool(flags1 and flags1 & 0x1),
        "rwx_load_segment": rwx_load,
        "textrel": textrel,
    }
    if rwx_load: r["warnings"].append("PT_LOAD segment is RWX (writable+executable)")
    if textrel: r["warnings"].append("DT_TEXTREL present (text relocations)")
    if stack_flags is None and r["type"] in ("DYN","EXEC"):
        r["warnings"].append("no GNU_STACK segment (stack executability unknown)")
    if stack_flags is not None and stack_flags & 1:
        r["warnings"].append("GNU_STACK is executable (NX off)")
    if r["type"] == "EXEC" and not interp:
        r["warnings"].append("EXEC with no PT_INTERP (static or freestanding?)")
    if interp and not q["interp_mentions_qnx"] and "ld-linux" in interp:
        r["warnings"].append(f"interpreter {interp} looks like Linux, not QNX ldqnx")
    if rpath and ("/home/" in rpath or "/Users/" in rpath):
        r["warnings"].append(f"RPATH leaks build-host path: {rpath}")
    return r

def audit_project(root, manifest_text=None):
    files = [os.path.relpath(os.path.join(d, f), root)
             for d, _, fs in os.walk(root) for f in fs
             if ".git" not in d.split(os.sep)]
    checks = {}
    checks["license"] = any(os.path.basename(f).upper().startswith(("LICENSE","COPYING")) for f in files)
    readme = " ".join(open(os.path.join(root, f), errors="ignore").read()
                      for f in files if os.path.basename(f).lower().startswith("readme"))
    low = readme.lower()
    checks["readme_mentions_qnx"] = "qnx" in low
    checks["readme_names_version"] = any(v in low for v in ("qnx 8","qnx8","8.0","7.1"))
    checks["readme_names_target"] = any(t in low for t in ("qemu","raspberry","aarch64","x86_64","arm"))
    checks["readme_names_toolchain"] = any(t in low for t in ("qcc","gcc","clang","toolchain","momentics","sdp"))
    checks["has_build_file"] = any(os.path.basename(f) in
        ("Makefile","makefile","CMakeLists.txt","common.mk","Makefile.mk") or
        f.endswith((".mk",".qnx")) for f in files)
    bins = []
    for f in files:
        p = os.path.join(root, f)
        try:
            with open(p, "rb") as fh:
                if fh.read(4) == b"\x7fELF": bins.append(parse_elf(p))
        except OSError: pass
    checks["has_elf_artifact"] = bool(bins)
    checks["artifact_qnx_arch"] = bool(bins) and all(b["qnx_plausible_arch"] for b in bins)
    provided = {}
    for b in bins:
        for name in filter(None, [b.get("soname"), os.path.basename(b["file"])]):
            provided[name] = b
    missing, arch_mismatch = [], []
    for b in bins:
        for lib in b.get("needed_libs", []):
            dep = provided.get(lib)
            if dep is None:
                if lib not in missing: missing.append(lib)
            elif dep["arch"] != b["arch"] or dep["bits"] != b["bits"]:
                arch_mismatch.append(f"{os.path.basename(b['file'])} ({b['arch']}) -> {lib} ({dep['arch']})")
    arches = sorted({b["arch"] for b in bins})
    checks["single_target_arch"] = bool(bins) and len(arches) == 1
    checks["deps_resolved_in_project"] = bool(bins) and not arch_mismatch
    score = sum(checks.values())/len(checks) if checks else 0
    closure = {"provided": sorted(provided),
               "unresolved_external": sorted(missing),
               "arch_mismatches": arch_mismatch, "arches": arches}
    if manifest_text is not None:
        # mkifs .build / image manifest cross-check: which DT_NEEDED libs
        # does the target image actually ship?
        import re
        shipped = sorted({os.path.basename(t) for t in
                          re.findall(r"[\w./+-]+\.so(?:\.\d+)*", manifest_text)})
        closure["manifest_provided"] = shipped
        closure["unresolved_after_manifest"] = sorted(set(missing) - set(shipped))
    return {"root": root, "checks": checks, "readiness": round(score, 2),
            "binaries": bins, "file_count": len(files),
            "dependency_closure": closure}

def render_text(result):
    lines = []
    if "checks" in result:
        lines.append(f"qnx-elf-check: {result['root']}  readiness "
                     f"{result['readiness']:.0%} "
                     f"({sum(result['checks'].values())}/{len(result['checks'])})")
        for k, v in result["checks"].items():
            lines.append(f"  [{'PASS' if v else 'MISS'}] {k}")
        dc = result["dependency_closure"]
        lines.append(f"  deps unresolved external: "
                     f"{', '.join(dc['unresolved_external']) or 'none'}")
        if "unresolved_after_manifest" in dc:
            lines.append(f"  deps unresolved after image manifest: "
                         f"{', '.join(dc['unresolved_after_manifest']) or 'none'}")
        bins = result["binaries"]
    else:
        bins = [result]
    for b in bins:
        q = b.get("qnx", {})
        lines.append(f"{b['file']}: {b.get('arch')} {b.get('bits')}-bit "
                     f"{b.get('type')} interp={b.get('interpreter')}")
        lines.append(f"  verdict={q.get('verdict')} score={q.get('evidence_score')} "
                     f"evidence={'; '.join(q.get('evidence', [])) or 'none'}")
        lines.append(f"  needed={', '.join(b.get('needed_libs', [])) or 'none'} "
                     f"qnx_api_symbols={', '.join(b.get('qnx_api_symbols', [])) or 'none'}")
        for w in b.get("warnings", []): lines.append(f"  WARN {w}")
        for e in b.get("errors", []): lines.append(f"  ERROR {e}")
    return "\n".join(lines)

def render_html(result):
    def esc(x): return html.escape(str(x))
    if "checks" in result:
        rows = "".join(
            f"<tr><td>{esc(k)}</td><td class='{'ok' if v else 'bad'}'>{'PASS' if v else 'MISSING'}</td></tr>"
            for k, v in result["checks"].items())
        body = (f"<h1>qnx-elf-check report</h1><p>Project: <code>{esc(result['root'])}</code>"
                f" · readiness <b>{result['readiness']:.0%}</b></p><table>{rows}</table>")
        bins = result["binaries"]
    else:
        body = "<h1>qnx-elf-check report</h1>"; bins = [result]
    for b in bins:
        body += (f"<h2>{esc(b['file'])}</h2><ul>"
                 f"<li>arch: {esc(b.get('arch'))} ({b.get('bits')}-bit {esc(b.get('endian'))}) type {esc(b.get('type'))}</li>"
                 f"<li>interpreter: <code>{esc(b.get('interpreter'))}</code></li>"
                 f"<li>needed: {esc(', '.join(b.get('needed_libs', [])) or '—')}</li>"
                 f"<li>looks_like_qnx: <b>{esc(b.get('qnx',{}).get('looks_like_qnx'))}</b></li>"
                 + "".join(f"<li class='warn'>⚠ {esc(w)}</li>" for w in b.get("warnings", []))
                 + "".join(f"<li class='bad'>✖ {esc(e)}</li>" for e in b.get("errors", []))
                 + "</ul>")
    return ("<!doctype html><meta charset=utf-8><title>qnx-elf-check</title>"
            "<style>body{font-family:system-ui;margin:2rem;max-width:52rem}"
            "table{border-collapse:collapse}td{border:1px solid #ccc;padding:.3rem .6rem}"
            ".ok{color:#0a7d2c}.bad{color:#c00}.warn{color:#b26a00}</style>" + body)

def render_sarif(result):
    bins = result.get("binaries", [result]); rules, results = {}, []
    for b in bins:
        for level, msgs in (("error", b.get("errors", [])), ("warning", b.get("warnings", []))):
            for m in msgs:
                rid = "QNXELF001" if level == "error" else "QNXELF002"
                rules[rid] = {"id": rid, "name": rid,
                              "shortDescription": {"text": f"qnx-elf-check {level}"}}
                results.append({"ruleId": rid, "level": level,
                    "message": {"text": m},
                    "locations": [{"physicalLocation": {"artifactLocation":
                        {"uri": b["file"]}}}]})
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "qnx-elf-check",
                "informationUri": "https://github.com/YA0King/qnx-elf-check",
                "rules": list(rules.values())}}, "results": results}]}

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("path"); ap.add_argument("--html", metavar="FILE")
    ap.add_argument("--sarif", metavar="FILE", help="write SARIF for GitHub code scanning")
    ap.add_argument("--expect-arch", choices=sorted(QNX_ARCH),
                    help="fail if any ELF is not this arch")
    ap.add_argument("--require-qnx", action="store_true",
                    help="fail if any ELF lacks QNX evidence (ldqnx/QNX_info/pps/slog2)")
    ap.add_argument("--fail-on-warning", action="store_true",
                    help="CI gate: warnings also exit 1")
    ap.add_argument("--format", choices=("json","text"), default="json",
                    help="stdout format (default json)")
    ap.add_argument("--manifest", metavar="FILE",
                    help="mkifs .build/image manifest: cross-check DT_NEEDED "
                         "against libraries the target image ships")
    a = ap.parse_args()
    if not os.path.exists(a.path):
        print(f"no such path: {a.path}", file=sys.stderr); sys.exit(2)
    manifest = open(a.manifest, errors="ignore").read() if a.manifest else None
    result = (audit_project(a.path, manifest) if os.path.isdir(a.path)
              else parse_elf(a.path))
    print(render_text(result) if a.format == "text"
          else json.dumps(result, indent=2))
    if a.html:
        open(a.html, "w").write(render_html(result))
        print(f"HTML report: {a.html}", file=sys.stderr)
    if a.sarif:
        open(a.sarif, "w").write(json.dumps(render_sarif(result), indent=2))
        print(f"SARIF report: {a.sarif}", file=sys.stderr)
    bins = result.get("binaries", [result])
    errs = sum(len(b.get("errors", [])) for b in bins)
    warns = sum(len(b.get("warnings", [])) for b in bins)
    if a.expect_arch:
        errs += sum(1 for b in bins if b.get("arch") != a.expect_arch)
    if a.require_qnx:
        errs += sum(1 for b in bins if not b.get("qnx", {}).get("looks_like_qnx"))
    if a.fail_on_warning:
        errs += warns
    sys.exit(1 if errs else 0)
