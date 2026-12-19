"""Offline & Windows-native tests for pedep."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest

from pedep.__main__ import main as cli_main
from pedep.apiset import ApiSetResolver, classify_dll, parse_apiset_section
from pedep.bundler import bundle_binary
from pedep.inspector import detect_kind, inspect_target, render_tree, verify_target
from pedep.pe import PeError, _decode_manifest, inspect_pe, parse_pe, parse_pe_bytes
from pedep.resolver import analyze_dependencies, verify_binary


def _make_pe64(
    machine: int = 0x8664,
    is_dll: bool = False,
    imports: dict[str, list[str | int]] | None = None,
    delay_imports: dict[str, list[str]] | None = None,
    exports: list[tuple[str | None, int, str | None]] | None = None,
    manifest_xml: str = "",
    apiset_sec: bytes | None = None,
) -> bytes:
    """Build a valid minimal PE32+ image in memory with .rdata/.edata/.rsrc sections."""
    is_64 = machine != 0x014C
    magic = 0x20B if is_64 else 0x10B
    ptr_size = 8 if is_64 else 4
    ptr_fmt = "<Q" if is_64 else "<I"
    ord_flag = (1 << 63) if is_64 else (1 << 31)

    sec_rva = 0x1000
    rdata = bytearray()

    def put_bytes(b: bytes) -> int:
        rva = sec_rva + len(rdata)
        rdata.extend(b)
        while len(rdata) % 4:
            rdata.append(0)
        return rva

    imp_rva = imp_sz = 0
    if imports:
        descs: list[tuple[int, int, int]] = []
        for dll, syms in imports.items():
            name_rva = put_bytes(dll.encode("ascii") + b"\x00")
            thunk_vals: list[int] = []
            for s in syms:
                if isinstance(s, int):
                    thunk_vals.append(ord_flag | s)
                else:
                    hn_rva = put_bytes(b"\x00\x00" + s.encode("ascii") + b"\x00")
                    thunk_vals.append(hn_rva)
            thunk_vals.append(0)
            ilt_rva = put_bytes(b"".join(struct.pack(ptr_fmt, v) for v in thunk_vals))
            iat_rva = put_bytes(b"".join(struct.pack(ptr_fmt, v) for v in thunk_vals))
            descs.append((ilt_rva, name_rva, iat_rva))
        imp_rva = sec_rva + len(rdata)
        for ilt_rva, name_rva, iat_rva in descs:
            rdata.extend(struct.pack("<IIIII", ilt_rva, 0, 0, name_rva, iat_rva))
        rdata.extend(b"\x00" * 20)
        imp_sz = (len(descs) + 1) * 20

    delay_rva = delay_sz = 0
    if delay_imports:
        ddescs: list[tuple[int, int]] = []
        for dll, syms in delay_imports.items():
            name_rva = put_bytes(dll.encode("ascii") + b"\x00")
            vals = [put_bytes(b"\x00\x00" + s.encode("ascii") + b"\x00") for s in syms] + [0]
            int_rva = put_bytes(b"".join(struct.pack(ptr_fmt, v) for v in vals))
            ddescs.append((name_rva, int_rva))
        delay_rva = sec_rva + len(rdata)
        for name_rva, int_rva in ddescs:
            rdata.extend(struct.pack("<IIIIIIII", 1, name_rva, 0, 0, int_rva, 0, 0, 0))
        rdata.extend(b"\x00" * 32)
        delay_sz = (len(ddescs) + 1) * 32

    exp_rva = exp_sz = 0
    if exports:
        base_ord = min(o for _, o, _ in exports)
        max_ord = max(o for _, o, _ in exports)
        n_funcs = max_ord - base_ord + 1
        func_rvas = [0] * n_funcs
        named: list[tuple[str, int]] = []
        fwd_entries: list[tuple[int, bytes]] = []
        # Reserve space at end of export table for forwarded strings so RVA stays within [exp_rva, exp_rva+exp_sz)
        temp_fwd: list[bytes] = []
        for name, ord_v, fwd in exports:
            idx = ord_v - base_ord
            if fwd:
                temp_fwd.append(fwd.encode("ascii") + b"\x00")
                func_rvas[idx] = -len(temp_fwd)  # placeholder
            else:
                func_rvas[idx] = sec_rva  # valid non-zero RVA outside export dir
            if name:
                named.append((name, idx))
        named.sort(key=lambda x: x[0])
        name_rvas = [put_bytes(n.encode("ascii") + b"\x00") for n, _ in named]

        exp_rva = sec_rva + len(rdata)
        hdr_off = len(rdata)
        rdata.extend(b"\x00" * 40)
        af_rva = sec_rva + len(rdata)
        fwd_start = af_rva + n_funcs * 4 + len(named) * 6
        cur_fwd_rva = fwd_start
        fwd_blob = bytearray()
        for f_b in temp_fwd:
            fwd_entries.append((cur_fwd_rva, f_b))
            cur_fwd_rva += len(f_b)
            fwd_blob.extend(f_b)
        for v in func_rvas:
            rva_val = fwd_entries[(-v) - 1][0] if v < 0 else v
            rdata.extend(struct.pack("<I", rva_val))
        an_rva = sec_rva + len(rdata)
        for nr in name_rvas:
            rdata.extend(struct.pack("<I", nr))
        ao_rva = sec_rva + len(rdata)
        for _, idx in named:
            rdata.extend(struct.pack("<H", idx))
        rdata.extend(fwd_blob)
        exp_sz = (sec_rva + len(rdata)) - exp_rva
        struct.pack_into(
            "<IIHHIIIIIII",
            rdata,
            hdr_off,
            0, 0, 0, 0, sec_rva, base_ord, n_funcs, len(named), af_rva, an_rva, ao_rva,
        )

    res_rva = res_sz = 0
    if manifest_xml:
        res_rva = sec_rva + len(rdata)
        # root dir (1 id entry: 24) -> name dir (1 id entry: 1) -> lang dir (1 id entry: 1033) -> leaf -> xml
        xml_b = manifest_xml.encode("utf-8")
        # Layout offsets relative to res_rva:
        # 0: root (16+8=24), 24: type24 dir (24), 48: lang dir (24), 72: leaf (16), 88: xml
        rdata.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1))
        rdata.extend(struct.pack("<II", 24, 0x80000000 | 24))
        rdata.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1))
        rdata.extend(struct.pack("<II", 1, 0x80000000 | 48))
        rdata.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1))
        rdata.extend(struct.pack("<II", 1033, 72))
        rdata.extend(struct.pack("<IIII", res_rva + 88, len(xml_b), 65001, 0))
        rdata.extend(xml_b)
        res_sz = (sec_rva + len(rdata)) - res_rva

    sections: list[tuple[bytes, int, bytes]] = [(b".rdata\x00\x00", sec_rva, bytes(rdata))]
    if apiset_sec is not None:
        api_va = 0x10000
        sections.append((b".apiset\x00", api_va, apiset_sec))

    # Build headers
    e_lfanew = 0x80
    opt_size = 240 if is_64 else 224
    headers_raw_size = 0x400
    out = bytearray(headers_raw_size)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, e_lfanew)
    out[e_lfanew: e_lfanew + 4] = b"PE\x00\x00"
    chars = 0x2022 if is_dll else 0x0022
    struct.pack_into("<HHIIIHH", out, e_lfanew + 4, machine, len(sections), 0, 0, 0, opt_size, chars)
    opt_off = e_lfanew + 24
    struct.pack_into("<H", out, opt_off, magic)
    struct.pack_into("<I", out, opt_off + 16, sec_rva)
    if is_64:
        struct.pack_into("<Q", out, opt_off + 24, 0x140000000)
        struct.pack_into("<I", out, opt_off + 60, headers_raw_size)
        struct.pack_into("<HH", out, opt_off + 68, 3, 0x8160)
        struct.pack_into("<I", out, opt_off + 108, 16)
        dirs_off = opt_off + 112
    else:
        struct.pack_into("<I", out, opt_off + 28, 0x400000)
        struct.pack_into("<I", out, opt_off + 60, headers_raw_size)
        struct.pack_into("<HH", out, opt_off + 68, 3, 0x8140)
        struct.pack_into("<I", out, opt_off + 92, 16)
        dirs_off = opt_off + 96
    struct.pack_into("<II", out, dirs_off + 0 * 8, exp_rva, exp_sz)
    struct.pack_into("<II", out, dirs_off + 1 * 8, imp_rva, imp_sz)
    struct.pack_into("<II", out, dirs_off + 2 * 8, res_rva, res_sz)
    struct.pack_into("<II", out, dirs_off + 13 * 8, delay_rva, delay_sz)

    sec_hdr_off = opt_off + opt_size
    cur_raw = headers_raw_size
    body = bytearray()
    for sname, sva, sbytes in sections:
        padded = sbytes + b"\x00" * ((-len(sbytes)) % 512)
        struct.pack_into("<8sIIIIIIHHI", out, sec_hdr_off, sname, len(sbytes), sva, len(padded), cur_raw, 0, 0, 0, 0, 0x40000040)
        sec_hdr_off += 40
        cur_raw += len(padded)
        body.extend(padded)
    return bytes(out) + bytes(body)


def _make_apiset_v6(entries: dict[str, list[str]]) -> bytes:
    """Build a minimal Windows 10/11 v6 .apiset PE section."""
    count = len(entries)
    entry_off = 28
    val_base = entry_off + count * 24
    total_vals = sum(len(v) for v in entries.values())
    str_off = val_base + total_vals * 20
    buf = bytearray(str_off)
    struct.pack_into("<IIIIIII", buf, 0, 6, 0, 0, count, entry_off, 0, 0)
    vi = 0
    for i, (cname, hosts) in enumerate(entries.items()):
        c_bytes = cname.encode("utf-16le")
        c_off = len(buf)
        buf.extend(c_bytes)
        struct.pack_into("<IIIIII", buf, entry_off + i * 24, 1, c_off, len(c_bytes), len(c_bytes), val_base + vi * 20, len(hosts))
        for h in hosts:
            h_bytes = h.encode("utf-16le")
            h_off = len(buf)
            buf.extend(h_bytes)
            struct.pack_into("<IIIII", buf, val_base + vi * 20, 1, 0, 0, h_off, len(h_bytes))
            vi += 1
    struct.pack_into("<I", buf, 4, len(buf))
    return bytes(buf)


class TestPedep(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pedep_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_pe_parsing_imports_exports_delay_manifest(self):
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
            '<dependency><dependentAssembly>'
            '<assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="amd64"/>'
            '</dependentAssembly></dependency></assembly>'
        )
        raw = _make_pe64(
            machine=0x8664,
            imports={"foo.dll": ["FooInit", 7]},
            delay_imports={"opt.dll": ["OptFunc"]},
            exports=[("Bar", 1, None), ("Fwd", 2, "OTHER.RealSym")],
            manifest_xml=xml,
        )
        pe = parse_pe_bytes(raw)
        self.assertEqual(pe.arch, "x64")
        self.assertTrue(pe.is_64bit)
        self.assertEqual(pe.imports[0].dll_name, "foo.dll")
        self.assertEqual(pe.imports[0].symbols, ["FooInit"])
        self.assertEqual(pe.imports[0].ordinals, [7])
        self.assertTrue(pe.imports[1].delay_load)
        self.assertEqual(pe.export_by_name["Fwd"].forwarder, "OTHER.RealSym")
        self.assertEqual(pe.manifest_deps[0].name, "Microsoft.Windows.Common-Controls")

    def test_apiset_v6_parser(self):
        sec = _make_apiset_v6({"api-ms-win-crt-runtime-l1-1-0": ["ucrtbase.dll"]})
        mapping = parse_apiset_section(sec)
        self.assertEqual(mapping["api-ms-win-crt-runtime-l1-1-0.dll"], ["ucrtbase.dll"])
        schema_pe = _make_pe64(is_dll=True, apiset_sec=sec)
        spath = os.path.join(self.tmp, "apisetschema.dll")
        with open(spath, "wb") as fh:
            fh.write(schema_pe)
        res = ApiSetResolver(spath)
        self.assertEqual(res.resolve("api-ms-win-crt-runtime-l1-1-0.dll"), ["ucrtbase.dll"])
        self.assertEqual(classify_dll("vcruntime140.dll", res), "redist")
        self.assertEqual(classify_dll("kernel32.dll", res), "system")

    def test_resolver_abi_checks_forwarders_and_bundler(self):
        app_dir = os.path.join(self.tmp, "build")
        deps_dir = os.path.join(self.tmp, "deps")
        out_dir = os.path.join(self.tmp, "dist")
        os.makedirs(app_dir)
        os.makedirs(deps_dir)

        exe_path = os.path.join(app_dir, "app.exe")
        mylib = os.path.join(deps_dir, "mylib.dll")
        sublib = os.path.join(deps_dir, "sublib.dll")
        with open(exe_path, "wb") as fh:
            fh.write(_make_pe64(imports={"mylib.dll": ["Hello", "FwdCall", 5]}))
        with open(mylib, "wb") as fh:
            fh.write(
                _make_pe64(
                    is_dll=True,
                    imports={"sublib.dll": ["SubWork"]},
                    exports=[("Hello", 1, None), ("FwdCall", 2, "sublib.SubWork"), (None, 5, None)],
                )
            )
        with open(sublib, "wb") as fh:
            fh.write(_make_pe64(is_dll=True, exports=[("SubWork", 1, None)]))

        # Isolated verification without search_dir fails first
        bad = verify_binary(exe_path, use_path=False, use_system=False)
        self.assertFalse(bad.ok)
        self.assertTrue(any(i.code == "MISSING_DLL" for i in bad.issues))

        # Bundling finds transitive DLLs via -L deps_dir and passes isolated verification
        res = bundle_binary(
            exe_path,
            out_dir,
            search_dirs=[deps_dir],
            use_path=False,
            use_system=False,
            zip_output=os.path.join(self.tmp, "app.zip"),
        )
        self.assertTrue(res.ok)
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "mylib.dll")))
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "sublib.dll")))
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "app.zip")))

        # Arch mismatch check (x86 DLL in path for x64 EXE)
        bad_dir = os.path.join(self.tmp, "badarch")
        os.makedirs(bad_dir)
        with open(os.path.join(bad_dir, "mylib.dll"), "wb") as fh:
            fh.write(_make_pe64(machine=0x014C, is_dll=True))
        mm = verify_binary(exe_path, search_dirs=[bad_dir], use_path=False, use_system=False)
        self.assertTrue(any(i.code == "ARCH_MISMATCH" for i in mm.issues))

        # Missing symbol check
        with open(sublib, "wb") as fh:
            fh.write(_make_pe64(is_dll=True, exports=[("DifferentSym", 1, None)]))
        ms = analyze_dependencies(exe_path, search_dirs=[deps_dir], use_path=False, use_system=False)
        self.assertFalse(ms.ok)
        self.assertTrue(any(i.code == "MISSING_SYMBOL" for i in ms.issues))

    @unittest.skipUnless(sys.platform == "win32", "Windows host binaries check")
    def test_real_windows_binaries(self):
        # Verify real Python executable and a stdlib extension module (.pyd) on Windows
        rep = verify_binary(sys.executable)
        self.assertTrue(rep.ok, [i.message for i in rep.issues])
        self.assertTrue(os.path.isfile(rep.apiset_source))
        import _ctypes  # noqa: F401
        pyd = _ctypes.__file__
        rep2 = verify_binary(pyd, search_dirs=[os.path.dirname(sys.executable), os.path.dirname(pyd)])
        self.assertTrue(rep2.ok, [i.message for i in rep2.issues])


def _make_apiset_v6_alias(contract: str, alias: str, hosts: dict[str, list[str]]) -> bytes:
    """Build a v6 section where *contract* is a namespace alias of *alias*."""
    entries = list(hosts.items()) + [(contract, [])]
    count = len(entries)
    entry_off = 28
    val_base = entry_off + count * 24
    total_vals = sum(len(v) for v in hosts.values()) + 1
    str_off = val_base + total_vals * 20
    buf = bytearray(str_off)
    struct.pack_into("<IIIIIII", buf, 0, 6, 0, 0, count, entry_off, 0, 0)
    vi = 0
    for i, (cname, hlist) in enumerate(entries):
        c_bytes = cname.encode("utf-16le")
        c_off = len(buf)
        buf.extend(c_bytes)
        is_alias = cname == contract
        struct.pack_into(
            "<IIIIII", buf, entry_off + i * 24, 0, c_off, len(c_bytes), len(c_bytes),
            val_base + vi * 20, 1 if is_alias else len(hlist),
        )
        if is_alias:
            a_bytes = alias.encode("utf-16le")
            a_off = len(buf)
            buf.extend(a_bytes)
            struct.pack_into("<IIIII", buf, val_base + vi * 20, 1, a_off, len(a_bytes), 0, 0)
            vi += 1
        else:
            for h in hlist:
                h_bytes = h.encode("utf-16le")
                h_off = len(buf)
                buf.extend(h_bytes)
                struct.pack_into("<IIIII", buf, val_base + vi * 20, 0, 0, 0, h_off, len(h_bytes))
                vi += 1
    struct.pack_into("<I", buf, 4, len(buf))
    return bytes(buf)


class TestPedepHardening(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pedep_hard_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- bounds & mapping ---------------------------------------------
    def test_truncated_images_raise_pe_error(self):
        raw = _make_pe64(imports={"foo.dll": ["FooInit"]})
        with self.assertRaises(PeError):
            parse_pe_bytes(raw[:0x100])
        with self.assertRaises(PeError):
            parse_pe_bytes(raw[:200])
        # Section header claims more raw data than the file holds.
        chopped = raw[: len(raw) // 2]
        with self.assertRaises(PeError) as ctx:
            parse_pe_bytes(chopped)
        self.assertIn("truncated", str(ctx.exception))

    def test_rva_mapping_headers_sections_and_zero_fill(self):
        pe = parse_pe_bytes(_make_pe64(imports={"foo.dll": ["FooInit"]}))
        self.assertEqual(pe.rva_to_offset(0x80), 0x80)          # inside headers
        self.assertIsNotNone(pe.rva_to_offset(0x1000))          # first byte of .rdata
        self.assertIsNone(pe.rva_to_offset(0x7FFF_FFFF))        # unmapped RVA
        sec = pe.sections[0]
        # Inside VirtualSize but past SizeOfRawData is zero-fill, not file data.
        sec.virtual_size = sec.raw_size + 0x1000
        self.assertIsNone(pe.rva_to_offset(sec.virtual_address + sec.raw_size + 8))

    def test_import_directory_does_not_run_past_its_size(self):
        # Two descriptors, but the data directory claims room for one: the parser
        # must stop at the declared size instead of reading trailing bytes.
        raw = _make_pe64(imports={"one.dll": ["A"], "two.dll": ["B"]})
        pe = parse_pe_bytes(raw)
        self.assertEqual([i.dll_name for i in pe.imports], ["one.dll", "two.dll"])
        # Shrink the import directory size to a single descriptor entry.
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        opt_off = e_lfanew + 24
        dirs_off = opt_off + (112 if struct.unpack_from("<H", raw, opt_off)[0] == 0x20B else 96)
        imp_rva, _sz = struct.unpack_from("<II", raw, dirs_off + 8)
        patched = bytearray(raw)
        struct.pack_into("<II", patched, dirs_off + 8, imp_rva, 20)
        pe2 = parse_pe_bytes(bytes(patched))
        self.assertEqual([i.dll_name for i in pe2.imports], ["one.dll"])

    def test_manifest_utf16_and_decode_helper(self):
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<assembly xmlns="urn:schemas-microsoft-com:asm.v1">'
            '<dependency><dependentAssembly>'
            '<assemblyIdentity name="Microsoft.VC143.CRT" version="14.0.0.0" processorArchitecture="amd64"/>'
            '</dependentAssembly></dependency></assembly>'
        )
        pe = parse_pe_bytes(_make_pe64(manifest_xml=xml))
        self.assertEqual(pe.manifest_id, 1)
        self.assertEqual(pe.manifest_deps[0].name, "Microsoft.VC143.CRT")
        utf16 = b"\xff\xfe" + xml.encode("utf-16le")
        self.assertTrue(_decode_manifest(utf16).startswith("<?xml"))
        self.assertEqual(_decode_manifest(b"\xef\xbb\xbf" + xml.encode("utf-8")), xml)

    # ---- api-sets ------------------------------------------------------
    def test_apiset_alias_following_and_garbage_section(self):
        alias = "api-ms-win-core-file-l1-1-0"
        sec = _make_apiset_v6_alias("api-ms-win-core-file-l1-2-0", alias, {alias: ["kernelbase.dll"]})
        mapping, aliases = __import__("pedep.apiset", fromlist=["x"]).parse_apiset_section_ex(sec)
        self.assertEqual(mapping[alias + ".dll"], ["kernelbase.dll"])
        self.assertEqual(aliases["api-ms-win-core-file-l1-2-0.dll"], [alias + ".dll"])
        spath = os.path.join(self.tmp, "apisetschema.dll")
        with open(spath, "wb") as fh:
            fh.write(_make_pe64(is_dll=True, apiset_sec=sec))
        resolver = ApiSetResolver(spath)
        self.assertEqual(resolver.resolve("api-ms-win-core-file-l1-2-0.dll"), ["kernelbase.dll"])
        # Bad schema bytes must not produce garbage contracts.
        self.assertEqual(parse_apiset_section(b"\x07\x00\x00\x00garbage-never-decodes"), {})
        self.assertEqual(parse_apiset_section(b""), {})

    def test_classifier_system_wins_over_redist(self):
        self.assertEqual(classify_dll("msvcp_win.dll"), "system")
        self.assertEqual(classify_dll("VCRUNTIME140.dll"), "redist")
        self.assertEqual(classify_dll("api-ms-win-crt-runtime-l1-1-0.dll"), "api_set")
        self.assertEqual(classify_dll("myapp.dll"), "app")
        # The family fallback table resolves contracts even without a live schema.
        self.assertIn("ucrtbase.dll", ApiSetResolver().resolve("api-ms-win-crt-heap-l1-1-0.dll"))

    # ---- resolver ------------------------------------------------------
    def test_issues_are_deduplicated_and_delay_becomes_hard(self):
        app_dir = os.path.join(self.tmp, "build")
        deps = os.path.join(self.tmp, "deps")
        os.makedirs(app_dir)
        os.makedirs(deps)
        exe = os.path.join(app_dir, "app.exe")
        with open(exe, "wb") as fh:
            fh.write(_make_pe64(imports={"a.dll": ["A"], "b.dll": ["B"]}))
        for name in ("a.dll", "b.dll"):
            with open(os.path.join(deps, name), "wb") as fh:
                fh.write(_make_pe64(is_dll=True, delay_imports={"ghost.dll": ["G"]}))
        rep = verify_binary(exe, search_dirs=[deps], use_path=False, use_system=False)
        ghost = [i for i in rep.issues if i.target.lower() == "ghost.dll"]
        self.assertEqual(len(ghost), 1, [i.message for i in rep.issues])
        self.assertEqual(ghost[0].severity, "warning")
        # A hard import of the same missing DLL must escalate to an error.
        with open(os.path.join(deps, "a.dll"), "wb") as fh:
            fh.write(_make_pe64(is_dll=True, imports={"ghost.dll": ["G"]}))
        rep2 = verify_binary(exe, search_dirs=[deps], use_path=False, use_system=False)
        ghost2 = [i for i in rep2.issues if i.target.lower() == "ghost.dll"]
        self.assertEqual(len(ghost2), 1)
        self.assertEqual(ghost2[0].severity, "error")
        self.assertEqual(ghost2[0].code, "MISSING_DLL")
        self.assertFalse(rep2.ok)

    def test_app_local_redist_ok_but_app_local_kernel32_warns(self):
        app_dir = os.path.join(self.tmp, "build")
        os.makedirs(app_dir)
        exe = os.path.join(app_dir, "app.exe")
        with open(exe, "wb") as fh:
            fh.write(_make_pe64(imports={"VCRUNTIME140.dll": ["memcpy"], "KERNEL32.dll": ["ExitProcess"]}))
        with open(os.path.join(app_dir, "VCRUNTIME140.dll"), "wb") as fh:
            fh.write(_make_pe64(is_dll=True, exports=[("memcpy", 1, None)]))
        with open(os.path.join(app_dir, "KERNEL32.dll"), "wb") as fh:
            fh.write(_make_pe64(is_dll=True, exports=[("ExitProcess", 1, None)]))
        rep = verify_binary(exe, use_path=False, use_system=False)
        self.assertTrue(rep.ok, [i.message for i in rep.issues])
        self.assertEqual(rep.modules["vcruntime140.dll"].kind, "redist")
        self.assertEqual(rep.modules["kernel32.dll"].kind, "system")
        codes = [i.code for i in rep.issues]
        self.assertNotIn("SYSTEM_DLL_APP_LOCAL", [c for c, m in zip(codes, rep.issues) if "VCRUNTIME" in m.message])
        self.assertTrue(any(i.code == "SYSTEM_DLL_APP_LOCAL" and i.target.lower() == "kernel32.dll" for i in rep.issues))
        # The critical system DLL must never be bundled.
        names = [m.name.lower() for m in rep.bundle_candidates(include_redist=True)]
        self.assertNotIn("kernel32.dll", names)
        self.assertIn("vcruntime140.dll", names)

    def test_report_json_and_tree(self):
        app_dir = os.path.join(self.tmp, "build")
        os.makedirs(app_dir)
        exe = os.path.join(app_dir, "app.exe")
        with open(exe, "wb") as fh:
            fh.write(_make_pe64(imports={"mylib.dll": ["Hello"]}))
        with open(os.path.join(app_dir, "mylib.dll"), "wb") as fh:
            fh.write(_make_pe64(is_dll=True, exports=[("Hello", 1, None)]))
        rep = verify_binary(exe, use_path=False, use_system=False)
        payload = rep.to_dict()
        json.dumps(payload)  # must be serialisable
        self.assertTrue(payload["ok"])
        tree = render_tree(rep)
        self.assertEqual(tree[0], "app.exe")
        self.assertIn("mylib.dll [app]", tree[1])

    # ---- bundler -------------------------------------------------------
    def test_bundle_is_deterministic_and_read_back(self):
        app_dir = os.path.join(self.tmp, "build")
        os.makedirs(app_dir)
        exe = os.path.join(app_dir, "app.exe")
        with open(exe, "wb") as fh:
            fh.write(_make_pe64(imports={"mylib.dll": ["Hello"]}))
        with open(os.path.join(app_dir, "mylib.dll"), "wb") as fh:
            fh.write(_make_pe64(is_dll=True, exports=[("Hello", 1, None)]))
        zips = []
        for i in (1, 2):
            res = bundle_binary(
                exe,
                os.path.join(self.tmp, f"dist{i}"),
                use_path=False,
                use_system=False,
                zip_output=os.path.join(self.tmp, f"dist{i}.zip"),
            )
            self.assertTrue(res.ok, res.problems)
            self.assertEqual(res.problems, [])
            with open(res.zip_path, "rb") as fh:
                zips.append(fh.read())
        self.assertEqual(zips[0], zips[1], "two bundles of the same input must be byte-identical")

    def test_bundle_refuses_broken_input_unless_forced(self):
        app_dir = os.path.join(self.tmp, "build")
        os.makedirs(app_dir)
        exe = os.path.join(app_dir, "app.exe")
        with open(exe, "wb") as fh:
            fh.write(_make_pe64(imports={"ghost.dll": ["G"]}))
        with self.assertRaises(RuntimeError):
            bundle_binary(exe, os.path.join(self.tmp, "out"), use_path=False, use_system=False)
        res = bundle_binary(
            exe, os.path.join(self.tmp, "out"), use_path=False, use_system=False, allow_issues=True
        )
        self.assertFalse(res.ok)
        self.assertTrue(os.path.isfile(res.entry_binary))

    # ---- inspector & CLI ----------------------------------------------
    def test_inspector_kinds_and_verify_target(self):
        exe = os.path.join(self.tmp, "app.exe")
        dll = os.path.join(self.tmp, "lib.dll")
        drv = os.path.join(self.tmp, "drv.sys")
        with open(exe, "wb") as fh:
            fh.write(_make_pe64(imports={"lib.dll": ["Hi"]}))
        with open(dll, "wb") as fh:
            fh.write(_make_pe64(is_dll=True, exports=[("Hi", 1, None)]))
        driver = bytearray(_make_pe64(is_dll=True))
        e_lfanew = struct.unpack_from("<I", driver, 0x3C)[0]
        opt_off = e_lfanew + 24
        struct.pack_into("<H", driver, opt_off + 68, 1)  # IMAGE_SUBSYSTEM_NATIVE
        with open(drv, "wb") as fh:
            fh.write(bytes(driver))
        self.assertEqual(detect_kind(exe), "exe")
        self.assertEqual(detect_kind(dll), "dll")
        self.assertEqual(detect_kind(drv), "driver")
        self.assertEqual(detect_kind(os.path.join(self.tmp, "nope.exe")), "unknown")
        info = inspect_target(exe)
        self.assertEqual(info["kind"], "exe")
        self.assertEqual(info["imports"][0]["dll"], "lib.dll")
        res = verify_target(exe, use_path=False, use_system=False)
        self.assertTrue(res["ok"], res["problems"])
        self.assertEqual(res["kind"], "exe")
        self.assertIn("report", res)
        # inspect_pe() summary is JSON-ready too.
        json.dumps(inspect_pe(parse_pe(exe)))

    def _cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        rc = 0
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli_main(list(argv))
            except SystemExit as exc:  # argparse usage errors
                rc = int(exc.code or 0)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_inspect_verify_graph_bundle(self):
        app_dir = os.path.join(self.tmp, "build")
        os.makedirs(app_dir)
        exe = os.path.join(app_dir, "app.exe")
        with open(exe, "wb") as fh:
            fh.write(_make_pe64(imports={"mylib.dll": ["Hello"]}))
        with open(os.path.join(app_dir, "mylib.dll"), "wb") as fh:
            fh.write(_make_pe64(is_dll=True, exports=[("Hello", 1, None)]))

        rc, out, _ = self._cli("inspect", exe, "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["kind"], "exe")

        rc, out, _ = self._cli("verify", exe, "--json", "--no-path", "--no-system")
        self.assertEqual(rc, 0, out)
        self.assertTrue(json.loads(out)["ok"])

        rc, out, _ = self._cli("graph", exe, "--tree", "--no-path")
        self.assertEqual(rc, 0)
        self.assertIn("mylib.dll", out)

        rc, out, err = self._cli(
            "bundle", exe, "-o", os.path.join(self.tmp, "dist"),
            "--zip", os.path.join(self.tmp, "dist.zip"), "--no-path", "--no-system", "--json",
        )
        self.assertEqual(rc, 0, err + out)
        self.assertTrue(json.loads(out)["ok"])

        broken = os.path.join(self.tmp, "broken")
        os.makedirs(broken)
        with open(os.path.join(broken, "app.exe"), "wb") as fh:
            fh.write(_make_pe64(imports={"ghost.dll": ["G"]}))
        rc, out, _ = self._cli("verify", os.path.join(broken, "app.exe"), "--json", "--no-path", "--no-system")
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["ok"])

        rc, _, err = self._cli("inspect", os.path.join(self.tmp, "missing.exe"))
        self.assertEqual(rc, 1)
        self.assertIn("ERROR:", err)

    def test_cli_apiset_commands(self):
        rc, out, _ = self._cli("apiset", "api-ms-win-crt-runtime-l1-1-0.dll", "--json")
        self.assertEqual(rc, 0)
        self.assertTrue(any("ucrt" in h for h in json.loads(out)["hosts"]))
        rc, out, _ = self._cli("apiset", "--list")
        self.assertEqual(rc, 0)
        self.assertIn("Schema source:", out)
        rc, _, _ = self._cli("apiset", "ext-ms-win-unknown-l1-1-0.dll", "--no-such-flag")
        self.assertIn(rc, (1, 2))

    def test_gui_module_imports(self):
        try:
            import tkinter  # noqa: F401
        except ImportError:
            self.skipTest("tkinter not available")
        import pedep.gui as gui

        self.assertTrue(callable(gui.launch_gui))


if __name__ == "__main__":
    unittest.main()
