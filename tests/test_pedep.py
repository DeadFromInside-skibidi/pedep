"""Offline & Windows-native tests for pedep."""

from __future__ import annotations

import os
import shutil
import struct
import sys
import tempfile
import unittest

from pedep.apiset import ApiSetResolver, classify_dll, parse_apiset_section
from pedep.bundler import bundle_binary
from pedep.pe import parse_pe, parse_pe_bytes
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
        # Verify real Python executable and zstandard extension module on Windows
        rep = verify_binary(sys.executable)
        self.assertTrue(rep.ok, [i.message for i in rep.issues])
        self.assertTrue(os.path.isfile(rep.apiset_source))
        import zstandard._cffi as _zc  # noqa: F401
        pyd = _zc.__file__
        rep2 = verify_binary(pyd, search_dirs=[os.path.dirname(sys.executable)])
        self.assertTrue(rep2.ok, [i.message for i in rep2.issues])


if __name__ == "__main__":
    unittest.main()
