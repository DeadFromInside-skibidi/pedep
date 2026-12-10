"""
pedep.pe — Pure-Python PE32 / PE32+ Binary Parser
==================================================
Parses Windows Portable Executable headers, sections, normal & delay-load
imports, exports (including forwarded exports), CLR/.NET headers, and
embedded ``RT_MANIFEST`` XML resources without calling Win32 APIs.
"""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

MACHINE_NAMES: Dict[int, str] = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "ARM64",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0x0200: "IA64",
}

SUBSYSTEM_NAMES: Dict[int, str] = {
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    14: "XBOX",
}

IMAGE_FILE_DLL = 0x2000
RT_MANIFEST = 24


class PeError(ValueError):
    """Raised when a file is not a valid PE32/PE32+ image."""


@dataclass
class SectionHeader:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int


@dataclass
class ImportEntry:
    dll_name: str
    symbols: List[str] = field(default_factory=list)
    ordinals: List[int] = field(default_factory=list)
    delay_load: bool = False


@dataclass
class ExportSymbol:
    name: Optional[str]
    ordinal: int
    rva: int
    forwarder: Optional[str] = None


@dataclass
class ManifestDependency:
    name: str
    version: str = ""
    architecture: str = ""


@dataclass
class PeFile:
    path: str
    machine: int
    is_64bit: bool
    is_dll: bool
    subsystem: int
    image_base: int
    entry_point_rva: int
    timestamp: int
    characteristics: int
    dll_characteristics: int
    size_of_headers: int
    is_dotnet: bool = False
    sections: List[SectionHeader] = field(default_factory=list)
    data_directories: List[Tuple[int, int]] = field(default_factory=list)
    imports: List[ImportEntry] = field(default_factory=list)
    exports: List[ExportSymbol] = field(default_factory=list)
    export_by_name: Dict[str, ExportSymbol] = field(default_factory=dict)
    export_by_ordinal: Dict[int, ExportSymbol] = field(default_factory=dict)
    manifest_xml: str = ""
    manifest_deps: List[ManifestDependency] = field(default_factory=list)
    _data: bytes = b""

    @property
    def arch(self) -> str:
        return MACHINE_NAMES.get(self.machine, f"0x{self.machine:04X}")

    @property
    def subsystem_name(self) -> str:
        return SUBSYSTEM_NAMES.get(self.subsystem, f"0x{self.subsystem:X}")

    def rva_to_offset(self, rva: int) -> Optional[int]:
        if rva < 0:
            return None
        for sec in self.sections:
            span = max(sec.virtual_size, sec.raw_size)
            if sec.virtual_address <= rva < sec.virtual_address + span:
                off = sec.raw_offset + (rva - sec.virtual_address)
                if 0 <= off < len(self._data):
                    return off
                return None
        if rva < self.size_of_headers and rva < len(self._data):
            return rva
        return None

    def read_rva(self, rva: int, size: int) -> bytes:
        off = self.rva_to_offset(rva)
        if off is None:
            return b""
        return self._data[off: off + size]

    def read_cstr(self, rva: int, limit: int = 1024) -> str:
        off = self.rva_to_offset(rva)
        if off is None:
            return ""
        end = self._data.find(b"\x00", off, min(len(self._data), off + limit))
        if end == -1:
            end = min(len(self._data), off + limit)
        return self._data[off:end].decode("ascii", "replace")

    def section_bytes(self, name: str) -> Optional[bytes]:
        for sec in self.sections:
            if sec.name == name:
                return self._data[sec.raw_offset: sec.raw_offset + sec.raw_size]
        return None


def _parse_imports(pe: PeFile, rva: int, size: int) -> List[ImportEntry]:
    if rva == 0 or size == 0:
        return []
    entries: List[ImportEntry] = []
    ptr_size = 8 if pe.is_64bit else 4
    ptr_fmt = "<Q" if pe.is_64bit else "<I"
    ord_flag = (1 << 63) if pe.is_64bit else (1 << 31)
    idx = 0
    while idx * 20 + 20 <= max(size, (idx + 1) * 20):
        desc = pe.read_rva(rva + idx * 20, 20)
        if len(desc) < 20:
            break
        ilt_rva, _ts, _fwd, name_rva, iat_rva = struct.unpack("<IIIII", desc)
        if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
            break
        dll_name = pe.read_cstr(name_rva)
        if not dll_name:
            idx += 1
            continue
        thunk_rva = ilt_rva or iat_rva
        syms: List[str] = []
        ords: List[int] = []
        t = 0
        while thunk_rva and t < 65536:
            raw = pe.read_rva(thunk_rva + t * ptr_size, ptr_size)
            if len(raw) < ptr_size:
                break
            val = struct.unpack(ptr_fmt, raw)[0]
            if val == 0:
                break
            if val & ord_flag:
                ords.append(val & 0xFFFF)
            else:
                hint_rva = val & 0x7FFFFFFF
                name = pe.read_cstr(hint_rva + 2)
                if name:
                    syms.append(name)
            t += 1
        entries.append(ImportEntry(dll_name=dll_name, symbols=syms, ordinals=ords, delay_load=False))
        idx += 1
    return entries


def _parse_delay_imports(pe: PeFile, rva: int, size: int) -> List[ImportEntry]:
    if rva == 0 or size == 0:
        return []
    entries: List[ImportEntry] = []
    ptr_size = 8 if pe.is_64bit else 4
    ptr_fmt = "<Q" if pe.is_64bit else "<I"
    ord_flag = (1 << 63) if pe.is_64bit else (1 << 31)
    idx = 0
    while idx * 32 + 32 <= size:
        desc = pe.read_rva(rva + idx * 32, 32)
        if len(desc) < 32:
            break
        attrs, name_val, _phmod, _piat, pint_val, _pbiat, _puiat, _ts = struct.unpack("<IIIIIIII", desc)
        if attrs == 0 and name_val == 0 and pint_val == 0:
            break
        is_rva = bool(attrs & 1)
        def to_rva(v: int) -> int:
            return v if is_rva else max(0, v - pe.image_base)

        dll_name = pe.read_cstr(to_rva(name_val))
        if not dll_name:
            idx += 1
            continue
        int_rva = to_rva(pint_val)
        syms: List[str] = []
        ords: List[int] = []
        t = 0
        while int_rva and t < 65536:
            raw = pe.read_rva(int_rva + t * ptr_size, ptr_size)
            if len(raw) < ptr_size:
                break
            val = struct.unpack(ptr_fmt, raw)[0]
            if val == 0:
                break
            if val & ord_flag:
                ords.append(val & 0xFFFF)
            else:
                hint_rva = to_rva(val & 0x7FFFFFFF)
                name = pe.read_cstr(hint_rva + 2)
                if name:
                    syms.append(name)
            t += 1
        entries.append(ImportEntry(dll_name=dll_name, symbols=syms, ordinals=ords, delay_load=True))
        idx += 1
    return entries


def _parse_exports(pe: PeFile, rva: int, size: int) -> None:
    if rva == 0 or size < 40:
        return
    hdr = pe.read_rva(rva, 40)
    if len(hdr) < 40:
        return
    (_chars, _ts, _maj, _min, _name_rva, base, n_funcs, n_names,
     addr_funcs_rva, addr_names_rva, addr_ords_rva) = struct.unpack("<IIHHIIIIIII", hdr)
    if n_funcs > 200000 or n_names > 200000:
        return
    ord_to_name: Dict[int, str] = {}
    for i in range(n_names):
        nr = pe.read_rva(addr_names_rva + i * 4, 4)
        oraw = pe.read_rva(addr_ords_rva + i * 2, 2)
        if len(nr) < 4 or len(oraw) < 2:
            break
        name = pe.read_cstr(struct.unpack("<I", nr)[0])
        ord_idx = struct.unpack("<H", oraw)[0]
        if name and ord_idx not in ord_to_name:
            ord_to_name[ord_idx] = name

    for idx in range(n_funcs):
        fraw = pe.read_rva(addr_funcs_rva + idx * 4, 4)
        if len(fraw) < 4:
            break
        func_rva = struct.unpack("<I", fraw)[0]
        if func_rva == 0:
            continue
        ordinal = base + idx
        name = ord_to_name.get(idx)
        fwd: Optional[str] = None
        if rva <= func_rva < rva + size:
            fwd = pe.read_cstr(func_rva)
        sym = ExportSymbol(name=name, ordinal=ordinal, rva=func_rva, forwarder=fwd)
        pe.exports.append(sym)
        pe.export_by_ordinal[ordinal] = sym
        if name:
            pe.export_by_name[name] = sym


def _parse_manifest_resource(pe: PeFile, res_rva: int, res_size: int) -> None:
    if res_rva == 0 or res_size < 16:
        return

    def read_dir(dir_rva: int) -> List[Tuple[int, int]]:
        hdr = pe.read_rva(dir_rva, 16)
        if len(hdr) < 16:
            return []
        _c, _ts, _maj, _min, n_named, n_id = struct.unpack("<IIHHHH", hdr)
        total = min(n_named + n_id, 512)
        out: List[Tuple[int, int]] = []
        for i in range(total):
            ent = pe.read_rva(dir_rva + 16 + i * 8, 8)
            if len(ent) < 8:
                break
            out.append(struct.unpack("<II", ent))
        return out

    def find_leaf(cur_rva: int, depth: int = 0) -> Optional[Tuple[int, int]]:
        if depth > 4:
            return None
        for name_or_id, off_to_data in read_dir(cur_rva):
            if depth == 0 and name_or_id != RT_MANIFEST:
                continue
            is_dir = bool(off_to_data & 0x80000000)
            target_rva = res_rva + (off_to_data & 0x7FFFFFFF)
            if is_dir:
                found = find_leaf(target_rva, depth + 1)
                if found is not None:
                    return found
            else:
                leaf = pe.read_rva(target_rva, 16)
                if len(leaf) == 16:
                    data_rva, dsize, _cp, _res = struct.unpack("<IIII", leaf)
                    return data_rva, dsize
        return None

    leaf = find_leaf(res_rva)
    if leaf is None:
        return
    data_rva, dsize = leaf
    if dsize == 0 or dsize > 1024 * 1024:
        return
    raw = pe.read_rva(data_rva, dsize)
    if not raw:
        return
    text = raw.decode("utf-8", "replace").lstrip("\ufeff\x00").strip()
    pe.manifest_xml = text
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag == "assemblyIdentity":
            # Only collect dependencies inside <dependentAssembly>, not the app's own identity.
            pass
    for dep_asm in root.iter():
        if dep_asm.tag.rsplit("}", 1)[-1] != "dependentAssembly":
            continue
        for child in dep_asm:
            if child.tag.rsplit("}", 1)[-1] == "assemblyIdentity":
                name = child.attrib.get("name", "")
                if name:
                    pe.manifest_deps.append(
                        ManifestDependency(
                            name=name,
                            version=child.attrib.get("version", ""),
                            architecture=child.attrib.get("processorArchitecture", ""),
                        )
                    )


def parse_pe_bytes(data: bytes, path: str = "<memory>") -> PeFile:
    if len(data) < 64 or data[:2] != b"MZ":
        raise PeError(f"{path}: missing MZ DOS header")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew: e_lfanew + 4] != b"PE\x00\x00":
        raise PeError(f"{path}: missing PE signature")
    coff_off = e_lfanew + 4
    machine, n_sec, ts, _sym, _nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    if opt_off + opt_size > len(data) or opt_size < 24:
        raise PeError(f"{path}: truncated optional header")
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x20B:
        is_64 = True
        if opt_size < 112:
            raise PeError(f"{path}: truncated PE32+ optional header")
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
        subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
        n_dirs = struct.unpack_from("<I", data, opt_off + 108)[0]
        dirs_off = opt_off + 112
    elif magic == 0x10B:
        is_64 = False
        if opt_size < 96:
            raise PeError(f"{path}: truncated PE32 optional header")
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
        subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
        n_dirs = struct.unpack_from("<I", data, opt_off + 92)[0]
        dirs_off = opt_off + 96
    else:
        raise PeError(f"{path}: unsupported PE optional magic 0x{magic:04X}")

    n_dirs = min(n_dirs, max(0, (opt_off + opt_size - dirs_off) // 8), 16)
    data_dirs: List[Tuple[int, int]] = []
    for i in range(n_dirs):
        rva, sz = struct.unpack_from("<II", data, dirs_off + i * 8)
        data_dirs.append((rva, sz))
    while len(data_dirs) < 16:
        data_dirs.append((0, 0))

    sec_off = opt_off + opt_size
    sections: List[SectionHeader] = []
    for i in range(n_sec):
        if sec_off + 40 > len(data):
            break
        raw_name, vsize, va, rsize, roff, _rel, _ln, _nr, _nl, schars = struct.unpack_from(
            "<8sIIIIIIHHI", data, sec_off
        )
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
        sections.append(SectionHeader(name, vsize, va, rsize, roff, schars))
        sec_off += 40

    is_dotnet = data_dirs[14][0] != 0
    pe = PeFile(
        path=path,
        machine=machine,
        is_64bit=is_64,
        is_dll=bool(chars & IMAGE_FILE_DLL),
        subsystem=subsystem,
        image_base=image_base,
        entry_point_rva=entry_rva,
        timestamp=ts,
        characteristics=chars,
        dll_characteristics=dll_chars,
        size_of_headers=size_of_headers,
        is_dotnet=is_dotnet,
        sections=sections,
        data_directories=data_dirs,
        _data=data,
    )
    pe.imports = _parse_imports(pe, *data_dirs[1]) + _parse_delay_imports(pe, *data_dirs[13])
    _parse_exports(pe, *data_dirs[0])
    _parse_manifest_resource(pe, *data_dirs[2])
    return pe


def parse_pe(path: str) -> PeFile:
    with open(path, "rb") as fh:
        return parse_pe_bytes(fh.read(), path=path)
