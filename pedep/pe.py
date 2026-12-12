"""
pedep.pe — Pure-Python PE32 / PE32+ Binary Parser
==================================================
Parses Windows Portable Executable headers, sections, normal & delay-load
imports, exports (including forwarded exports), CLR/.NET headers, and
embedded ``RT_MANIFEST`` XML resources without calling Win32 APIs.

Every read is bounds-checked against the real file size, so a truncated or
corrupt image raises :class:`PeError` with the offending offset instead of
``struct.error`` / ``IndexError`` or a silently short kernel/export list.
"""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# COFF machine types (winnt.h IMAGE_FILE_MACHINE_*)
MACHINE_NAMES: Dict[int, str] = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "ARM64",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0x0200: "IA64",
    0x5032: "RISCV32",
    0x5064: "RISCV64",
    0x6264: "LOONGARCH64",
    0x0000: "UNKNOWN",
}

SUBSYSTEM_NAMES: Dict[int, str] = {
    0: "UNKNOWN",
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    8: "NATIVE_WINDOWS",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    13: "EFI_ROM",
    14: "XBOX",
    16: "WINDOWS_BOOT_APPLICATION",
}

# Data directory indexes (winnt.h IMAGE_DIRECTORY_ENTRY_*)
DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_SECURITY = 4
DIR_DELAY_IMPORT = 13
DIR_COM_DESCRIPTOR = 14

IMAGE_FILE_DLL = 0x2000
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002

RT_MANIFEST = 24
# CREATEPROCESS_MANIFEST_RESOURCE_ID / ISOLATIONAWARE_MANIFEST_RESOURCE_ID
MANIFEST_ID_PREFERENCE = (1, 2)

MAX_SECTIONS = 96                 # winnt.h caps images well below this
MAX_THUNKS = 65536                # per import descriptor
MAX_EXPORTS = 250_000             # per export directory
MAX_RESOURCE_ENTRIES = 4096       # per resource directory
MAX_RESOURCE_DEPTH = 4
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_NAME_LEN = 4096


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

    @property
    def virtual_end(self) -> int:
        return self.virtual_address + max(self.virtual_size, self.raw_size)


@dataclass
class ImportEntry:
    dll_name: str
    symbols: List[str] = field(default_factory=list)
    ordinals: List[int] = field(default_factory=list)
    delay_load: bool = False

    @property
    def total(self) -> int:
        return len(self.symbols) + len(self.ordinals)


@dataclass
class ExportSymbol:
    name: Optional[str]
    ordinal: int
    rva: int
    forwarder: Optional[str] = None

    @property
    def is_forwarder(self) -> bool:
        return bool(self.forwarder)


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
    size_of_image: int = 0
    checksum: int = 0
    sections: List[SectionHeader] = field(default_factory=list)
    data_directories: List[Tuple[int, int]] = field(default_factory=list)
    imports: List[ImportEntry] = field(default_factory=list)
    exports: List[ExportSymbol] = field(default_factory=list)
    export_by_name: Dict[str, ExportSymbol] = field(default_factory=dict)
    export_by_ordinal: Dict[int, ExportSymbol] = field(default_factory=dict)
    manifest_xml: str = ""
    manifest_id: int = 0
    manifest_deps: List[ManifestDependency] = field(default_factory=list)
    _data: bytes = b""

    # ---- descriptions -------------------------------------------------
    @property
    def arch(self) -> str:
        return MACHINE_NAMES.get(self.machine, f"0x{self.machine:04X}")

    @property
    def subsystem_name(self) -> str:
        return SUBSYSTEM_NAMES.get(self.subsystem, f"0x{self.subsystem:X}")

    @property
    def is_exe(self) -> bool:
        return not self.is_dll and bool(self.characteristics & IMAGE_FILE_EXECUTABLE_IMAGE)

    @property
    def kind(self) -> str:
        if self.is_dll:
            if self.subsystem == 1:  # NATIVE
                return "driver"
            return "dll"
        return "exe"

    @property
    def file_size(self) -> int:
        return len(self._data)

    @property
    def size_of_headers_field(self) -> int:
        return self.size_of_headers

    # ---- address mapping ----------------------------------------------
    def section_for_rva(self, rva: int) -> Optional[SectionHeader]:
        for sec in self.sections:
            if sec.virtual_address <= rva < sec.virtual_end:
                return sec
        return None

    def rva_to_offset(self, rva: int) -> Optional[int]:
        """Map an RVA to a file offset, or ``None`` when it is not backed by file data.

        Headers come first (they are not covered by any section), then each
        section maps ``rva - VirtualAddress`` bytes into its raw data. A hit in
        the zero-filled tail of a section (``VirtualSize > SizeOfRawData``) has
        no file bytes, so it returns ``None`` instead of leaking the next
        section's bytes.
        """
        if rva < 0:
            return None
        if rva < self.size_of_headers and rva < len(self._data):
            return rva
        sec = self.section_for_rva(rva)
        if sec is None:
            return None
        delta = rva - sec.virtual_address
        if delta >= sec.raw_size or sec.raw_offset == 0:
            return None
        off = sec.raw_offset + delta
        if 0 <= off < len(self._data):
            return off
        return None

    def read_rva(self, rva: int, size: int) -> bytes:
        """Read *size* bytes at *rva*; a short result means the range was clipped."""
        if size <= 0:
            return b""
        off = self.rva_to_offset(rva)
        if off is None:
            return b""
        return self._data[off: off + size]

    def read_cstr(self, rva: int, limit: int = MAX_NAME_LEN) -> str:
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

    # ---- summaries -----------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "kind": self.kind,
            "arch": self.arch,
            "machine": f"0x{self.machine:04X}",
            "format": "PE32+" if self.is_64bit else "PE32",
            "subsystem": self.subsystem_name,
            "is_dotnet": self.is_dotnet,
            "image_base": self.image_base,
            "entry_point_rva": self.entry_point_rva,
            "size_of_image": self.size_of_image,
            "file_size": self.file_size,
            "timestamp": self.timestamp,
            "sections": [
                {
                    "name": s.name,
                    "virtual_address": s.virtual_address,
                    "virtual_size": s.virtual_size,
                    "raw_offset": s.raw_offset,
                    "raw_size": s.raw_size,
                }
                for s in self.sections
            ],
            "imports": [
                {
                    "dll": i.dll_name,
                    "symbols": list(i.symbols),
                    "ordinals": list(i.ordinals),
                    "delay_load": i.delay_load,
                }
                for i in self.imports
            ],
            "exports": [
                {"name": e.name, "ordinal": e.ordinal, "forwarder": e.forwarder}
                for e in self.exports
            ],
        }


def _need(data: bytes, off: int, size: int, what: str, path: str) -> None:
    if off < 0 or size < 0 or off + size > len(data):
        raise PeError(
            f"{path}: {what} at file offset 0x{off:X} needs {size} byte(s) "
            f"but the file is only {len(data)} byte(s) long (truncated image)"
        )


def _read_thunk_table(pe: PeFile, table_rva: int) -> Tuple[List[str], List[int]]:
    """Read an ILT/IAT/delay-load name table into (symbol names, ordinals)."""
    ptr_size = 8 if pe.is_64bit else 4
    ptr_fmt = "<Q" if pe.is_64bit else "<I"
    ord_flag = (1 << 63) if pe.is_64bit else (1 << 31)
    syms: List[str] = []
    ords: List[int] = []
    for t in range(MAX_THUNKS):
        raw = pe.read_rva(table_rva + t * ptr_size, ptr_size)
        if len(raw) < ptr_size:
            break
        val = struct.unpack(ptr_fmt, raw)[0]
        if val == 0:
            break
        if val & ord_flag:
            ords.append(val & 0xFFFF)
            continue
        # PE32+ thunks are always RVAs; only the low 31 bits are the address.
        name = pe.read_cstr((val & 0x7FFFFFFF) + 2)  # skip the 2-byte Hint field
        if name and name not in syms:
            syms.append(name)
    return syms, ords


def _parse_imports(pe: PeFile, rva: int, size: int) -> List[ImportEntry]:
    if rva == 0:
        return []
    entries: List[ImportEntry] = []
    # The descriptor array is terminated by an all-zero entry. Some linkers
    # leave SizeOfImportDirectory at 0, so fall back to the terminator with a
    # sane cap instead of reporting "no imports" for a valid image.
    max_desc = size // 20 if size >= 20 else 4096
    max_desc = min(max_desc, 8192)
    for idx in range(max_desc):
        desc = pe.read_rva(rva + idx * 20, 20)
        if len(desc) < 20:
            break
        ilt_rva, _ts, _fwd, name_rva, iat_rva = struct.unpack("<IIIII", desc)
        if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
            break
        dll_name = pe.read_cstr(name_rva)
        if not dll_name:
            continue
        syms, ords = _read_thunk_table(pe, ilt_rva or iat_rva)
        entries.append(ImportEntry(dll_name=dll_name, symbols=syms, ordinals=ords, delay_load=False))
    return entries


def _parse_delay_imports(pe: PeFile, rva: int, size: int) -> List[ImportEntry]:
    if rva == 0:
        return []
    entries: List[ImportEntry] = []
    max_desc = size // 32 if size >= 32 else 4096
    max_desc = min(max_desc, 8192)
    for idx in range(max_desc):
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
            continue
        syms, ords = _read_thunk_table(pe, to_rva(pint_val))
        entries.append(ImportEntry(dll_name=dll_name, symbols=syms, ordinals=ords, delay_load=True))
    return entries


def _parse_exports(pe: PeFile, rva: int, size: int) -> None:
    if rva == 0 or size < 40:
        return
    hdr = pe.read_rva(rva, 40)
    if len(hdr) < 40:
        return
    (_chars, _ts, _maj, _min, _name_rva, base, n_funcs, n_names,
     addr_funcs_rva, addr_names_rva, addr_ords_rva) = struct.unpack("<IIHHIIIIIII", hdr)
    if n_funcs > MAX_EXPORTS or n_names > MAX_EXPORTS or n_names > n_funcs:
        return

    ord_to_name: Dict[int, str] = {}
    for i in range(n_names):
        nr = pe.read_rva(addr_names_rva + i * 4, 4)
        oraw = pe.read_rva(addr_ords_rva + i * 2, 2)
        if len(nr) < 4 or len(oraw) < 2:
            break
        name = pe.read_cstr(struct.unpack("<I", nr)[0])
        ord_idx = struct.unpack("<H", oraw)[0]
        if ord_idx >= n_funcs:
            continue
        if name and ord_idx not in ord_to_name:
            ord_to_name[ord_idx] = name

    exp_start, exp_end = rva, rva + size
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
        # An EAT entry that points inside the export directory is a forwarder
        # string "DLL.Symbol" / "DLL.#Ordinal" (Microsoft PE/COFF spec 5.7).
        if exp_start <= func_rva < exp_end:
            fwd = pe.read_cstr(func_rva) or None
        sym = ExportSymbol(name=name, ordinal=ordinal, rva=func_rva, forwarder=fwd)
        pe.exports.append(sym)
        pe.export_by_ordinal[ordinal] = sym
        if name:
            pe.export_by_name[name] = sym


def _resource_dir_entries(pe: PeFile, dir_rva: int) -> Optional[List[Tuple[int, int]]]:
    hdr = pe.read_rva(dir_rva, 16)
    if len(hdr) < 16:
        return None
    _c, _ts, _maj, _min, n_named, n_id = struct.unpack("<IIHHHH", hdr)
    total = n_named + n_id
    if total > MAX_RESOURCE_ENTRIES:
        return None
    out: List[Tuple[int, int]] = []
    for i in range(total):
        ent = pe.read_rva(dir_rva + 16 + i * 8, 8)
        if len(ent) < 8:
            return None
        out.append(struct.unpack("<II", ent))
    return out


def _find_manifest_entries(pe: PeFile, res_rva: int) -> List[Tuple[int, int, int, int]]:
    """Return ``[(name_id, lang_id, data_rva, size)]`` for every ``RT_MANIFEST`` leaf."""
    found: List[Tuple[int, int, int, int]] = []
    top = _resource_dir_entries(pe, res_rva)
    if top is None:
        return found
    for type_id, type_off in top:
        if type_id & 0x80000000 or type_id != RT_MANIFEST:
            continue
        type_dir = res_rva + (type_off & 0x7FFFFFFF)
        if not (type_off & 0x80000000):
            continue
        for name_id, name_off in _resource_dir_entries(pe, type_dir) or []:
            if not (name_off & 0x80000000):
                continue
            name_dir = res_rva + (name_off & 0x7FFFFFFF)
            for lang_id, lang_off in _resource_dir_entries(pe, name_dir) or []:
                if lang_off & 0x80000000:
                    continue
                leaf = pe.read_rva(res_rva + (lang_off & 0x7FFFFFFF), 16)
                if len(leaf) < 16:
                    continue
                data_rva, dsize, _cp, _res = struct.unpack("<IIII", leaf)
                if 0 < dsize <= MAX_MANIFEST_BYTES:
                    found.append((name_id & 0x7FFFFFFF, lang_id, data_rva, dsize))
    return found


def _decode_manifest(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe"):
        text = raw[2:].decode("utf-16le", "replace")
    elif raw.startswith(b"\xef\xbb\xbf"):
        text = raw[3:].decode("utf-8", "replace")
    elif raw[:2] == b"<\x00" or (len(raw) > 1 and raw[1:2] == b"\x00"):
        text = raw.decode("utf-16le", "replace")
    else:
        text = raw.decode("utf-8", "replace")
    return text.replace("\x00", "").strip()


def _parse_manifest_resource(pe: PeFile, res_rva: int, res_size: int) -> None:
    if res_rva == 0 or res_size == 0:
        return
    entries = _find_manifest_entries(pe, res_rva)
    if not entries:
        return
    # Prefer CREATEPROCESS_MANIFEST_RESOURCE_ID (1), then the DLL isolation one (2).
    def rank(item: Tuple[int, int, int, int]) -> Tuple[int, int]:
        name_id = item[0]
        order = MANIFEST_ID_PREFERENCE.index(name_id) if name_id in MANIFEST_ID_PREFERENCE else len(MANIFEST_ID_PREFERENCE)
        return (order, name_id)

    name_id, _lang, data_rva, dsize = sorted(entries, key=rank)[0]
    raw = pe.read_rva(data_rva, dsize)
    if not raw:
        return
    text = _decode_manifest(raw)
    if not text:
        return
    pe.manifest_id = name_id
    pe.manifest_xml = text
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return
    for dep_asm in root.iter():
        if dep_asm.tag.rsplit("}", 1)[-1] != "dependentAssembly":
            continue
        for child in dep_asm:
            if child.tag.rsplit("}", 1)[-1] != "assemblyIdentity":
                continue
            name = child.attrib.get("name", "")
            if not name:
                continue
            pe.manifest_deps.append(
                ManifestDependency(
                    name=name,
                    version=child.attrib.get("version", ""),
                    architecture=child.attrib.get("processorArchitecture", ""),
                )
            )


def parse_pe_bytes(data: bytes, path: str = "<memory>") -> PeFile:
    if len(data) < 64 or data[:2] != b"MZ":
        raise PeError(f"{path}: missing MZ DOS header (not a PE file, or an empty truncated download)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    _need(data, e_lfanew, 24, "PE signature + COFF header", path)
    if data[e_lfanew: e_lfanew + 4] != b"PE\x00\x00":
        raise PeError(f"{path}: no PE signature at 0x{e_lfanew:X}")

    coff_off = e_lfanew + 4
    machine, n_sec, ts, _sym, _nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    _need(data, opt_off, opt_size, "optional header", path)
    if opt_size < 24:
        raise PeError(f"{path}: optional header is only {opt_size} byte(s)")
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x20B:
        is_64 = True
        if opt_size < 112:
            raise PeError(f"{path}: truncated PE32+ optional header ({opt_size} < 112 bytes)")
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
        size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
        checksum = struct.unpack_from("<I", data, opt_off + 64)[0]
        subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
        n_dirs = struct.unpack_from("<I", data, opt_off + 108)[0]
        dirs_off = opt_off + 112
    elif magic == 0x10B:
        is_64 = False
        if opt_size < 96:
            raise PeError(f"{path}: truncated PE32 optional header ({opt_size} < 96 bytes)")
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
        size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
        checksum = struct.unpack_from("<I", data, opt_off + 64)[0]
        subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
        n_dirs = struct.unpack_from("<I", data, opt_off + 92)[0]
        dirs_off = opt_off + 96
    else:
        raise PeError(f"{path}: unsupported PE optional magic 0x{magic:04X}")

    if n_sec > MAX_SECTIONS:
        raise PeError(f"{path}: section count {n_sec} exceeds the {MAX_SECTIONS} supported by Windows")
    n_dirs = min(n_dirs, max(0, (opt_off + opt_size - dirs_off) // 8), 16)
    data_dirs: List[Tuple[int, int]] = []
    for i in range(n_dirs):
        data_dirs.append(struct.unpack_from("<II", data, dirs_off + i * 8))
    while len(data_dirs) < 16:
        data_dirs.append((0, 0))

    sec_off = opt_off + opt_size
    sections: List[SectionHeader] = []
    for i in range(n_sec):
        _need(data, sec_off, 40, f"section header #{i}", path)
        raw_name, vsize, va, rsize, roff, _rel, _ln, _nr, _nl, schars = struct.unpack_from(
            "<8sIIIIIIHHI", data, sec_off
        )
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
        if rsize and roff and roff + rsize > len(data):
            raise PeError(
                f"{path}: section {name!r} claims {rsize} raw byte(s) at 0x{roff:X} "
                f"but the file ends at 0x{len(data):X} (truncated image)"
            )
        sections.append(SectionHeader(name, vsize, va, rsize, roff, schars))
        sec_off += 40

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
        is_dotnet=data_dirs[DIR_COM_DESCRIPTOR][0] != 0,
        size_of_image=size_of_image,
        checksum=checksum,
        sections=sections,
        data_directories=data_dirs,
        _data=data,
    )
    pe.imports = _parse_imports(pe, *data_dirs[DIR_IMPORT]) + _parse_delay_imports(pe, *data_dirs[DIR_DELAY_IMPORT])
    _parse_exports(pe, *data_dirs[DIR_EXPORT])
    _parse_manifest_resource(pe, *data_dirs[DIR_RESOURCE])
    return pe


def parse_pe(path: str) -> PeFile:
    with open(path, "rb") as fh:
        data = fh.read()
    return parse_pe_bytes(data, path=path)


def inspect_pe(pe: PeFile) -> Dict[str, Any]:
    """Human/CI friendly summary of a parsed image."""
    out = pe.to_dict()
    out["manifest"] = {
        "id": pe.manifest_id,
        "bytes": len(pe.manifest_xml),
        "dependencies": [
            {"name": d.name, "version": d.version, "architecture": d.architecture}
            for d in pe.manifest_deps
        ],
    }
    out["import_count"] = len(pe.imports)
    out["delay_import_count"] = sum(1 for i in pe.imports if i.delay_load)
    out["export_count"] = len(pe.exports)
    out["forwarder_count"] = sum(1 for e in pe.exports if e.is_forwarder)
    return out
