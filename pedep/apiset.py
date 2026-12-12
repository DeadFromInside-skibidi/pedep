"""
pedep.apiset — Windows API-Set Schema & System DLL Classifier
=============================================================
Parses ``apisetschema.dll`` (v2, v4, v6) directly on Windows so virtual
``api-ms-win-*`` and ``ext-ms-*`` imports resolve to their real host DLLs
(e.g. ``kernelbase.dll``, ``ucrtbase.dll``, ``advapi32.dll``), with an
accurate cross-platform fallback table when running on Linux or macOS.

Schema layout (from ``API_SET_SCHEMA_HEADER*`` / ``API_SET_NAMESPACE_ENTRY*``
/ ``API_SET_VALUE_ENTRY*`` as documented by Windows internals research):

* header v2: ``{Version, Count}`` then 12-byte entries ``{NameOff, NameLen, DataOff}``;
  the data block is ``{Count, VALUE_ENTRY_V2[16] {NameOff, NameLen, ValueOff, ValueLen}}``.
* header v4: ``{Version, Size, Flags, Count}`` then 24-byte entries
  ``{Flags, NameOff, NameLen, HashedLen, AliasOff, AliasLen, DataOff}``;
  the data block is ``{Flags, Count, VALUE_ENTRY[20]}``.
* header v6: ``{Version, Size, Flags, Count, EntryOff, HashOff, HashFactor}``
  then 24-byte entries and inline ``VALUE_ENTRY[20]`` arrays at ``ValueOffset``.

A value entry whose ``Flags`` has bit 0 set is a *namespace alias*: the string
at ``NameOffset`` is another contract, not a host DLL. Aliases are followed
(bounded) instead of being reported as a bogus DLL name.
"""

from __future__ import annotations

import os
import struct
from typing import Dict, List, Optional

from .pe import PeError, parse_pe

# Core Windows OS DLLs that live in System32/SysWOW64 and must never be
# bundled next to a portable app (copying OS DLLs breaks cross-version Windows).
SYSTEM_DLLS = frozenset({
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
    "gdi32full.dll", "win32u.dll", "advapi32.dll", "sechost.dll", "rpcrt4.dll",
    "combase.dll", "ole32.dll", "oleaut32.dll", "shell32.dll", "shlwapi.dll",
    "shcore.dll", "comctl32.dll", "comdlg32.dll", "ws2_32.dll", "wsock32.dll",
    "mswsock.dll", "crypt32.dll", "bcrypt.dll", "bcryptprimitives.dll",
    "ncrypt.dll", "secur32.dll", "sspicli.dll", "cryptsp.dll", "rsaenh.dll",
    "ucrtbase.dll", "msvcrt.dll", "msvcp_win.dll", "winmm.dll", "imm32.dll",
    "version.dll", "setupapi.dll", "cfgmgr32.dll", "devobj.dll", "userenv.dll",
    "profapi.dll", "psapi.dll", "iphlpapi.dll", "dnsapi.dll", "netapi32.dll",
    "winhttp.dll", "wininet.dll", "uxtheme.dll", "dwmapi.dll", "dxgi.dll",
    "d3d9.dll", "d3d11.dll", "d2d1.dll", "dwrite.dll", "dcomp.dll", "d3d12.dll",
    "opengl32.dll", "glu32.dll", "avrt.dll", "powrprof.dll", "wtsapi32.dll",
    "wintrust.dll", "imagehlp.dll", "dbghelp.dll", "mpr.dll", "oleacc.dll",
    "uiautomationcore.dll", "propsys.dll", "mscoree.dll", "cabinet.dll",
    "msi.dll", "normaliz.dll", "urlmon.dll", "iertutil.dll", "hid.dll",
    "xinput1_4.dll", "dsound.dll", "mmdevapi.dll", "mfplat.dll", "wevtapi.dll",
    "pdh.dll", "credui.dll", "cryptui.dll", "netutils.dll", "srvcli.dll",
    "wkscli.dll", "samcli.dll", "logoncli.dll", "authz.dll", "winmmbase.dll",
    "winspool.drv", "wldp.dll", "dxcore.dll", "textshaping.dll", "wintypes.dll",
    "windows.storage.dll", "inputhost.dll", "coremessaging.dll", "d3d10warp.dll",
    "d3d12core.dll", "msimg32.dll", "ntmarta.dll", "ssdpsrv.dll",
})

# A strict subset: Windows ignores app-local copies of these via KnownDLLs, so
# shipping them is at best dead weight and at worst a silent version conflict.
CRITICAL_SYSTEM_DLLS = frozenset({
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
    "gdi32full.dll", "win32u.dll", "advapi32.dll", "sechost.dll", "rpcrt4.dll",
    "msvcrt.dll", "ucrtbase.dll", "ole32.dll", "combase.dll", "shell32.dll",
})

# Common redistributable DLLs (missing on a clean Windows machine unless the
# app ships them app-locally or the user installed vcredist/MinGW).
REDIST_PREFIXES = (
    "vcruntime", "msvcp", "msvcr", "concrt", "vcomp", "mfc14",
    "ucrtbased", "ucrt", "vccorlib", "vcamp",
    "libgcc_s_", "libstdc++", "libwinpthread", "libgomp", "libssp-",
    "d3dcompiler_", "dxcompiler", "dxil", "swiftshader",
)

# Rough family fallbacks used when the live schema is unavailable (Linux/macOS
# CI, or an OS build whose schema layout we could not decode).
_FALLBACK_FAMILIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("api-ms-win-crt-", ("ucrtbase.dll",)),
    ("api-ms-win-core-synch", ("kernelbase.dll",)),
    ("api-ms-win-core-processthreads", ("kernelbase.dll",)),
    ("api-ms-win-core-libraryloader", ("kernelbase.dll",)),
    ("api-ms-win-core-memory", ("kernelbase.dll",)),
    ("api-ms-win-core-handle", ("kernelbase.dll",)),
    ("api-ms-win-core-heap", ("kernelbase.dll",)),
    ("api-ms-win-core-debug", ("kernelbase.dll",)),
    ("api-ms-win-core-errorhandling", ("kernelbase.dll",)),
    ("api-ms-win-core-file", ("kernelbase.dll",)),
    ("api-ms-win-core-io", ("kernelbase.dll",)),
    ("api-ms-win-core-registry", ("kernelbase.dll",)),
    ("api-ms-win-core-string", ("kernelbase.dll",)),
    ("api-ms-win-core-localization", ("kernelbase.dll",)),
    ("api-ms-win-core-realtime", ("kernelbase.dll",)),
    ("api-ms-win-core-timezone", ("kernelbase.dll",)),
    ("api-ms-win-core-sysinfo", ("kernelbase.dll",)),
    ("api-ms-win-core-path", ("kernelbase.dll",)),
    ("api-ms-win-core-console", ("kernelbase.dll",)),
    ("api-ms-win-core-profile", ("kernelbase.dll",)),
    ("api-ms-win-core-rtlsupport", ("ntdll.dll",)),
    ("api-ms-win-core-", ("kernelbase.dll", "kernel32.dll")),
    ("api-ms-win-security-", ("advapi32.dll", "sechost.dll")),
    ("api-ms-win-service-", ("sechost.dll", "advapi32.dll")),
    ("api-ms-win-eventing-", ("wevtapi.dll", "advapi32.dll")),
    ("api-ms-win-shcore-", ("shcore.dll",)),
    ("api-ms-win-shell-", ("shell32.dll", "shlwapi.dll")),
    ("api-ms-win-appmodel-", ("kernel.appcore.dll", "shcore.dll")),
    ("api-ms-win-devices-", ("cfgmgr32.dll",)),
    ("api-ms-win-dx-d3dkmt", ("gdi32.dll", "d3d11.dll")),
    ("api-ms-win-gdi-", ("gdi32.dll",)),
    ("api-ms-win-rtcore-", ("ntdll.dll",)),
    ("api-ms-win-power-", ("powrprof.dll",)),
    ("api-ms-win-mm-", ("winmm.dll",)),
    ("api-ms-win-net-", ("ws2_32.dll",)),
    ("api-ms-win-ntuser-", ("user32.dll",)),
)

_VALUE_FLAG_ALIAS = 0x1


def _decode_utf16(sec: bytes, off: int, length: int) -> str:
    """Decode a UTF-16LE string field, or return ``""`` when the range is bad."""
    if length <= 0 or off < 0 or off + length > len(sec) or length % 2:
        return ""
    try:
        text = sec[off: off + length].decode("utf-16le", "strict")
    except UnicodeDecodeError:
        return ""
    text = text.split("\x00", 1)[0]
    if not text or any(ord(ch) < 0x20 for ch in text):
        return ""
    return text


def _normalise_contract(name: str) -> str:
    low = name.lower()
    if low and not low.endswith(".dll"):
        low += ".dll"
    return low


class ApiSetResolver:
    """Maps virtual ``api-ms-win-*`` / ``ext-ms-*`` DLLs to real host DLLs."""

    def __init__(self, apiset_path: Optional[str] = None) -> None:
        self.mapping: Dict[str, List[str]] = {}
        self.aliases: Dict[str, List[str]] = {}
        self.source: str = "builtin-fallback"
        self.schema_version: int = 0
        self.warnings: List[str] = []
        if apiset_path is None:
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            cand = os.path.join(sys_root, "System32", "apisetschema.dll")
            if os.path.isfile(cand):
                apiset_path = cand
        if apiset_path and os.path.isfile(apiset_path):
            self.load_schema(apiset_path)

    # ---- schema loading ------------------------------------------------
    def load_schema(self, apiset_path: str) -> bool:
        try:
            pe = parse_pe(apiset_path)
        except (OSError, PeError) as exc:
            self.warnings.append(f"cannot read {apiset_path}: {exc}")
            return False
        sec = pe.section_bytes(".apiset")
        if not sec:
            self.warnings.append(f"{apiset_path} has no .apiset section")
            return False
        version = struct.unpack_from("<I", sec, 0)[0] if len(sec) >= 4 else 0
        mapping, aliases = parse_apiset_section_ex(sec)
        if not mapping:
            self.warnings.append(
                f"{apiset_path}: unsupported or empty .apiset schema (version {version})"
            )
            return False
        self.mapping = mapping
        self.aliases = aliases
        self.source = apiset_path
        self.schema_version = version
        return True

    # ---- queries -------------------------------------------------------
    @staticmethod
    def is_virtual(dll_name: str) -> bool:
        low = dll_name.lower()
        return low.startswith(("api-ms-win-", "ext-ms-win-", "ext-ms-"))

    def contracts(self) -> List[str]:
        return sorted(self.mapping)

    def resolve(self, dll_name: str) -> List[str]:
        """Return the real host DLLs for a virtual contract (empty if unknown)."""
        low = _normalise_contract(dll_name)
        return self._resolve_contract(low, depth=0)

    def _resolve_contract(self, low: str, depth: int) -> List[str]:
        if depth > 4:
            return []
        hosts = self.mapping.get(low)
        if hosts:
            return list(hosts)
        for alias in self.aliases.get(low, []):
            out = self._resolve_contract(alias, depth + 1)
            if out:
                return out
        # Tolerate a different contract version, e.g. an app imports
        # api-ms-win-core-file-l1-2-0 while the OS ships -l1-2-1.
        base = low.rsplit("-l", 1)[0] if "-l" in low else low[:-4] if low.endswith(".dll") else low
        for key, hosts in self.mapping.items():
            if key.startswith(base + "-l"):
                return list(hosts)
        for prefix, fallback in _FALLBACK_FAMILIES:
            if low.startswith(prefix):
                return list(fallback)
        return []


def parse_apiset_section_ex(sec: bytes) -> tuple[Dict[str, List[str]], Dict[str, List[str]]]:
    """Parse a ``.apiset`` section into ``({contract: [hosts]}, {contract: [aliases]})``."""
    mapping: Dict[str, List[str]] = {}
    aliases: Dict[str, List[str]] = {}
    if len(sec) < 8:
        return mapping, aliases
    version = struct.unpack_from("<I", sec, 0)[0]

    def add_value(cname: str, flags: int, target: str) -> None:
        if not cname or not target:
            return
        cname = _normalise_contract(cname)
        target = target.lower()
        if flags & _VALUE_FLAG_ALIAS:
            bucket = aliases.setdefault(cname, [])
            tgt = _normalise_contract(target)
            if tgt not in bucket:
                bucket.append(tgt)
            return
        bucket = mapping.setdefault(cname, [])
        if target not in bucket:
            bucket.append(target)

    if version == 6 and len(sec) >= 28:
        _ver, _sz, _flags, count, entry_off, _hash_off, _hf = struct.unpack_from("<IIIIIII", sec, 0)
        if count > 65536:
            return mapping, aliases
        for i in range(count):
            off = entry_off + i * 24
            if off + 24 > len(sec):
                break
            _eflags, name_off, name_len, _hashed_len, val_off, val_count = struct.unpack_from(
                "<IIIIII", sec, off
            )
            cname = _decode_utf16(sec, name_off, name_len)
            if not cname:
                continue
            for j in range(min(val_count, 4096)):
                voff = val_off + j * 20
                if voff + 20 > len(sec):
                    break
                vflags, alias_off, alias_len, host_off, host_len = struct.unpack_from(
                    "<IIIII", sec, voff
                )
                # Flags bit 0 means the first string is an alias contract and
                # the second is unused; otherwise it is a plain host DLL. Some
                # schema builds set bit 0 on plain entries, so only treat the
                # string as an alias when it really names a virtual contract.
                alias_str = _decode_utf16(sec, alias_off, alias_len)
                host_str = _decode_utf16(sec, host_off, host_len)
                if vflags & _VALUE_FLAG_ALIAS and ApiSetResolver.is_virtual(alias_str):
                    add_value(cname, vflags, alias_str)
                elif host_str:
                    add_value(cname, 0, host_str)
                elif alias_str:
                    add_value(cname, vflags, alias_str)
        return mapping, aliases

    if version == 4 and len(sec) >= 16:
        _ver, _sz, _flags, count = struct.unpack_from("<IIII", sec, 0)
        if count > 65536:
            return mapping, aliases
        pos = 16
        for _ in range(count):
            if pos + 24 > len(sec):
                break
            _ef, name_off, name_len, _alias_off, _alias_len, data_off = struct.unpack_from(
                "<IIIIII", sec, pos
            )
            pos += 24
            cname = _decode_utf16(sec, name_off, name_len)
            if not cname or data_off + 8 > len(sec):
                continue
            _df, vcount = struct.unpack_from("<II", sec, data_off)
            vpos = data_off + 8
            for _k in range(min(vcount, 4096)):
                if vpos + 20 > len(sec):
                    break
                vflags, _ao, _al, ho, hl = struct.unpack_from("<IIIII", sec, vpos)
                vpos += 20
                add_value(cname, vflags, _decode_utf16(sec, ho, hl))
        return mapping, aliases

    if version == 2 and len(sec) >= 8:
        count = struct.unpack_from("<I", sec, 4)[0]
        if count > 65536:
            return mapping, aliases
        pos = 8
        for _ in range(count):
            if pos + 12 > len(sec):
                break
            name_off, name_len, data_off = struct.unpack_from("<III", sec, pos)
            pos += 12
            cname = _decode_utf16(sec, name_off, name_len)
            if not cname or data_off + 4 > len(sec):
                continue
            vcount = struct.unpack_from("<I", sec, data_off)[0]
            vpos = data_off + 4
            for _k in range(min(vcount, 4096)):
                if vpos + 16 > len(sec):
                    break
                _ao, _al, ho, hl = struct.unpack_from("<IIII", sec, vpos)
                vpos += 16
                add_value(cname, 0, _decode_utf16(sec, ho, hl))
    return mapping, aliases


def parse_apiset_section(sec: bytes) -> Dict[str, List[str]]:
    """Parse a Windows ``.apiset`` PE section (v2, v4, or v6) into {contract: [hosts]}."""
    return parse_apiset_section_ex(sec)[0]


def is_system_dll(dll_name: str) -> bool:
    return dll_name.lower() in SYSTEM_DLLS


def classify_dll(dll_name: str, apiset: Optional[ApiSetResolver] = None) -> str:
    """Return one of: ``'api_set'``, ``'system'``, ``'redist'``, ``'app'``.

    System wins over redist so ``msvcp_win.dll`` (a Windows component) is never
    reported as a bundleable Visual C++ redistributable.
    """
    low = dll_name.lower()
    if (apiset and apiset.is_virtual(low)) or ApiSetResolver.is_virtual(low):
        return "api_set"
    if low in SYSTEM_DLLS:
        return "system"
    if low.startswith(REDIST_PREFIXES):
        return "redist"
    return "app"
