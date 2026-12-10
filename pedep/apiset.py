"""
pedep.apiset — Windows API-Set Schema & System DLL Classifier
=============================================================
Parses ``apisetschema.dll`` (v2, v4, v6) directly on Windows so virtual
``api-ms-win-*`` and ``ext-ms-*`` imports resolve to their real host DLLs
(e.g. ``kernelbase.dll``, ``ucrtbase.dll``, ``advapi32.dll``), with an
accurate cross-platform fallback table when running on Linux or macOS.
"""

from __future__ import annotations

import os
import struct
from typing import Dict, List, Optional

from .pe import PeError, parse_pe

# Core Windows OS DLLs that live in System32/SysWOW64 and should never be
# bundled alongside a portable app (copying OS DLLs breaks cross-version Windows).
SYSTEM_DLLS = frozenset({
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
    "gdi32full.dll", "win32u.dll", "advapi32.dll", "sechost.dll", "rpcrt4.dll",
    "combase.dll", "ole32.dll", "oleaut32.dll", "shell32.dll", "shlwapi.dll",
    "shcore.dll", "comctl32.dll", "comdlg32.dll", "ws2_32.dll", "wsock32.dll",
    "mswsock.dll", "crypt32.dll", "bcrypt.dll", "bcryptprimitives.dll",
    "ncrypt.dll", "secur32.dll", "sspicli.dll", "cryptsp.dll", "rsaenh.dll",
    "ucrtbase.dll", "msvcrt.dll", "winmm.dll", "imm32.dll", "version.dll",
    "setupapi.dll", "cfgmgr32.dll", "devobj.dll", "userenv.dll", "profapi.dll",
    "psapi.dll", "iphlpapi.dll", "dnsapi.dll", "netapi32.dll", "winhttp.dll",
    "wininet.dll", "uxtheme.dll", "dwmapi.dll", "dxgi.dll", "d3d9.dll",
    "d3d11.dll", "d3d12.dll", "opengl32.dll", "glu32.dll", "avrt.dll",
    "powrprof.dll", "wtsapi32.dll", "wintrust.dll", "imagehlp.dll", "dbghelp.dll",
    "mpr.dll", "oleacc.dll", "uiautomationcore.dll", "propsys.dll", "mscoree.dll",
    "cabinet.dll", "msi.dll", "Normaliz.dll".lower(), "urlmon.dll", "iertutil.dll",
    "hid.dll", "xinput1_4.dll", "dsound.dll", "mmdevapi.dll", "mfplat.dll",
    "wevtapi.dll", "pdh.dll", "credui.dll", "cryptui.dll", "netutils.dll",
    "srvcli.dll", "wkscli.dll", "samcli.dll", "logoncli.dll", "authz.dll",
})

# Common redistributable DLLs (often missing on clean Windows machines unless
# bundled app-locally or installed via vcredist/MinGW).
REDIST_PREFIXES = (
    "vcruntime", "msvcp", "msvcr", "concrt", "vcomp", "mfc14", "ucrtbased",
    "libgcc_s_", "libstdc++", "libwinpthread", "libgomp",
)


def parse_apiset_section(sec: bytes) -> Dict[str, List[str]]:
    """Parse a Windows ``.apiset`` PE section (v2, v4, or v6) into {contract: [hosts]}."""
    if len(sec) < 12:
        return {}
    version = struct.unpack_from("<I", sec, 0)[0]
    out: Dict[str, List[str]] = {}

    if version == 6 and len(sec) >= 28:
        _ver, _sz, _flags, count, entry_off, _hash_off, _hf = struct.unpack_from("<IIIIIII", sec, 0)
        for i in range(count):
            off = entry_off + i * 24
            if off + 24 > len(sec):
                break
            _eflags, name_off, name_len, _hashed_len, val_off, val_count = struct.unpack_from("<IIIIII", sec, off)
            cname = sec[name_off: name_off + name_len].decode("utf-16le", "replace").lower()
            if not cname.endswith(".dll"):
                cname += ".dll"
            hosts: List[str] = []
            for j in range(val_count):
                voff = val_off + j * 20
                if voff + 20 > len(sec):
                    break
                _vf, _alias_off, _alias_len, host_off, host_len = struct.unpack_from("<IIIII", sec, voff)
                hname = sec[host_off: host_off + host_len].decode("utf-16le", "replace").lower()
                if hname and hname not in hosts:
                    hosts.append(hname)
            if cname:
                out[cname] = hosts
        return out

    if version == 4 and len(sec) >= 16:
        _ver, _sz, _flags, count = struct.unpack_from("<IIII", sec, 0)
        pos = 16
        for _ in range(count):
            if pos + 24 > len(sec):
                break
            _ef, name_off, name_len, _alias_off, _alias_len, data_off = struct.unpack_from("<IIIIII", sec, pos)
            pos += 24
            cname = sec[name_off: name_off + name_len].decode("utf-16le", "replace").lower()
            if not cname.endswith(".dll"):
                cname += ".dll"
            hosts = []
            if data_off + 8 <= len(sec):
                _df, vcount = struct.unpack_from("<II", sec, data_off)
                vpos = data_off + 8
                for _k in range(vcount):
                    if vpos + 20 > len(sec):
                        break
                    _vf, _ao, _al, ho, hl = struct.unpack_from("<IIIII", sec, vpos)
                    vpos += 20
                    hname = sec[ho: ho + hl].decode("utf-16le", "replace").lower()
                    if hname and hname not in hosts:
                        hosts.append(hname)
            if cname:
                out[cname] = hosts
        return out

    if version == 2 and len(sec) >= 8:
        count = struct.unpack_from("<I", sec, 4)[0]
        pos = 8
        for _ in range(count):
            if pos + 12 > len(sec):
                break
            name_off, name_len, data_off = struct.unpack_from("<III", sec, pos)
            pos += 12
            cname = sec[name_off: name_off + name_len].decode("utf-16le", "replace").lower()
            if not cname.endswith(".dll"):
                cname += ".dll"
            hosts = []
            if data_off + 4 <= len(sec):
                vcount = struct.unpack_from("<I", sec, data_off)[0]
                vpos = data_off + 4
                for _k in range(vcount):
                    if vpos + 16 > len(sec):
                        break
                    _ao, _al, ho, hl = struct.unpack_from("<IIII", sec, vpos)
                    vpos += 16
                    hname = sec[ho: ho + hl].decode("utf-16le", "replace").lower()
                    if hname and hname not in hosts:
                        hosts.append(hname)
            if cname:
                out[cname] = hosts
    return out


class ApiSetResolver:
    """Maps virtual ``api-ms-win-*`` / ``ext-ms-*`` DLLs to real host DLLs."""

    def __init__(self, apiset_path: Optional[str] = None) -> None:
        self.mapping: Dict[str, List[str]] = {}
        self.source: str = "builtin-fallback"
        if apiset_path is None:
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            cand = os.path.join(sys_root, "System32", "apisetschema.dll")
            if os.path.isfile(cand):
                apiset_path = cand
        if apiset_path and os.path.isfile(apiset_path):
            try:
                pe = parse_pe(apiset_path)
                sec = pe.section_bytes(".apiset")
                if sec:
                    self.mapping = parse_apiset_section(sec)
                    self.source = apiset_path
            except (OSError, PeError):
                pass

    @staticmethod
    def is_virtual(dll_name: str) -> bool:
        low = dll_name.lower()
        return low.startswith(("api-ms-win-", "ext-ms-win-", "ext-ms-"))

    def resolve(self, dll_name: str) -> List[str]:
        low = dll_name.lower()
        if not low.endswith(".dll"):
            low += ".dll"
        if low in self.mapping:
            return list(self.mapping[low])
        # Strip trailing version segment (-l1-1-0.dll) for approximate match
        base = low.rsplit("-l", 1)[0]
        for k, hosts in self.mapping.items():
            if k.startswith(base + "-l"):
                return list(hosts)
        if low.startswith("api-ms-win-crt-"):
            return ["ucrtbase.dll"]
        if low.startswith("api-ms-win-core-"):
            return ["kernelbase.dll", "kernel32.dll"]
        if low.startswith("api-ms-win-security-"):
            return ["advapi32.dll", "sechost.dll"]
        if low.startswith("api-ms-win-service-"):
            return ["sechost.dll", "advapi32.dll"]
        return []


def classify_dll(dll_name: str, apiset: Optional[ApiSetResolver] = None) -> str:
    """Return one of: 'api_set', 'system', 'redist', 'app'."""
    low = dll_name.lower()
    if (apiset and apiset.is_virtual(low)) or ApiSetResolver.is_virtual(low):
        return "api_set"
    if low in SYSTEM_DLLS:
        return "system"
    if low.startswith(REDIST_PREFIXES):
        return "redist"
    return "app"
