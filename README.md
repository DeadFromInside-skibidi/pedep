<div align="center">

# 🔍 PEDep

### Pure-Python Windows PE/DLL Dependency Analyzer, ABI Verifier & Portable App Bundler

*Static `ldd` + live API-Set resolver + export/ordinal ABI checker + isolated DLL bundler for PE32/PE32+ binaries*

[![CI](https://github.com/DeadFromInside-skibidi/pedep/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/pedep/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Platform: Windows | Linux | macOS](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Linux%20%7C%20macOS-0078D6?logo=windows&logoColor=white)](#-quick-start)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## 💡 What Problem Does PEDep Solve?

You compile a C, C++, Rust, Zig, MinGW, CUDA, or SDL2 `.exe`/`.pyd` on Windows — it runs fine on your own machine (because MSYS2, vcpkg, or compiler toolchains are on your `PATH`), then crashes on a user's clean Windows PC with:

- *"The code execution cannot proceed because `libstdc++-6.dll` / `vcruntime140_1.dll` / `SDL2.dll` was not found."*
- *"The application was unable to start correctly (`0xc000007b`)."* (`x86` vs `x64` vs `ARM64` DLL mismatch)
- *"The procedure entry point `FooBar` could not be located in the dynamic link library."*

Classic tools like Dependency Walker freeze on modern Windows `api-ms-win-core-*` API-Set virtual DLLs and forwarded exports, while MSI/NSIS installers are overkill for portable tools and CLI releases.

**PEDep** parses PE32/PE32+ binaries directly in pure Python (zero third-party runtime dependencies; works natively on Windows and cross-inspects PEs on Linux/macOS), resolves API-Set contracts, verifies transitive exports & ordinals across forwarded chains, and builds an **isolated portable folder or `.zip`** verified with host `PATH` disabled.

### 🎯 Who Is PEDep For?
- **Indie C/C++/Rust/Zig developers** shipping portable `.zip` Windows builds or GitHub Releases.
- **Python extension maintainers** checking native `.pyd` wheel DLL dependencies before distributing with `cibuildwheel`.
- **CI pipelines & reverse engineers** needing scriptable JSON dependency graphs and exit-code ABI checks (`pedep verify`).

---

## ✨ Key Capabilities

| Capability | Details |
|---|---|
| 🧠 **PE32 & PE32+ Binary Parser** | Decodes DOS/COFF headers, sections, `.NET/CLR` data directories, normal Import Address Tables, **delay-load imports** (RVA & VA formats), Export tables, **forwarded exports** (`KERNEL32.Sleep → KERNELBASE.Sleep`), and embedded `RT_MANIFEST` `<dependentAssembly>` XML. |
| 🧩 **Live API-Set Resolver** | Parses `C:\Windows\System32\apisetschema.dll` (`.apiset` v2 / v4 / v6) directly on Windows so virtual `api-ms-win-*` and `ext-ms-*` DLLs resolve accurately, with a built-in fallback mapping table for Linux/macOS analysis. |
| 🛡️ **ABI & Symbol Verifier** | Flags missing transitive DLLs, architecture mismatches (`x86` / `x64` / `ARM64`), missing named exports or `#ordinal` entries, and broken forwarder chains — exiting with code `1` on errors for CI gates. |
| 📦 **Isolated Portable Bundler** | Copies required application DLLs and redistributables (`vcruntime*`, `msvcp*`, `libstdc++*`, `libgcc_s_*`, `libwinpthread*`) alongside your binary, automatically excludes core OS DLLs (`kernel32.dll`, `user32.dll`, `ucrtbase.dll`, …), optionally outputs a `.zip`, and re-verifies the output with `--no-path`. |

---

## ⚡ Quick Start

### 1. Install

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/pedep
```

*(Or clone locally and run `pip install -e .` — Python 3.10+ only, zero external packages.)*

> 💡 If `pedep` isn't recognized on Windows, your Python `Scripts` folder is not on `PATH`; run `python -m pedep` instead.

### 2. Common Workflows

```powershell
# Inspect PE headers, sections, imports, exports & manifest dependencies
pedep inspect path\to\app.exe

# Verify transitive DLLs, architectures & symbol/ordinal exports (exits 1 if broken)
pedep verify path\to\app.exe -L build\bin

# Bundle binary + non-OS DLLs into a portable folder & verified ZIP archive
pedep bundle path\to\app.exe -o dist\MyApp --zip dist\MyApp-win64.zip

# Emit dependency edges as machine-readable JSON for CI
pedep graph path\to\app.exe --json

# Resolve a Windows API-Set contract on your host
pedep apiset api-ms-win-crt-runtime-l1-1-0.dll
```

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `pedep inspect <binary>` | — | Show PE type (`PE32`/`PE32+`), arch, subsystem, `.NET/CLR` status, sections, imports, exports, and manifest dependencies |
| `pedep verify <binary>` | `-L <dir>`, `--no-path`, `--no-system` | Check transitive DLL closure, arch compatibility, and symbol/ordinal resolution (returns exit code `1` on error) |
| `pedep bundle <binary>` | `-o <dir>` *(required)*, `-L <dir>`, `--no-redist`, `--no-path`, `--zip <path>` | Copy binary + non-OS DLLs to `<dir>`, optionally pack `.zip`, and re-verify in isolated mode (`--no-path`) |
| `pedep graph <binary>` | `-L <dir>`, `--no-path`, `--json` | Print directed DLL dependency edges (normal and `[delay]`) as text or JSON |
| `pedep apiset <dll>` | — | Inspect active API-Set schema source and resolve a contract name to host DLLs |

---

## 🧩 Architecture & Python API

```text
  app.exe / foo.pyd
        │
        ├──▶ pedep.pe       (DOS/PE32/PE32+ headers, IAT, delay-load, EAT, forwarders, RT_MANIFEST)
        ├──▶ pedep.apiset   (live System32\apisetschema.dll v2/v4/v6 parser + cross-OS fallback)
        ├──▶ pedep.resolver (BFS DLL closure + Windows search order + symbol/ordinal/arch checks)
        └──▶ pedep.bundler  (portable dir + .zip + isolated re-verification with PATH disabled)
```

```python
from pedep.resolver import verify_binary
from pedep.bundler import bundle_binary

report = verify_binary("dist/myapp.exe", search_dirs=["third_party/bin"])
if not report.ok:
    for issue in report.issues:
        print(issue.severity, issue.code, issue.message)

res = bundle_binary("dist/myapp.exe", output_dir="release/myapp", zip_output="release/myapp.zip")
print("Bundled files:", res.copied_files, "Isolated OK:", res.ok)
```

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/pedep
cd pedep
pip install -e .
python -m unittest discover -s tests -v
```

The test suite generates valid synthetic PE32/PE32+ executables & DLLs in temporary directories to test imports, delay-load imports, ordinals, forwarded exports, architecture mismatches, `.apiset` v6 binary parsing, and isolated bundling — and also verifies real host Windows binaries when run on Windows.

---

## ⚠️ Limitations

- Analyzes **static** import tables, delay-load import tables, and embedded `RT_MANIFEST` `<dependentAssembly>` XML; dynamic `LoadLibrary()` calls computed at runtime cannot be discovered without passing extra `-L` search directories.
- Does not generate, strip, or modify Authenticode signatures.

---

## 📄 License

[MIT](LICENSE)
