"""
pedep.gui — Desktop GUI (Tkinter)
=================================
A small Windows-style dialog in front of the same code the CLI uses:

* **Inspect** — pick an ``.exe``/``.dll``/``.pyd`` and read headers, imports,
  exports and manifest dependencies.
* **Verify** — run the full dependency/ABI check with extra search folders.
* **Bundle** — copy the app plus its non-OS DLLs to a folder and/or ZIP, then
  show the isolated verification result.
* **API-Set** — resolve ``api-ms-win-*`` contracts against the live schema.

Long operations run on a worker thread so the window never freezes.
"""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Callable, List, Optional


class PedepApp(ttk.Frame):
    def __init__(self, master: tk.Tk) -> None:
        super().__init__(master, padding=8)
        self.master = master
        self.pack(fill="both", expand=True)
        self._queue: "queue.Queue[Callable[[], None]]" = queue.Queue()

        self.binary_var = tk.StringVar()
        self.outdir_var = tk.StringVar()
        self.zip_var = tk.StringVar()
        self.search_var = tk.StringVar()
        self.no_path_var = tk.BooleanVar(value=False)
        self.no_redist_var = tk.BooleanVar(value=False)
        self.force_var = tk.BooleanVar(value=False)
        self.contract_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Ready")

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True)
        notebook.add(self._tab_inspect(notebook), text="Inspect")
        notebook.add(self._tab_verify(notebook), text="Verify")
        notebook.add(self._tab_bundle(notebook), text="Bundle")
        notebook.add(self._tab_apiset(notebook), text="API-Set")

        ttk.Separator(self).pack(fill="x", pady=(6, 2))
        ttk.Label(self, textvariable=self.status_var, anchor="w").pack(fill="x")
        self._after_id: Optional[str] = self.after(80, self._drain)
        master.protocol("WM_DELETE_WINDOW", self._on_close)

    def _on_close(self) -> None:
        if self._after_id is not None:
            try:
                self.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None
        self.master.destroy()

    # ---- helpers -------------------------------------------------------
    def _text_box(self, parent: tk.Widget, height: int = 14) -> tk.Text:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True, pady=(6, 0))
        box = tk.Text(frame, height=height, wrap="none", font=("Consolas", 9))
        yscroll = ttk.Scrollbar(frame, orient="vertical", command=box.yview)
        xscroll = ttk.Scrollbar(frame, orient="horizontal", command=box.xview)
        box.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        box.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return box

    @staticmethod
    def _write(box: tk.Text, text: str) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        box.configure(state="disabled")

    def _browse_file(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.master,
            title="Select a PE binary",
            filetypes=[("PE binaries", "*.exe *.dll *.pyd *.sys *.drv"), ("All files", "*.*")],
        )
        if path:
            self.binary_var.set(path)

    def _browse_dir(self, var: tk.StringVar, title: str) -> None:
        path = filedialog.askdirectory(parent=self.master, title=title)
        if path:
            var.set(path)

    def _run(
        self,
        label: str,
        target_box: tk.Text,
        work: Callable[[], str],
        on_error: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.status_var.set(f"{label}…")
        self.update_idletasks()

        def runner() -> None:
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001 - shown to the user
                message = f"ERROR: {exc}"
                self._queue.put(
                    lambda msg=message: (self.status_var.set(msg), on_error and on_error(msg))
                )
                return
            self._queue.put(lambda res=result, box=target_box: (
                self.status_var.set("Ready"),
                self._write(box, res) if res else None,
            ))

        threading.Thread(target=runner, daemon=True).start()

    def _drain(self) -> None:
        try:
            while True:
                self._queue.get_nowait()()
        except queue.Empty:
            pass
        self._after_id = self.after(80, self._drain)

    def _search_dirs(self) -> List[str]:
        return [p.strip() for p in self.search_var.get().split(os.pathsep) if p.strip()]

    # ---- tabs ----------------------------------------------------------
    def _target_row(self, parent: tk.Widget) -> None:
        row = ttk.Frame(parent)
        row.pack(fill="x")
        ttk.Label(row, text="Binary:").pack(side="left")
        ttk.Entry(row, textvariable=self.binary_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row, text="Browse…", command=self._browse_file).pack(side="left")

    def _tab_inspect(self, parent: tk.Widget) -> tk.Widget:
        tab = ttk.Frame(parent, padding=8)
        self._target_row(tab)
        box = self._text_box(tab)
        self.inspect_box = box

        def show() -> None:
            path = self.binary_var.get().strip()

            def run() -> str:
                from .inspector import inspect_target

                if not path:
                    raise ValueError("choose a binary first")
                info = inspect_target(path)
                lines = [
                    f"{info['path']}",
                    f"Type: {info['kind'].upper()} ({info['arch']}, {info['format']}, {info['subsystem']})",
                    f"Image base 0x{info['image_base']:X}  entry 0x{info['entry_point_rva']:X}  .NET: {info['is_dotnet']}",
                    f"File size {info['file_size']} bytes  image size {info['size_of_image']} bytes",
                    "",
                    "Sections:",
                ]
                for s in info["sections"]:
                    lines.append(
                        f"  {s['name']:<9} VA 0x{s['virtual_address']:08X} vsize {s['virtual_size']:<8} "
                        f"raw 0x{s['raw_offset']:08X} ({s['raw_size']})"
                    )
                lines.append("")
                lines.append(f"Imports ({len(info['imports'])}):")
                for imp in info["imports"]:
                    tag = "  [delay-load]" if imp["delay_load"] else ""
                    names = ", ".join(imp["symbols"][:8]) + ("…" if len(imp["symbols"]) > 8 else "")
                    ords = ", ".join(f"#{o}" for o in imp["ordinals"])
                    detail = "; ".join(x for x in (names, ords) if x)
                    lines.append(f"  {imp['dll']:<34} {detail}{tag}")
                lines.append("")
                lines.append(f"Exports ({info['export_count']}, {info['forwarder_count']} forwarded):")
                for e in info["exports"][:200]:
                    name = e["name"] or f"#{e['ordinal']}"
                    fwd = f" -> {e['forwarder']}" if e["forwarder"] else ""
                    lines.append(f"  {name}{fwd}")
                deps = info["manifest"]["dependencies"]
                if deps:
                    lines.append("")
                    lines.append(f"Manifest dependencies (resource id {info['manifest']['id']}):")
                    for d in deps:
                        lines.append(f"  {d['name']} {d['version']} {d['architecture']}".rstrip())
                return "\n".join(lines)

            self._run("Inspecting", box, run)

        ttk.Button(tab, text="Inspect", command=show).pack(anchor="e", pady=(6, 0))
        return tab

    def _tab_verify(self, parent: tk.Widget) -> tk.Widget:
        tab = ttk.Frame(parent, padding=8)
        self._target_row(tab)
        opts = ttk.Frame(tab)
        opts.pack(fill="x", pady=(6, 0))
        ttk.Label(opts, text="Search dirs (; separated):").pack(side="left")
        ttk.Entry(opts, textvariable=self.search_var).pack(side="left", fill="x", expand=True, padx=6)
        row2 = ttk.Frame(tab)
        row2.pack(fill="x", pady=(4, 0))
        ttk.Checkbutton(row2, text="Ignore PATH", variable=self.no_path_var).pack(side="left")
        box = self._text_box(tab)
        self.verify_box = box

        def show() -> None:
            path = self.binary_var.get().strip()
            search_dirs = self._search_dirs()
            use_path = not self.no_path_var.get()

            def run() -> str:
                from .inspector import verify_target

                if not path:
                    raise ValueError("choose a binary first")
                res = verify_target(path, search_dirs=search_dirs, use_path=use_path)
                report = res["report"]
                lines = [f"Target: {report.root.path} ({report.root.arch})", f"API-Set schema: {report.apiset_source}", ""]
                for mod in sorted(report.modules.values(), key=lambda m: (m.kind, m.name.lower())):
                    if mod.kind == "root":
                        continue
                    loc = mod.path or (", ".join(mod.api_hosts) if mod.api_hosts else "not found")
                    lines.append(f"[{mod.kind:<13}] {mod.name:<34} -> {loc}")
                lines.append("")
                if report.issues:
                    lines.append("Diagnostics:")
                    for iss in report.issues:
                        mark = "x" if iss.severity == "error" else "!"
                        lines.append(f"  {mark} [{iss.code}] {iss.message}")
                else:
                    lines.append("OK: all DLL dependencies, architectures and exported symbols verified")
                return "\n".join(lines)

            self._run("Verifying", box, run, lambda msg: messagebox.showerror("Verify failed", msg, parent=self.master))

        ttk.Button(tab, text="Verify", command=show).pack(anchor="e", pady=(6, 0))
        return tab

    def _tab_bundle(self, parent: tk.Widget) -> tk.Widget:
        tab = ttk.Frame(parent, padding=8)
        self._target_row(tab)

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(6, 0))
        ttk.Label(row, text="Output dir:").pack(side="left")
        ttk.Entry(row, textvariable=self.outdir_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row, text="Browse…", command=lambda: self._browse_dir(self.outdir_var, "Bundle output folder")).pack(side="left")

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(4, 0))
        ttk.Label(row, text="ZIP (optional):").pack(side="left")
        ttk.Entry(row, textvariable=self.zip_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row, text="Save as…", command=self._pick_zip).pack(side="left")

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(4, 0))
        ttk.Label(row, text="Search dirs:").pack(side="left")
        ttk.Entry(row, textvariable=self.search_var).pack(side="left", fill="x", expand=True, padx=6)

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(4, 0))
        ttk.Checkbutton(row, text="Ignore PATH", variable=self.no_path_var).pack(side="left")
        ttk.Checkbutton(row, text="Skip redistributables", variable=self.no_redist_var).pack(side="left", padx=8)
        ttk.Checkbutton(row, text="Bundle even if broken", variable=self.force_var).pack(side="left")

        box = self._text_box(tab)
        self.bundle_box = box

        def show() -> None:
            path = self.binary_var.get().strip()
            out = self.outdir_var.get().strip()
            search_dirs = self._search_dirs()
            include_redist = not self.no_redist_var.get()
            use_path = not self.no_path_var.get()
            zip_output = self.zip_var.get().strip() or None
            allow_issues = self.force_var.get()

            def run() -> str:
                from .bundler import bundle_binary

                if not path:
                    raise ValueError("choose a binary first")
                if not out:
                    raise ValueError("choose an output directory")
                res = bundle_binary(
                    path,
                    output_dir=out,
                    search_dirs=search_dirs,
                    include_redist=include_redist,
                    use_path=use_path,
                    zip_output=zip_output,
                    allow_issues=allow_issues,
                )
                lines = [f"Bundled {len(res.copied_files)} file(s) -> {res.output_dir}"]
                for p in res.copied_files:
                    lines.append(f"  + {os.path.relpath(p, res.output_dir)}")
                if res.zip_path:
                    lines.append(f"  Archive: {res.zip_path} (read back and CRC-checked)")
                if res.skipped_files:
                    lines.append(f"  Skipped {len(res.skipped_files)} OS/API-Set DLL(s)")
                lines.append("")
                if res.verify_report and res.verify_report.ok:
                    lines.append("OK: isolated bundle verification passed (no host PATH needed)")
                elif res.verify_report:
                    lines.append("Isolated verification problems:")
                    for iss in res.verify_report.issues:
                        mark = "x" if iss.severity == "error" else "!"
                        lines.append(f"  {mark} [{iss.code}] {iss.message}")
                for problem in res.problems:
                    lines.append(f"  x {problem}")
                return "\n".join(lines)

            self._run("Bundling", box, run, lambda msg: messagebox.showerror("Bundle failed", msg, parent=self.master))

        ttk.Button(tab, text="Bundle", command=show).pack(anchor="e", pady=(6, 0))
        return tab

    def _pick_zip(self) -> None:
        path = filedialog.asksaveasfilename(parent=self.master, title="Save ZIP", defaultextension=".zip",
                                            filetypes=[("ZIP archive", "*.zip")])
        if path:
            self.zip_var.set(path)

    def _tab_apiset(self, parent: tk.Widget) -> tk.Widget:
        tab = ttk.Frame(parent, padding=8)
        row = ttk.Frame(tab)
        row.pack(fill="x")
        ttk.Label(row, text="Contract:").pack(side="left")
        ttk.Entry(row, textvariable=self.contract_var).pack(side="left", fill="x", expand=True, padx=6)
        box = self._text_box(tab, height=16)

        def show() -> None:
            name = self.contract_var.get().strip()

            def run() -> str:
                from .apiset import ApiSetResolver

                resolver = ApiSetResolver()
                lines = [f"Schema source: {resolver.source} (version {resolver.schema_version})"]
                lines.extend(f"  ! {w}" for w in resolver.warnings)
                if name:
                    hosts = resolver.resolve(name)
                    lines.append("")
                    lines.append(f"{name} -> {', '.join(hosts) if hosts else 'no mapping found'}")
                else:
                    lines.append("")
                    contracts = resolver.contracts()
                    lines.append(f"{len(contracts)} contract(s):")
                    for c in contracts:
                        lines.append(f"  {c:<52} -> {', '.join(resolver.mapping[c])}")
                return "\n".join(lines)

            self._run("Resolving API-Set", box, run)

        ttk.Button(tab, text="Resolve", command=show).pack(anchor="e", pady=(6, 0))
        return tab


def launch_gui() -> None:
    """Open the pedep desktop GUI (blocking until the window is closed)."""
    root = tk.Tk()
    root.title("PEDep — Windows PE/DLL Dependency Analyzer")
    root.geometry("980x660")
    root.minsize(760, 480)
    try:
        style = ttk.Style(root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        elif "winnative" in style.theme_names():
            style.theme_use("winnative")
    except tk.TclError:
        pass
    PedepApp(root)
    root.mainloop()


if __name__ == "__main__":
    launch_gui()
