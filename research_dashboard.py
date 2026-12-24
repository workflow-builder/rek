"""Desktop interface for a local research notebook. No server, sockets or scanner integration."""
import argparse
import json
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, simpledialog, messagebox

from research_workspace import Workspace
from research_review import review_workspace
from research_references import local_references

class Dashboard:
    def __init__(self, root, workspace=None):
        self.root = root
        self.workspace = workspace
        self.visible_evidence = []
        self.visible_findings = []
        root.title("REK | Local Research Workspace")
        root.geometry("960x680")
        header = ttk.Frame(root, padding=10)
        header.pack(fill="x")
        ttk.Label(header, text="REK Research Workspace", font=("TkDefaultFont", 17, "bold")).pack(side="left")
        ttk.Button(header, text="Open workspace", command=self.open_workspace).pack(side="right", padx=4)
        ttk.Button(header, text="New workspace", command=self.create_workspace).pack(side="right", padx=4)
        self.status = ttk.Label(root, text="No workspace selected", padding=8)
        self.status.pack(fill="x")
        panes = ttk.Panedwindow(root, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=10, pady=10)
        left = ttk.Frame(panes, padding=5)
        right = ttk.Frame(panes, padding=5)
        panes.add(left, weight=1)
        panes.add(right, weight=2)
        ttk.Label(left, text="Imported evidence").pack(anchor="w")
        self.evidence = tk.Listbox(left, exportselection=False, height=8)
        self.evidence.pack(fill="both", expand=True)
        self.evidence.bind("<<ListboxSelect>>", self.show_evidence)
        ttk.Button(left, text="Import sanitized file", command=self.import_file).pack(fill="x", pady=4)
        ttk.Label(left, text="Human-authored findings").pack(anchor="w")
        self.findings = tk.Listbox(left, exportselection=False, height=8)
        self.findings.pack(fill="both", expand=True)
        self.findings.bind("<<ListboxSelect>>", self.show_finding)
        ttk.Button(left, text="Add cited observation", command=self.add_note).pack(fill="x", pady=3)
        ttk.Button(left, text="Record human review", command=self.review).pack(fill="x", pady=3)
        ttk.Button(right, text="Check report quality", command=self.quality).pack(anchor="w", pady=2)
        ttk.Button(right, text="View audit history", command=self.audit).pack(anchor="w", pady=2)
        ttk.Button(right, text="Defensive references", command=lambda: self.show(local_references())).pack(anchor="w", pady=2)
        ttk.Button(right, text="Preview reviewed export", command=self.export).pack(anchor="w", pady=2)
        self.preview = tk.Text(right, wrap="word", state="disabled")
        self.preview.pack(fill="both", expand=True, pady=5)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.refresh()

    def show(self, content):
        if not isinstance(content, str):
            content = json.dumps(content, indent=2, ensure_ascii=True)
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        self.preview.insert("1.0", content)
        self.preview.configure(state="disabled")

    def guarded(self, operation):
        try:
            return operation()
        except Exception as exc:
            messagebox.showerror("Workspace", str(exc), parent=self.root)

    def require(self):
        if self.workspace is None:
            raise ValueError("Open or create a workspace first")
        return self.workspace

    def replace_workspace(self, w):
        old = self.workspace
        self.workspace = w
        if old:
            old.close()
        self.show("")
        self.refresh()

    def create_workspace(self):
        parent = filedialog.askdirectory(parent=self.root, title="Choose parent folder")
        if not parent:
            return
        name = simpledialog.askstring("Workspace", "Name", parent=self.root)
        if not name:
            return
        directory = simpledialog.askstring("Workspace", "New folder name (one folder, not a path)", parent=self.root)
        if not directory:
            return
        if Path(directory).name != directory or directory in (".", ".."):
            messagebox.showerror("Workspace", "Choose a single folder name", parent=self.root)
            return
        authorization = simpledialog.askstring("Authorization", "Describe the approved data and review purpose:", parent=self.root)
        if not authorization:
            return
        self.guarded(lambda: self.replace_workspace(Workspace.create(Path(parent)/directory, name, authorization)))

    def open_workspace(self):
        path = filedialog.askdirectory(parent=self.root, title="Choose a REK workspace")
        if path:
            self.guarded(lambda: self.replace_workspace(Workspace(path)))

    def refresh(self):
        self.evidence.delete(0, "end")
        self.findings.delete(0, "end")
        self.visible_evidence = []
        self.visible_findings = []
        if not self.workspace:
            self.status.configure(text="No workspace selected")
            return
        self.visible_evidence = self.workspace.list_evidence()
        self.visible_findings = self.workspace.list_findings()
        self.status.configure(text=f"{self.workspace.root.name}  |  {len(self.visible_evidence)} evidence files  |  {len(self.visible_findings)} findings")
        for item in self.visible_evidence:
            self.evidence.insert("end", item["label"])
        for item in self.visible_findings:
            self.findings.insert("end", f"{item['status']} - {item['title']}")

    def selection(self, widget, values):
        sel = widget.curselection()
        if not sel:
            raise ValueError("Select an item")
        return values[sel[0]]

    def show_evidence(self, _event=None):
        if not self.evidence.curselection():
            return
        def work():
            e = self.require().evidence(self.selection(self.evidence, self.visible_evidence)["id"])
            self.show(e["label"] + "\n\n" + "\n".join(f"{i}: {line}" for i,line in enumerate(e["body"].splitlines(),1)))
        self.guarded(work)

    def show_finding(self, _event=None):
        if self.findings.curselection():
            self.guarded(lambda: self.show(self.selection(self.findings, self.visible_findings)))

    def import_file(self):
        if self.workspace is None:
            return self.guarded(self.require)
        path = filedialog.askopenfilename(parent=self.root, title="Select a sanitized, authorized text artifact")
        if path and messagebox.askyesno("Confirm import", "Have you checked this selected file is sanitized and authorized?", parent=self.root):
            self.guarded(lambda: (self.workspace.import_file(path, confirmed_sanitized=True), self.refresh()))

    def add_note(self):
        def work():
            w = self.require()
            evidence_id = self.selection(self.evidence,self.visible_evidence)["id"]
            title = simpledialog.askstring("Observation", "Human-authored title", parent=self.root)
            if not title:
                return
            first = simpledialog.askinteger("Citation", "First evidence line", minvalue=1,parent=self.root)
            if first is None:
                return
            last = simpledialog.askinteger("Citation", "Last evidence line", minvalue=first,parent=self.root)
            if last is None:
                return
            strings = []
            for label in ("Observed facts", "Limitations / uncertainty", "Remediation"):
                value = simpledialog.askstring("Observation", label, parent=self.root)
                if not value:
                    return
                strings.append(value)
            w.add_finding(title,evidence_id,first,last,*strings)
            self.refresh()
        self.guarded(work)

    def review(self):
        def work():
            w = self.require()
            item = self.selection(self.findings,self.visible_findings)
            if messagebox.askyesno("Human review", "Have you personally reviewed the observation, limitations, remediation and cited evidence?", parent=self.root):
                w.review(item["id"],confirmed=True)
                self.refresh()
        self.guarded(work)

    def quality(self):
        self.guarded(lambda: self.show(review_workspace(self.require())))

    def audit(self):
        self.guarded(lambda: self.show(self.require().audit_history()))

    def export(self):
        self.guarded(lambda: self.show(self.require().export()))

    def close(self):
        if self.workspace:
            self.workspace.close()
        self.root.destroy()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("workspace", nargs="?")
    a = p.parse_args()
    root = tk.Tk()
    try:
        workspace = Workspace(a.workspace) if a.workspace else None
        Dashboard(root,workspace)
        root.mainloop()
    except (ValueError,OSError) as exc:
        root.destroy()
        p.error(str(exc))

if __name__ == "__main__":
    main()
