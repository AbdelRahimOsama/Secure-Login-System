
import hashlib
import json
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
import tkinter as tk
from tkinter import filedialog, scrolledtext, ttk

from lab_algorithms import HASHES, Payload, Step, generate_keys, run_pipeline
from lab_files import FILE_MODES, MAX_FILE_BYTES, atomic_write, encrypt_file, open_package, read_limited

ACTIONS = {
    "S-DES": ("Encrypt", "Decrypt"),
    "DES": ("Encrypt", "Decrypt"),
    "RSA": ("Encrypt", "Decrypt"),
    "DH": ("Exchange",),
    "MD5": ("Hash",),
    "SHA-1": ("Hash",),
    "DSS": ("Sign", "Verify"),
    "SHA-256": ("Hash",),
}
KEY_ALGORITHMS = ("S-DES", "DES", "RSA", "DH", "DSS")
PACKAGE_TYPES = [("Secure Data Lab package", "*.sdl"), ("All files", "*.*")]
SOURCE_TYPES = [("All files", "*.*"), ("Text files", "*.txt"), ("Lab packages", "*.sdl")]
JSON_TYPES = [("JSON keys", "*.json")]
FRIENDLY_ERRORS = (OSError, ValueError, UnicodeError, RecursionError)


class DataLab(ttk.Frame):
    def __init__(self, parent, username, sign_out):
        super().__init__(parent, padding=14)
        self.keys = {}
        self.steps = []
        self.source = None
        self.file_buttons = []
        self.sign_out = ttk.Button(self, text="Sign out", command=sign_out)
        self.sign_out.pack(side="top", anchor="e")
        ttk.Label(self, text=f"Secure Data Lab  |  {username}", style="Title.TLabel").pack(anchor="w")

        self.status = tk.StringVar()
        ttk.Label(self, textvariable=self.status, wraplength=760).pack(side="bottom", fill="x", pady=(6, 0))
        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, pady=(8, 0))
        algorithms, files = ttk.Frame(tabs, padding=10), ttk.Frame(tabs, padding=10)
        tabs.add(algorithms, text="Algorithms and pipeline")
        tabs.add(files, text="Files")
        self.build_algorithms(algorithms)
        self.build_files(files)

    def build_algorithms(self, page):
        controls = ttk.Frame(page)
        controls.pack(fill="x")
        self.algorithm = ttk.Combobox(controls, state="readonly", values=tuple(ACTIONS), width=12)
        self.algorithm.set("DES")
        self.algorithm.pack(side="left")
        self.action = ttk.Combobox(controls, state="readonly", width=10)
        self.action.pack(side="left", padx=(5, 8))
        self.algorithm.bind("<<ComboboxSelected>>", self.update_actions)
        self.update_actions()
        for label, command in (
            ("Generate keys", self.make_keys), ("Run action", self.run_single),
            ("Add to pipeline", self.add_step),
        ):
            ttk.Button(controls, text=label, command=lambda callback=command: self.attempt(callback)).pack(side="left", padx=3)

        keys = ttk.Frame(page)
        keys.pack(fill="x", pady=6)
        for label, command in (
            ("Import keys", self.import_keys),
            ("Export all keys", lambda: self.export_keys(public=False)),
            ("Export public keys", lambda: self.export_keys(public=True)),
        ):
            ttk.Button(keys, text=label, command=lambda callback=command: self.attempt(callback)).pack(side="left", padx=(0, 6))
        self.visualize = tk.BooleanVar(value=True)
        ttk.Checkbutton(keys, text="Show round trace", variable=self.visualize).pack(side="right")

        inputs = ttk.Frame(page)
        inputs.pack(fill="x")
        ttk.Label(inputs, text="Input text or RSA decimal number").pack(side="left")
        self.hex_input = tk.BooleanVar()
        ttk.Checkbutton(inputs, text="Read input as hex", variable=self.hex_input).pack(side="right")
        self.input = scrolledtext.ScrolledText(page, height=4, wrap="word")
        self.input.pack(fill="x")

        signature_row = ttk.Frame(page)
        signature_row.pack(fill="x", pady=5)
        ttk.Label(signature_row, text="DSS signature (JSON)").pack(side="left")
        self.signature = ttk.Entry(signature_row)
        self.signature.pack(side="left", fill="x", expand=True, padx=(8, 0))

        pipeline = ttk.LabelFrame(page, text="Pipeline", padding=6)
        pipeline.pack(fill="x", pady=(1, 5))
        self.pipeline = tk.Listbox(pipeline, height=3, exportselection=False)
        self.pipeline.pack(side="left", fill="x", expand=True)
        actions = ttk.Frame(pipeline)
        actions.pack(side="right", padx=(8, 0))
        ttk.Button(actions, text="Remove selected", command=self.remove_step).pack(fill="x")
        ttk.Button(actions, text="Run pipeline", command=lambda: self.attempt(self.run_chain)).pack(fill="x", pady=(4, 0))

        ttk.Label(page, text="Result and stage trace").pack(anchor="w")
        self.output = scrolledtext.ScrolledText(page, height=7, wrap="word", state="disabled")
        self.output.pack(fill="both", expand=True)

    def update_actions(self, _event=None):
        actions = ACTIONS[self.algorithm.get()]
        self.action.configure(values=actions)
        self.action.set(actions[0])

    def log(self, text):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)
        self.output.configure(state="disabled")

    def attempt(self, callback):
        self.status.set("")
        try:
            callback()
        except FRIENDLY_ERRORS as exc:
            self.status.set(str(exc))

    def make_keys(self):
        name = self.algorithm.get()
        key, details = generate_keys(name)
        self.keys[name] = key
        self.log("\n".join([name + " key generation", *details]))
        self.status.set(f"{name} keys are ready for this session.")

    def import_keys(self):
        path = filedialog.askopenfilename(parent=self, filetypes=JSON_TYPES)
        if not path:
            return
        keys = json.loads(read_limited(path, 65536))
        if not isinstance(keys, dict) or not keys or any(
            name not in KEY_ALGORITHMS or not isinstance(value, dict)
            or any(type(item) not in (int, str) for item in value.values())
            for name, value in keys.items()
        ):
            raise ValueError("Select a valid Secure Data Lab key JSON file.")
        self.keys.update(keys)
        self.status.set("Loaded " + ", ".join(keys) + " keys.")

    def export_keys(self, *, public):
        keys = self.keys
        if public:
            fields = {"RSA": ("n", "e"), "DSS": ("y",)}
            keys = {
                name: {field: keys[name][field] for field in required}
                for name, required in fields.items()
                if name in keys and all(field in keys[name] for field in required)
            }
        if not keys:
            raise ValueError("Generate or import keys first.")
        path = filedialog.asksaveasfilename(
            parent=self, defaultextension=".json", filetypes=JSON_TYPES,
            initialfile="public-keys.json" if public else "lab-keys.json",
        )
        if path:
            atomic_write(path, json.dumps(keys, indent=2).encode("utf-8"))
            self.status.set("Keys saved.")

    def add_step(self):
        if len(self.steps) == 20:
            raise ValueError("The pipeline supports up to 20 steps.")
        step = Step(self.algorithm.get(), self.action.get())
        self.steps.append(step)
        self.pipeline.insert("end", f"{step.algorithm}  /  {step.action}")

    def remove_step(self):
        selected = self.pipeline.curselection()
        if selected:
            index = selected[0]
            self.pipeline.delete(index)
            del self.steps[index]

    def payload(self, steps):
        text = self.input.get("1.0", "end-1c")
        if len(text) > 65536:
            raise ValueError("Use the Files tab for input larger than 65,536 characters.")
        data = bytes.fromhex(text) if self.hex_input.get() else text.encode("utf-8")
        metadata = {}
        signature = self.signature.get().strip()
        if signature and Step("DSS", "Verify") in steps:
            value = json.loads(signature)
            if not isinstance(value, dict):
                raise ValueError("The signature must be a JSON object with r and s.")
            metadata["signature"] = value
        return Payload(data, self.keys, metadata)

    def show_result(self, result):
        data = result.data
        result_lines = [f"Output ({len(data)} bytes)", data.hex() or "(empty)"]
        readable = data.decode("utf-8", errors="replace")
        if data and "\ufffd" not in readable and all(c.isprintable() or c in "\r\n\t" for c in readable):
            result_lines.extend(("Text / decimal", readable))
        if result.metadata:
            result_lines.extend(("Metadata", json.dumps(result.metadata, indent=2)))
        if result.trace:
            result_lines.extend(("Trace", *result.trace))
        self.log("\n".join(result_lines))
        signature = result.metadata.get("signature")
        if signature:
            self.signature.delete(0, "end")
            self.signature.insert(0, json.dumps(signature))
        verified = result.metadata.get("verified")
        if verified is not None:
            self.status.set("Signature verified." if verified else "Signature verification failed.")

    def run_single(self):
        step = Step(self.algorithm.get(), self.action.get())
        self.show_result(step.apply(self.payload([step]), self.visualize.get()))

    def run_chain(self):
        result = run_pipeline(self.payload(self.steps), self.steps, self.visualize.get())
        self.show_result(result)

    def build_files(self, page):
        self.file_label = tk.StringVar(value="No file selected")
        ttk.Label(page, text="Source file or encrypted .sdl package").pack(anchor="w")
        pick = ttk.Frame(page)
        pick.pack(fill="x", pady=(4, 12))
        self.file_button(pick, "Open file", self.pick_file)
        ttk.Label(pick, textvariable=self.file_label, wraplength=590).pack(side="left", padx=8)

        settings = ttk.Frame(page)
        settings.pack(fill="x", pady=(0, 8))
        ttk.Label(settings, text="File mode").pack(side="left")
        self.mode = ttk.Combobox(settings, values=FILE_MODES, state="readonly", width=16)
        self.mode.set("RSA + DES")
        self.mode.pack(side="left", padx=(6, 16))
        ttk.Label(settings, text="Hash algorithm").pack(side="left")
        self.hash_name = ttk.Combobox(settings, values=tuple(HASHES), state="readonly", width=12)
        self.hash_name.set("SHA-256")
        self.hash_name.pack(side="left", padx=6)
        ttk.Label(page, text="Generate or import keys on the Algorithms and pipeline tab.").pack(anchor="w", pady=(0, 8))

        buttons = ttk.Frame(page)
        buttons.pack(fill="x")
        self.file_button(buttons, "Encrypt and save", self.encrypt_source)
        self.file_button(buttons, "Decrypt and save", lambda: self.open_source(decrypt=True))
        self.file_button(buttons, "Verify package", lambda: self.open_source(decrypt=False))
        self.file_button(buttons, "Hash file", self.hash_source)
        self.progress = ttk.Progressbar(page, maximum=100)
        self.progress.pack(fill="x", pady=12)
        self.file_output = scrolledtext.ScrolledText(page, height=7, wrap="word", state="disabled")
        self.file_output.pack(fill="both", expand=True)

    def file_button(self, parent, label, command):
        button = ttk.Button(parent, text=label, command=lambda: self.attempt(command))
        button.pack(side="left", padx=(0, 5))
        self.file_buttons.append(button)

    def pick_file(self):
        path = filedialog.askopenfilename(parent=self, filetypes=SOURCE_TYPES)
        if path:
            self.source = Path(path)
            self.file_label.set(path)
            self.file_result("")

    def require_source(self):
        if self.source is None:
            raise ValueError("Open a file first.")
        return self.source

    def file_result(self, text):
        self.file_output.configure(state="normal")
        self.file_output.delete("1.0", "end")
        self.file_output.insert("1.0", text)
        self.file_output.configure(state="disabled")

    def work(self, operation, finish):
        messages = Queue()

        def worker():
            try:
                result = operation(lambda value: messages.put(("progress", value)))
                messages.put(("done", result))
            except Exception as exc:
                messages.put(("error", str(exc) or type(exc).__name__))

        def poll():
            try:
                while True:
                    status, result = messages.get_nowait()
                    if status == "progress":
                        self.progress.configure(value=result)
                        continue
                    for button in (*self.file_buttons, self.sign_out):
                        button.state(["!disabled"])
                    self.progress.configure(value=100 if status == "done" else 0)
                    if status == "done":
                        self.attempt(lambda: finish(result))
                    else:
                        self.status.set(result)
                    return
            except Empty:
                self.after(50, poll)

        for button in (*self.file_buttons, self.sign_out):
            button.state(["disabled"])
        self.status.set("Processing file...")
        self.progress.configure(value=0)
        self.file_result("")
        Thread(target=worker, daemon=True).start()
        self.after(50, poll)

    def encrypt_source(self):
        source = self.require_source()
        target = filedialog.asksaveasfilename(
            parent=self, initialfile=source.name + ".sdl", defaultextension=".sdl", filetypes=PACKAGE_TYPES,
        )
        if not target:
            return
        if Path(target).resolve() == source.resolve():
            raise ValueError("Choose a different destination from the source.")
        mode, hash_name, keys = self.mode.get(), self.hash_name.get(), dict(self.keys)

        def operation(progress):
            data = read_limited(source)
            progress(10)
            package = encrypt_file(data, source.name, mode, keys, hash_name, lambda value: progress(10 + 80 * value))
            progress(95)
            atomic_write(target, package)
            return f"{mode} package saved\n{target}"

        self.work(operation, self.file_result)

    def open_source(self, *, decrypt):
        source, keys = self.require_source(), dict(self.keys)

        def operation(progress):
            data = read_limited(source, 2 * MAX_FILE_BYTES + 16384)
            progress(15)
            return open_package(data, keys, decrypt=decrypt, progress=lambda value: progress(15 + 80 * value))

        def finish(result):
            filename, plaintext, mode = result
            if not decrypt:
                self.file_result(f"Integrity verified\nMode: {mode}\nOriginal file: {filename}")
                return
            target = filedialog.asksaveasfilename(parent=self, initialfile=filename)
            if not target:
                self.status.set("Save cancelled.")
                return
            if Path(target).resolve() == source.resolve():
                raise ValueError("Choose a different destination from the package.")
            self.work(
                lambda _progress: atomic_write(target, plaintext),
                lambda _: self.file_result(f"Integrity verified and file restored\n{target}"),
            )

        self.work(operation, finish)

    def hash_source(self):
        source, algorithm = self.require_source(), self.hash_name.get()

        def operation(progress):
            data = read_limited(source)
            progress(70)
            return hashlib.new(HASHES[algorithm], data).hexdigest()

        self.work(operation, lambda digest: self.file_result(f"{algorithm}\n{digest}"))
