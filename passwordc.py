"""Desktop password analyzer built with Python and Tkinter."""
import queue
from http.client import HTTPException
import threading
import tkinter as tk
from tkinter import ttk

from security import evaluate_password, generate_password, split_password_hash, lookup_breach

LABELS = {
    "length": "At least 15 characters",
    "lower": "Lowercase letters",
    "upper": "Uppercase letters",
    "digit": "Numbers",
    "special": "Special characters (not spaces)",
}
COLORS = ("#b91c1c", "#c2410c", "#a16207", "#15803d", "#047857")


class PasswordStrengthEvaluatorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Password Checker")
        self.root.minsize(560, 580)
        self.password_input_var = tk.StringVar()
        self.visibility_toggle_var = tk.BooleanVar()
        self.revision = 0
        self.pending_update = None
        self.check_in_progress = False
        self.results = queue.Queue()
        self._construct_ui()
        self._refresh_button()
        self.password_input_var.trace_add("write", self._password_changed)
        self._update_strength_display()
        self.root.after(100, self._poll_results)

    def _construct_ui(self):
        ink, muted, accent = "#162844", "#50647b", "#116557"
        self.root.configure(bg="#edf2f7")

        family = "Segoe UI" if self.root.tk.call("tk", "windowingsystem") == "win32" else "Helvetica"

        def label(parent, text="", size=10, color=ink, weight="normal", **options):
            return tk.Label(parent, text=text, bg=parent["bg"], fg=color, anchor="w",
                            font=(family, size, weight), justify="left", **options)

        def button(parent, text, action, primary=False):
            return tk.Button(parent, text=text, command=action, relief="flat", bd=0,
                             bg=accent if primary else "#e6eef6", fg="white" if primary else ink,
                             font=(family, 10, "bold"), padx=12, pady=6, cursor="hand2",
                             activebackground="#c4dedb", activeforeground=ink)

        def panel():
            box = tk.Frame(self.root, bg="white", padx=18, pady=12)
            box.pack(fill="x", padx=16, pady=(0, 10))
            return box

        header = tk.Frame(self.root, bg=ink, padx=24, pady=16)
        header.pack(fill="x", pady=(0, 14))
        label(header, "Password Checker", 18, "white", "bold").pack(side="left")
        label(header, "LOCAL SCORING", 9, "#86e4cc", "bold").pack(side="right")

        box = panel()
        title = tk.Frame(box, bg="white")
        title.pack(fill="x")
        label(title, "Password", 11, ink, "bold").pack(side="left")
        self.counter = label(title, color=muted)
        self.counter.pack(side="right")
        row = tk.Frame(box, bg="white")
        row.pack(fill="x", pady=(6, 12))
        button(row, "Clear", self._clear).pack(side="right")
        self.show = tk.Checkbutton(row, text="Show", bg="white", fg=ink,
                                   variable=self.visibility_toggle_var,
                                   command=self._toggle_password_visibility)
        self.show.pack(side="right", padx=6)
        self.password_entry_widget = tk.Entry(
            row, textvariable=self.password_input_var, show="●", font=("Courier", 12),
            width=22, relief="flat", highlightthickness=1, highlightbackground="#aabbd0",
            highlightcolor=accent, fg=ink, exportselection=False)
        self.password_entry_widget.pack(fill="x", expand=True, ipady=7)
        self.bars = []
        meter = tk.Frame(box, bg="white")
        meter.pack(fill="x")
        for n in range(5):
            bar = tk.Frame(meter, height=6)
            bar.pack(side="left", fill="x", expand=True, padx=2)
            self.bars.append(bar)
        self.feedback_label = label(box, size=13, weight="bold")
        self.feedback_label.pack(anchor="w", pady=(8, 0))
        self.advice = label(box, color=muted, wraplength=480)
        self.advice.pack(fill="x", pady=(2, 10))
        label(box, "Characteristics", 10, ink, "bold").pack(anchor="w")
        checklist = tk.Frame(box, bg="white")
        checklist.pack(fill="x")
        self.criteria_labels = {}
        for index, key in enumerate(LABELS):
            item = label(checklist)
            item.grid(row=index // 2, column=index % 2, sticky="w", padx=(0, 18), pady=1)
            self.criteria_labels[key] = item

        generator = panel()
        button(generator, "Generate", self._generate, True).pack(side="right")
        label(generator, "Generator", 11, ink, "bold").pack(side="left")
        self.length = tk.StringVar(value="20")
        ttk.Spinbox(generator, from_=12, to=128, width=5, textvariable=self.length).pack(
            side="left", padx=(16, 6))
        label(generator, "characters", color=muted).pack(side="left")

        breach = panel()
        top = tk.Frame(breach, bg="white")
        top.pack(fill="x")
        label(top, "Breach check", 11, ink, "bold").pack(side="left")
        self.breach_button = button(top, "Check online", self._check_breach)
        self.breach_button.pack(side="right")
        label(breach, "Check online sends the first five characters of the "
              "password’s SHA-1 hash to Have I Been Pwned.", color=muted,
              wraplength=480).pack(fill="x", pady=(4, 0))
        self.breach_label = label(breach, wraplength=480, weight="bold")
        self.breach_label.pack(fill="x")
        self.password_entry_widget.focus_set()

    def _clear(self):
        self.visibility_toggle_var.set(False)
        self._toggle_password_visibility()
        self.password_input_var.set("")
        self.password_entry_widget.focus_set()

    def _toggle_password_visibility(self):
        self.password_entry_widget.configure(show="" if self.visibility_toggle_var.get() else "●")

    def _password_changed(self, *_):
        self.revision += 1
        self.breach_label.configure(text="")
        self._refresh_button()
        if self.pending_update is not None:
            self.root.after_cancel(self.pending_update)
        # Debouncing avoids scoring on every keystroke during fast typing.
        self.pending_update = self.root.after(180, self._update_strength_display)

    def _update_strength_display(self):
        self.pending_update = None
        password = self.password_input_var.get()
        self.counter.configure(text=f"{len(password)} / 128")
        score, criteria = -1, {}
        level, color = "Waiting for input", "#50647b"
        try:
            result = evaluate_password(password)
        except ValueError as error:
            level, color, advice = "Not evaluated", COLORS[0], str(error)
        else:
            advice = result["feedback"]
            if password:
                score, criteria = result["score"], result["criteria"]
                level, color = result["level"], COLORS[score]

        for index, bar in enumerate(self.bars):
            bar.configure(bg=color if index <= score else "#e2eaf2")
        self.feedback_label.configure(text=level, fg=color)
        self.advice.configure(text=advice)
        for key, item in self.criteria_labels.items():
            met = criteria.get(key, False)
            item.configure(text=("✓  " if met else "–  ") + LABELS[key],
                           fg=COLORS[4] if met else "#50647b")

    def _generate(self):
        try:
            password = generate_password(int(self.length.get()))
        except ValueError:
            self.advice.configure(text="Choose a whole number between 12 and 128.")
            return
        self.visibility_toggle_var.set(False)
        self._toggle_password_visibility()
        self.password_input_var.set(password)

    def _refresh_button(self):
        enabled = bool(self.password_input_var.get()) and not self.check_in_progress
        self.breach_button.configure(state="normal" if enabled else "disabled")

    def _check_breach(self):
        if self.check_in_progress or not self.password_input_var.get():
            return
        try:
            prefix, suffix = split_password_hash(self.password_input_var.get())
        except UnicodeError:
            self.breach_label.configure(text="Unable to encode this password.")
            return
        self.check_in_progress = True
        self._refresh_button()
        self.breach_label.configure(text="Checking...")
        threading.Thread(target=self._lookup_worker,
                         args=(self.revision, prefix, suffix), daemon=True).start()

    def _lookup_worker(self, revision, prefix, suffix):
        # Network work runs outside Tkinter's UI thread.
        try:
            count = lookup_breach(prefix, suffix)
        except (OSError, ValueError, HTTPException):
            count = None
        self.results.put((revision, count))

    def _poll_results(self):
        try:
            revision, count = self.results.get_nowait()
        except queue.Empty:
            pass
        else:
            self.check_in_progress = False
            if revision == self.revision:
                if count is None:
                    text = "Check failed. Try again when connected to the internet."
                elif count:
                    text = f"Found {count:,} times in known breaches. Do not use this password."
                else:
                    text = "Not found in the breach database. This does not guarantee safety."
                self.breach_label.configure(text=text)
            self._refresh_button()
        self.root.after(100, self._poll_results)


def main():
    root = tk.Tk()
    PasswordStrengthEvaluatorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
