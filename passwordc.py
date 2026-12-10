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
        self.root.title("Secure Password Analyzer")
        self.root.minsize(480, 640)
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
        frame = ttk.Frame(self.root, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Secure Password Analyzer",
                  font=("Segoe UI", 19, "bold")).pack(anchor="w")
        ttk.Label(frame, text="Check strength, generate passwords and look for breaches.",
                  wraplength=420).pack(anchor="w", pady=(4, 16))

        entry_row = ttk.Frame(frame)
        entry_row.pack(fill="x")
        self.password_entry_widget = ttk.Entry(
            entry_row, textvariable=self.password_input_var, show="●", font=("Segoe UI", 12)
        )
        self.password_entry_widget.pack(side="left", fill="x", expand=True)
        ttk.Checkbutton(entry_row, text="Show", variable=self.visibility_toggle_var,
                        command=self._toggle_password_visibility).pack(side="left", padx=(8, 0))

        self.progress = ttk.Progressbar(frame, maximum=4, mode="determinate")
        self.progress.pack(fill="x", pady=(16, 4))
        self.feedback_label = ttk.Label(frame, font=("Segoe UI", 13, "bold"))
        self.feedback_label.pack(anchor="w")
        self.advice = ttk.Label(frame, wraplength=420, justify="left")
        self.advice.pack(fill="x", pady=(4, 12))

        checklist = ttk.LabelFrame(frame, text="Password characteristics", padding=8)
        checklist.pack(fill="x")
        self.criteria_labels = {}
        for key, label in LABELS.items():
            item = ttk.Label(checklist, text=label)
            item.pack(anchor="w", pady=1)
            self.criteria_labels[key] = item
        ttk.Label(checklist, text="These are hints, not mandatory strength rules.").pack(anchor="w")

        generator = ttk.LabelFrame(frame, text="Password generator", padding=8)
        generator.pack(fill="x", pady=(12, 0))
        ttk.Label(generator, text="Length:").pack(side="left")
        self.length = tk.StringVar(value="20")
        ttk.Spinbox(generator, from_=12, to=128, width=5,
                    textvariable=self.length).pack(side="left", padx=6)
        ttk.Button(generator, text="Generate", command=self._generate).pack(side="left")
        ttk.Button(generator, text="Clear", command=lambda: self.password_input_var.set("")).pack(
            side="right"
        )

        breach = ttk.LabelFrame(frame, text="Optional online breach check", padding=8)
        breach.pack(fill="x", pady=(12, 0))
        ttk.Label(breach, text="Sends the first five characters of a SHA-1 hash to Have I Been Pwned.",
                  wraplength=400).pack(anchor="w")
        self.breach_button = ttk.Button(breach, text="Check for breaches", command=self._check_breach)
        self.breach_button.pack(anchor="w", pady=6)
        self.breach_label = ttk.Label(breach, wraplength=400, justify="left")
        self.breach_label.pack(fill="x")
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
        try:
            result = evaluate_password(self.password_input_var.get())
        except ValueError as error:
            self.progress["value"] = 0
            self.feedback_label.configure(text="Not evaluated", foreground=COLORS[0])
            self.advice.configure(text=str(error))
            for key, label in LABELS.items():
                self.criteria_labels[key].configure(text="— " + label)
            return
        score = result["score"]
        self.progress["value"] = score
        self.feedback_label.configure(text=f"{result['level']} ({score}/4)", foreground=COLORS[score])
        self.advice.configure(text=result["feedback"])
        for key, met in result["criteria"].items():
            mark = "✓ " if met else "✗ "
            self.criteria_labels[key].configure(text=mark + LABELS[key],
                                                foreground=COLORS[4] if met else COLORS[0])

    def _generate(self):
        try:
            password = generate_password(int(self.length.get()))
        except ValueError:
            self.advice.configure(text="Choose a whole number between 12 and 128.")
            return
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
