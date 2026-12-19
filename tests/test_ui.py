"""Exercise the real widgets without making any network requests."""
import tkinter as tk
import unittest

from passwordc import PasswordStrengthEvaluatorApp


class DesktopTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            if "display" in str(exc):
                self.skipTest("Tk requires a display")
            raise
        self.addCleanup(self.root.destroy)
        self.app = PasswordStrengthEvaluatorApp(self.root)

    def tearDown(self):
        for callback in self.root.tk.call("after", "info"):
            self.root.after_cancel(callback)

    def test_generate_and_clear_restore_masking(self):
        app = self.app
        app.show.invoke()
        self.assertEqual(app.password_entry_widget["show"], "")
        app._generate()
        self.assertEqual(len(app.password_input_var.get()), 20)
        self.assertTrue(app.password_entry_widget["show"])
        app.show.invoke()
        app._clear()
        self.assertFalse(app.visibility_toggle_var.get())
        self.assertEqual(app.password_input_var.get(), "")
        self.assertEqual(str(app.breach_button["state"]), "disabled")

    def test_ignore_result_after_edit(self):
        app = self.app
        app.password_input_var.set("example")
        app.check_in_progress = True
        app.results.put((app.revision, 45))
        app.password_input_var.set("another example")
        app._poll_results()
        self.assertEqual(app.breach_label["text"], "")
        self.assertEqual(str(app.breach_button["state"]), "normal")

    def test_meter_and_length_limit(self):
        app = self.app
        for sample, expected in [("Password1!", "Weak"), ("a" * 129, "Not evaluated"),
                                 ("", "Waiting for input")]:
            app.password_input_var.set(sample)
            self.root.after(250, self.root.quit)
            self.root.mainloop()
            self.assertEqual(app.feedback_label["text"], expected)
