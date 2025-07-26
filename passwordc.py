import tkinter as tk
from tkinter import ttk
import re


class PasswordStrengthEvaluatorApp:
    """
    A desktop application built with Tkinter to assess the strength of a user-provided password
    based on a set of configurable security criteria.
    """

    def __init__(self, main_window):
        """
        Initializes the application, sets up the main window, styles, and widgets.

        Args:
            main_window (tk.Tk): The root window for the application.
        """
        self.root = main_window
        self._configure_main_window()
        self._initialize_styles()
        self._construct_ui()
        self._update_strength_display()  # Perform an initial check

    def _configure_main_window(self):
        """Sets the title, size, and background color of the root window."""
        self.root.title("Secure Password Analyzer 🛡️")
        self.root.geometry("480x520")
        self.root.resizable(False, False)
        self.root.configure(bg="#2b2d42")

    def _initialize_styles(self):
        """Configures custom styles for ttk widgets to create a modern, cohesive look."""
        style_manager = ttk.Style(self.root)
        style_manager.theme_use('clam')

        # --- Define Color Palette and Fonts ---
        PRIMARY_BG = "#2b2d42"
        SECONDARY_BG = "#3c3f58"
        TEXT_COLOR = "#000000"
        BORDER_COLOR = "#8d99ae"
        WEAK_CLR = "#ef476f"
        MEDIUM_CLR = "#ffd166"
        STRONG_CLR = "#06d6a0"

        # --- Apply Styles to Widgets ---
        style_manager.configure('.', background=PRIMARY_BG, foreground=TEXT_COLOR, font=("Calibri", 11))
        style_manager.configure('TFrame', background=PRIMARY_BG)
        style_manager.configure('TLabel', background=PRIMARY_BG, foreground=TEXT_COLOR)
        style_manager.configure('Header.TLabel', font=("Calibri", 20, "bold"), foreground="#ffffff")
        style_manager.configure('TCheckbutton', font=("Calibri", 10))
        style_manager.map('TCheckbutton',
                          background=[('active', PRIMARY_BG)],
                          indicatorbackground=[('selected', STRONG_CLR), ('!selected', SECONDARY_BG)],
                          indicatorforeground=[('selected', PRIMARY_BG)])

        # --- Progress Bar Styling for Different Strengths ---
        style_manager.configure('Strength.Horizontal.TProgressbar', troughcolor=SECONDARY_BG, bordercolor=BORDER_COLOR,
                                background=PRIMARY_BG)
        style_manager.configure('Weak.Horizontal.TProgressbar', background=WEAK_CLR)
        style_manager.configure('Medium.Horizontal.TProgressbar', background=MEDIUM_CLR)
        style_manager.configure('Strong.Horizontal.TProgressbar', background=STRONG_CLR)

    def _construct_ui(self):
        """Builds and places all the graphical elements in the window."""
        container = ttk.Frame(self.root, padding=(25, 20))
        container.pack(expand=True, fill='both')

        # --- Application Header ---
        ttk.Label(container, text="Secure Password Analyzer", style='Header.TLabel').pack(pady=(0, 25))

        # --- Password Input Section ---
        self._create_password_input_field(container)

        # --- Strength Visualization ---
        self.strength_progress_bar = ttk.Progressbar(container, orient="horizontal", length=300, mode="determinate",
                                                     style='Strength.Horizontal.TProgressbar')
        self.strength_progress_bar.pack(pady=(20, 5), fill='x')

        self.feedback_text_var = tk.StringVar()
        self.feedback_label = ttk.Label(container, textvariable=self.feedback_text_var, font=("Calibri", 13, "bold"))
        self.feedback_label.pack(pady=(0, 20))

        # --- Detailed Criteria Checklist ---
        self._create_criteria_checklist(container)

        # --- Footer Information ---
        ttk.Label(container, text="Built with Python & Tkinter", font=("Calibri", 9), foreground="#8d99ae").pack(
            side="bottom", pady=(25, 0))

    def _create_password_input_field(self, parent_frame):
        """Creates the password entry box and the show/hide checkbox."""
        input_frame = ttk.Frame(parent_frame)
        input_frame.pack(fill='x', pady=10)

        self.password_input_var = tk.StringVar()
        self.password_entry_widget = ttk.Entry(input_frame, textvariable=self.password_input_var, width=40,
                                               font=("Calibri", 12), show="●")
        self.password_entry_widget.pack(side='left', expand=True, fill='x', ipady=4)
        self.password_entry_widget.bind("<KeyRelease>", self._update_strength_display)

        self.visibility_toggle_var = tk.BooleanVar()
        visibility_checkbox = ttk.Checkbutton(input_frame, text="Show", variable=self.visibility_toggle_var,
                                              command=self._toggle_password_visibility)
        visibility_checkbox.pack(side='left', padx=10)

    def _create_criteria_checklist(self, parent_frame):
        """Creates the list of labels that show which criteria are met."""
        checklist_frame = ttk.Frame(parent_frame)
        checklist_frame.pack(fill='x', anchor='w', padx=15)

        self.password_criteria = {
            "length": "At least 8 characters long",
            "lower": "Includes lowercase letters (a-z)",
            "upper": "Includes uppercase letters (A-Z)",
            "digit": "Includes numbers (0-9)",
            "special": "Includes special symbols (!@#...)"
        }
        self.requirement_status_vars = {key: tk.StringVar(value="\u2718") for key in self.password_criteria}

        for idx, (key, text) in enumerate(self.password_criteria.items()):
            row = ttk.Frame(checklist_frame)
            row.pack(fill='x', pady=3)

            icon = ttk.Label(row, textvariable=self.requirement_status_vars[key], font=("Arial Unicode MS", 12))
            icon.pack(side='left', padx=(0, 12))

            desc = ttk.Label(row, text=text, foreground="#d3d3d3")
            desc.pack(side='left', anchor='w')

    def _update_strength_display(self, event=None):
        """Callback function to analyze the password and update the UI elements."""
        password_text = self.password_input_var.get()
        analysis = self._evaluate_password_security(password_text)

        # Update progress bar value and color
        score = analysis['score']
        self.strength_progress_bar['value'] = score * 20

        if score <= 2:
            level = "Weak"
            color = "#ef476f"
            style = "Weak.Horizontal.TProgressbar"
        elif score in [3, 4]:
            level = "Medium"
            color = "#ffd166"
            style = "Medium.Horizontal.TProgressbar"
        else:
            level = "Strong"
            color = "#06d6a0"
            style = "Strong.Horizontal.TProgressbar"

        self.feedback_text_var.set(level)
        self.feedback_label.configure(foreground=color)
        self.strength_progress_bar.configure(style=style)

        # Update the checklist icons based on criteria met
        for key, met in analysis['criteria_met'].items():
            self.requirement_status_vars[key].set("\u2714" if met else "\u2718")

    def _evaluate_password_security(self, pwd: str) -> dict:
        """
        Assesses a password against a set of rules and returns the analysis.

        Args:
            pwd (str): The password string to evaluate.

        Returns:
            dict: A dictionary containing the strength score and a breakdown of met criteria.
        """
        criteria = {
            'length': len(pwd) >= 8,
            'lower': bool(re.search(r"[a-z]", pwd)),
            'upper': bool(re.search(r"[A-Z]", pwd)),
            'digit': bool(re.search(r"\d", pwd)),
            'special': bool(re.search(r"[\W_]", pwd))  # \W matches any non-word character
        }
        score = sum(criteria.values())
        return {'score': score, 'criteria_met': criteria}

    def _toggle_password_visibility(self):
        """Switches the password entry's display between hidden and visible."""
        new_show_char = "" if self.visibility_toggle_var.get() else "●"
        self.password_entry_widget.config(show=new_show_char)


def main():
    """The main entry point for the application."""
    app_root = tk.Tk()
    PasswordStrengthEvaluatorApp(app_root)
    app_root.mainloop()


if __name__ == "__main__":
    main()
