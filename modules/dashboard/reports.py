"""Local report export controls and dashboard footer."""

import tkinter as tk
from tkinter import messagebox

from modules.dashboard.components import RoundedPanel
from modules.dashboard.theme import BG, BORDER, GREEN, GREY, PANEL
from modules.report_generator import generate_report


def build(app):
    app.section_title(
        "ANALYSIS REPORTS",
        "Export a local text summary plus CSV files for the loaded system and firewall logs.",
    )
    panel = RoundedPanel(app.page, panel_bg=PANEL, border_color=BORDER,
                         radius=18, inset=12, height=135)
    panel.pack(fill="x", padx=27, pady=(0, 18))
    body = tk.Frame(panel.content, bg=PANEL)
    body.pack(fill="both", expand=True, padx=12, pady=8)
    tk.Label(
        body,
        text=("Exports include a summary, firewall event CSV, and system log CSV. "
              "Keep them private because they may contain IP addresses and device details."),
        font=("Arial", 9), fg=GREY, bg=PANEL, wraplength=1150, justify="left",
    ).pack(anchor="w", pady=(0, 10))

    def create_reports():
        try:
            paths = generate_report(
                app.data.system, app.data.firewall, app.data.system_logs,
                app.data.firewall_events,
                output_dir=str(app.project_dir / "reports"),
            )
            messagebox.showinfo(
                "CyberGuard report created",
                "Your report files were saved locally:\n\n" + "\n".join(paths),
            )
        except OSError as error:
            messagebox.showerror("Report error", f"Could not create report files:\n{error}")

    button = tk.Button(
        body, text="GENERATE REPORT FILES", command=create_reports,
        bg=GREEN, fg="#07130d", activebackground="#00c965",
        activeforeground="#07130d", font=("Arial", 9, "bold"),
        relief="flat", padx=18, pady=8, cursor="hand2",
    )
    button.pack(anchor="w")
    button.bind("<Enter>", lambda _event: button.configure(bg="#22f08b"))
    button.bind("<Leave>", lambda _event: button.configure(bg=GREEN))

    footer = tk.Frame(app.page, bg=BG, pady=22)
    footer.pack(fill="x")
    tk.Label(footer, text="CYBERGUARD  •  SYSTEM & FIREWALL LOG ANALYZER",
             font=("Arial", 9, "bold"), fg=GREY, bg=BG).pack()
    tk.Label(
        footer,
        text=("Results reflect the currently loaded log files. A blocked packet alone "
              "does not prove malicious activity."),
        font=("Arial", 8), fg=GREY, bg=BG, wraplength=1100, justify="center",
    ).pack(pady=(5, 0))
