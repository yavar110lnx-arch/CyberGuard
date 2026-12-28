"""System-log charts, severity summary cards, and critical message viewer."""

import tkinter as tk
from tkinter import ttk

from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from modules.dashboard.components import (
    RoundedPanel, draw_donut, draw_horizontal_bars,
)
from modules.dashboard.theme import (
    BG, BORDER, BLUE, GREY, ORANGE, PANEL, PANEL_ALT, PANEL_DARK,
    PURPLE, RED, WHITE,
)


def build(app):
    _build_charts(app)
    _build_severity(app)
    _build_critical_logs(app)


def _build_charts(app):
    app.section_title(
        "SYSTEM LOG ANALYSIS",
        "Severity categories use keyword matching and are not original journal priorities.",
        BLUE,
    )
    panel = RoundedPanel(app.page, panel_bg=PANEL, border_color=BORDER,
                         radius=20, inset=10, height=370)
    panel.pack(fill="x", padx=27, pady=(0, 18))
    fig = Figure(figsize=(12, 4.5), facecolor=PANEL)
    distribution_ax, counts_ax = fig.add_subplot(121), fig.add_subplot(122)
    draw_donut(distribution_ax, app.data.distribution,
               "SYSTEM LOG DISTRIBUTION", {
                   "Critical": RED,
                   "Errors": ORANGE,
                   "Warnings": BLUE,
                   "Informational": GREY,
               })
    counts = {
        "Errors": app.data.system.get("errors", 0),
        "Warnings": app.data.system.get("warnings", 0),
        "Critical": app.data.system.get("critical", 0),
        "Failed logins": app.data.system.get("failed_logins", 0),
    }
    draw_horizontal_bars(counts_ax, counts, "SELECTED SYSTEM EVENTS",
                         BLUE, "Matching log lines", limit=4)
    fig.subplots_adjust(left=0.11, right=0.95, top=0.91, bottom=0.13, wspace=0.42)
    canvas = FigureCanvasTkAgg(fig, master=panel.content)
    canvas.draw()
    canvas.get_tk_widget().pack(fill="both", expand=True, padx=7, pady=6)
    app.chart_figures["system_charts"] = fig


def _build_severity(app):
    app.section_title(
        "SYSTEM EVENT SEVERITY",
        "Each log line receives one keyword-based category for review.",
        PURPLE,
    )
    panel = RoundedPanel(app.page, panel_bg=PANEL, border_color=BORDER,
                         radius=18, inset=12, height=155)
    panel.pack(fill="x", padx=27, pady=(0, 18))
    row = tk.Frame(panel.content, bg=PANEL)
    row.pack(fill="both", expand=True, padx=8, pady=8)
    counts = app.data.system.get("severity_counts", {})
    cards = (
        ("CRITICAL", counts.get("Critical", app.data.system.get("critical", 0)), RED, "Review first"),
        ("ERROR", counts.get("Error", app.data.system.get("errors", 0)), ORANGE, "Something failed"),
        ("WARNING", counts.get("Warning", app.data.system.get("warnings", 0)), BLUE, "Needs attention"),
        ("INFORMATIONAL", counts.get("Info", app.data.system.get("info", 0)), GREY, "Other messages"),
    )
    for index, (label, count, accent, detail) in enumerate(cards):
        row.columnconfigure(index, weight=1, uniform="severity")
        cell = tk.Frame(row, bg=PANEL_DARK, padx=12, pady=9)
        cell.grid(row=0, column=index, padx=6, sticky="nsew")
        tk.Label(cell, text=f"{count:,}", font=("Arial", 21, "bold"),
                 fg=accent, bg=PANEL_DARK).pack(anchor="w")
        tk.Label(cell, text=label, font=("Arial", 9, "bold"),
                 fg=WHITE, bg=PANEL_DARK).pack(anchor="w", pady=(3, 0))
        tk.Label(cell, text=detail, font=("Arial", 8), fg=GREY,
                 bg=PANEL_DARK).pack(anchor="w", pady=(3, 0))


def _build_critical_logs(app):
    logs = app.data.critical_logs
    app.section_title(
        "CRITICAL LOG MESSAGES",
        f"{len(logs):,} lines matched the current critical-keyword filter.",
        RED,
    )
    panel = RoundedPanel(app.page, panel_bg=PANEL, border_color=RED,
                         radius=20, inset=10, height=390)
    panel.pack(fill="both", expand=True, padx=27, pady=(0, 22))
    container = tk.Frame(panel.content, bg=PANEL)
    container.pack(fill="both", expand=True, padx=12, pady=12)
    scrollbar = ttk.Scrollbar(container, orient="vertical",
                              style="Cyber.Vertical.TScrollbar")
    text = tk.Text(container, bg=PANEL_DARK, fg=WHITE,
                   insertbackground="#00e676", font=("monospace", 9),
                   wrap="word", height=16, relief="flat", padx=12, pady=12,
                   yscrollcommand=scrollbar.set)
    scrollbar.config(command=text.yview)
    scrollbar.pack(side="right", fill="y")
    text.pack(side="left", fill="both", expand=True)
    if logs:
        text.insert("end", "\n\n".join(f"[{index}] {line}" for index, line in enumerate(logs, 1)))
    else:
        text.insert("end", "No critical messages found.")
    text.config(state="disabled")
    callback = lambda event: app.scroll_inner_or_page(text, event)
    for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
        text.bind(sequence, callback)
        scrollbar.bind(sequence, callback)
