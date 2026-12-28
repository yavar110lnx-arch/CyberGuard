"""Firewall hourly activity, port/protocol combinations, and review notes."""

import tkinter as tk
from datetime import datetime

from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from modules.dashboard.components import RoundedPanel, style_axis, show_empty
from modules.dashboard.theme import (
    BG, BORDER, CYAN, GRID, GREY, PANEL, PURPLE, WHITE,
)


def build(app):
    data = app.data.firewall
    app.section_title(
        "FIREWALL ACTIVITY ANALYSIS",
        "Review when blocks occurred and which protocol/port pairs appeared most often.",
        CYAN,
    )
    panel = RoundedPanel(app.page, panel_bg=PANEL, border_color=BORDER,
                         radius=20, inset=10, height=390)
    panel.pack(fill="x", padx=27, pady=(0, 18))
    fig = Figure(figsize=(12, 4.4), facecolor=PANEL)
    ax_time, ax_pairs = fig.add_subplot(121), fig.add_subplot(122)

    style_axis(ax_time, "BLOCKED EVENTS PER HOUR")
    hour_items = sorted(
        data.get("activity_by_hour", {}).items(),
        key=lambda item: datetime.strptime("2000 " + item[0], "%Y %b %d %H:00"),
    )
    # Limit dense time axes to the most recent hours; table/export retain all events.
    hour_items = hour_items[-16:]
    if hour_items:
        labels = [item[0] for item in hour_items]
        values = [item[1] for item in hour_items]
        ax_time.bar(range(len(labels)), values, color=CYAN, width=0.68)
        ax_time.set_xticks(range(len(labels)))
        ax_time.set_xticklabels(labels, rotation=35, ha="right", fontsize=7)
        ax_time.set_ylabel("Blocked events", color=GREY, fontsize=8, labelpad=7)
        ax_time.grid(axis="y", color=GRID, linestyle="--", linewidth=0.6)
    else:
        show_empty(ax_time, "No usable firewall timestamps")

    style_axis(ax_pairs, "PROTOCOL / DESTINATION PORT")
    pairs = data.get("protocol_port_pairs", {})
    if pairs:
        most_common = sorted(pairs.items(), key=lambda item: item[1])[-8:]
        labels = [name for name, _ in most_common]
        values = [value for _, value in most_common]
        ax_pairs.barh(labels, values, color=PURPLE, height=0.58)
        ax_pairs.set_xlabel("Blocked events", color=GREY, fontsize=8, labelpad=6)
        ax_pairs.tick_params(axis="y", labelsize=7)
        ax_pairs.grid(axis="y", visible=False)
    else:
        show_empty(ax_pairs, "No protocol/port details available")

    fig.subplots_adjust(left=0.10, right=0.97, top=0.91, bottom=0.20, wspace=0.42)
    canvas = FigureCanvasTkAgg(fig, master=panel.content)
    canvas.draw()
    canvas.get_tk_widget().pack(fill="both", expand=True, padx=7, pady=6)
    app.chart_figures["firewall_activity"] = fig
    _build_review_notes(app)


def _build_review_notes(app):
    data = app.data.firewall
    panel = RoundedPanel(app.page, panel_bg=PANEL, border_color=BORDER,
                         radius=18, inset=10, height=175)
    panel.pack(fill="x", padx=27, pady=(0, 18))
    body = tk.Frame(panel.content, bg=PANEL)
    body.pack(fill="both", expand=True, padx=12, pady=9)
    tk.Label(body, text="ACTIVITY PATTERNS TO REVIEW",
             font=("Arial", 10, "bold"), fg=CYAN, bg=PANEL).pack(anchor="w", pady=(0, 7))
    repeated = data.get("repeated_sources", [])
    busy = data.get("busy_minutes", [])
    lines = [
        (f"{len(repeated)} source IP(s) appeared in at least two blocked events."
         if repeated else "No repeated source IPs found in the loaded firewall events."),
        (f"Busiest minute: {busy[0]['minute']} ({busy[0]['count']} blocks; review threshold: 5)."
         if busy else "No minute contained five or more blocked events."),
        "These are frequency indicators only; they do not establish malicious activity.",
    ]
    for line in lines:
        tk.Label(body, text="• " + line, font=("Arial", 9), fg=WHITE,
                 bg=PANEL, wraplength=1200, justify="left").pack(anchor="w", pady=3)
