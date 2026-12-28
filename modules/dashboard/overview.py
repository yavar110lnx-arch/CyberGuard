"""Header, KPI overview, and timestamp-based event timeline."""

import tkinter as tk
from matplotlib import dates as mdates
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from modules.dashboard.components import RoundedPanel, make_stat_card
from modules.dashboard.theme import (
    BG, BORDER, BLUE, CYAN, GREEN, ORANGE, PANEL, RED, WHITE, GREY, GRID,
)


def build(app):
    _build_header(app)
    _build_metrics(app)
    _build_timeline(app)


def _build_header(app):
    header = tk.Frame(app.page, bg=BG, pady=24)
    header.pack(fill="x")
    tk.Label(header, text="CYBERGUARD", font=("Arial", 30, "bold"),
             fg=GREEN, bg=BG).pack()
    tk.Label(header, text="SYSTEM  /  FIREWALL LOG ANALYZER",
             font=("Arial", 10, "bold"), fg=WHITE, bg=BG).pack(pady=(5, 0))
    tk.Label(header, text="LOCAL LOG ANALYSIS  •  LINUX",
             font=("Arial", 8), fg=GREY, bg=BG).pack(pady=(5, 0))


def _build_metrics(app):
    data = app.data
    app.section_title("OVERVIEW", "A clear snapshot of the log files currently loaded.")
    row = tk.Frame(app.page, bg=BG)
    row.pack(fill="x", padx=20, pady=(0, 10))
    stats = (
        ("SYSTEM LOG LINES", data.system.get("total_lines", len(data.system_logs)), GREEN,
         "Loaded system records"),
        ("FIREWALL BLOCKS", data.firewall.get("total_blocks", 0), RED,
         "Blocked UFW events"),
        ("UNIQUE SOURCE IPs", len(data.source_ips), BLUE,
         "Different source addresses"),
        ("DESTINATION PORTS", len(data.destination_ports), CYAN,
         "Different destination ports"),
        ("FAILED LOGINS", data.system.get("failed_logins", 0), ORANGE,
         "Matching login-failure messages"),
    )
    for index, (title, value, accent, detail) in enumerate(stats):
        row.columnconfigure(index, weight=1, uniform="metric")
        make_stat_card(row, title, value, accent, detail).grid(
            row=0, column=index, padx=6, sticky="nsew")


def _build_timeline(app):
    data = app.data
    app.section_title(
        "EVENT TIMELINE",
        "Critical events, errors, warnings, and firewall blocks grouped by time.",
        CYAN,
    )
    panel = RoundedPanel(app.page, panel_bg=PANEL, border_color=BORDER,
                         radius=20, inset=10, height=365)
    panel.pack(fill="x", padx=27, pady=(0, 18))
    fig = Figure(figsize=(12, 3.35), facecolor=PANEL)
    ax = fig.add_subplot(111)
    ax.set_facecolor(PANEL)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.tick_params(colors=WHITE, labelsize=8, pad=6)
    ax.grid(axis="y", color=GRID, linestyle="--", linewidth=0.6, alpha=0.75)
    ax.set_axisbelow(True)
    ax.set_ylabel("Events", color=GREY, fontsize=8, labelpad=8)
    ax.set_title(f"EVENTS PER {data.timeline_unit.upper()}", color=GREEN,
                 fontsize=10, fontweight="bold", pad=12)

    if data.timeline_times:
        series = (("Critical", RED), ("Errors", ORANGE),
                  ("Warnings", BLUE), ("Firewall blocks", CYAN))
        for label, color in series:
            ax.plot(data.timeline_times, data.timeline_data[label], label=label,
                    color=color, linewidth=1.8, marker="o", markersize=3.5)
        ax.xaxis.set_major_locator(mdates.AutoDateLocator(minticks=3, maxticks=8))
        date_format = "%b %d" if data.timeline_unit == "day" else "%b %d  %H:%M"
        ax.xaxis.set_major_formatter(mdates.DateFormatter(date_format))
        ax.tick_params(axis="x", rotation=22, labelsize=7)
        for label in ax.get_xticklabels():
            label.set_horizontalalignment("right")
        ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.25),
                  ncol=4, frameon=False, labelcolor=WHITE, fontsize=8,
                  handlelength=1.5, columnspacing=1.4)
        fig.subplots_adjust(left=0.065, right=0.99, top=0.82, bottom=0.32)
    else:
        ax.text(0.5, 0.5, "No usable timestamps found in the loaded logs",
                transform=ax.transAxes, ha="center", va="center",
                color=GREY, fontsize=9)
        ax.set_xticks([])
        ax.set_yticks([])
        fig.subplots_adjust(left=0.06, right=0.98, top=0.82, bottom=0.12)

    _embed(panel, fig)
    app.chart_figures["event_timeline"] = fig


def _embed(panel, figure):
    chart = FigureCanvasTkAgg(figure, master=panel.content)
    chart.draw()
    chart.get_tk_widget().pack(fill="both", expand=True, padx=7, pady=6)
