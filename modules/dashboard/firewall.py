"""Firewall distribution charts and searchable-by-scroll event tables."""

import tkinter as tk
from tkinter import ttk

from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from modules.dashboard.components import (
    RoundedPanel, draw_donut, draw_horizontal_bars,
)
from modules.dashboard.theme import (
    BG, BORDER, CYAN, GREEN, ORANGE, PANEL, PANEL_ALT, PANEL_DARK,
    PURPLE, RED, BLUE,
)


def build(app):
    _build_charts(app)
    _build_source_table(app)
    _build_event_table(app)


def _build_charts(app):
    app.section_title(
        "FIREWALL ANALYSIS",
        "Compare blocked traffic by source, destination port, protocol, and interface.",
    )
    panel = RoundedPanel(app.page, panel_bg=PANEL, border_color=BORDER,
                         radius=20, inset=10, height=535)
    panel.pack(fill="x", padx=27, pady=(0, 18))
    fig = Figure(figsize=(12, 8.5), facecolor=PANEL)
    axes = [fig.add_subplot(221), fig.add_subplot(222),
            fig.add_subplot(223), fig.add_subplot(224)]
    draw_horizontal_bars(axes[0], app.data.source_ips,
                         "TOP BLOCKED SOURCE IPs", GREEN, "Blocked events")
    draw_horizontal_bars(axes[1], app.data.destination_ports,
                         "TOP DESTINATION PORTS", ORANGE, "Blocked events")
    draw_donut(axes[2], app.data.firewall.get("protocols", {}),
               "BLOCKED PROTOCOLS", [BLUE, PURPLE, CYAN, ORANGE, RED, GREEN])
    draw_horizontal_bars(axes[3], app.data.firewall.get("interfaces", {}),
                         "INCOMING INTERFACES", CYAN, "Blocked events")
    fig.subplots_adjust(left=0.10, right=0.96, top=0.95, bottom=0.08,
                        wspace=0.40, hspace=0.38)
    _embed(panel, fig)
    app.chart_figures["firewall_charts"] = fig


def _table_panel(app, title, subtitle, height):
    app.section_title(title, subtitle, CYAN)
    panel = RoundedPanel(app.page, panel_bg=PANEL, border_color=BORDER,
                         radius=18, inset=10, height=height)
    panel.pack(fill="x", padx=27, pady=(0, 18))
    frame = tk.Frame(panel.content, bg=PANEL)
    frame.pack(fill="both", expand=True, padx=10, pady=9)
    return frame


def _create_table(parent, columns, config, height=7):
    table = ttk.Treeview(parent, columns=columns, show="headings", height=height,
                         style="Cyber.Treeview")
    for column, (heading, width) in config.items():
        table.heading(column, text=heading)
        table.column(column, width=width, minwidth=70, anchor="center", stretch=True)
    scrollbar = ttk.Scrollbar(parent, orient="vertical", command=table.yview,
                              style="Cyber.Vertical.TScrollbar")
    table.configure(yscrollcommand=scrollbar.set)
    table.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")
    table.tag_configure("odd", background=PANEL_DARK)
    table.tag_configure("even", background=PANEL_ALT)
    return table, scrollbar


def _bind_table_scroll(app, table, scrollbar):
    callback = lambda event: app.scroll_inner_or_page(table, event)
    for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
        table.bind(sequence, callback)
        scrollbar.bind(sequence, callback)


def _build_source_table(app):
    parent = _table_panel(
        app, "FIREWALL SOURCE ACTIVITY",
        "Compare event frequency and the first and last time each source was seen.",
        330,
    )
    columns = ("source_ip", "blocks", "first_seen", "last_seen", "protocols", "ports")
    config = {
        "source_ip": ("SOURCE IP", 145), "blocks": ("BLOCKED EVENTS", 115),
        "first_seen": ("FIRST SEEN", 150), "last_seen": ("LAST SEEN", 150),
        "protocols": ("PROTOCOLS", 150), "ports": ("DESTINATION PORTS", 180),
    }
    table, scrollbar = _create_table(parent, columns, config, height=7)
    rows = app.data.firewall.get("source_activity", [])
    for index, item in enumerate(rows):
        protocols = ", ".join(
            f"{name} ({count})" for name, count in sorted(
                item["protocols"].items(), key=lambda pair: pair[1], reverse=True)
        ) or "Unknown"
        ports = ", ".join(
            f"{name} ({count})" for name, count in sorted(
                item["destination_ports"].items(),
                key=lambda pair: pair[1], reverse=True)[:5]
        ) or "Unknown"
        table.insert("", "end", values=(item["source_ip"], item["count"],
                     item["first_seen"], item["last_seen"], protocols, ports),
                     tags=("odd" if index % 2 else "even",))
    if not rows:
        table.insert("", "end", values=("No source activity found", "", "", "", "", ""))
    _bind_table_scroll(app, table, scrollbar)


def _build_event_table(app):
    parent = _table_panel(
        app, "FIREWALL EVENT DETAILS",
        "Individual blocked events parsed from the firewall log.", 315,
    )
    columns = ("timestamp", "source", "destination", "protocol",
               "source_port", "destination_port", "interface")
    config = {
        "timestamp": ("TIME", 155), "source": ("SOURCE IP", 150),
        "destination": ("DESTINATION IP", 150), "protocol": ("PROTOCOL", 85),
        "source_port": ("SRC PORT", 85), "destination_port": ("DST PORT", 85),
        "interface": ("IN INTERFACE", 110),
    }
    table, scrollbar = _create_table(parent, columns, config, height=8)
    events = app.data.firewall_events
    for index, event in enumerate(events):
        values = (event.get("timestamp", ""), event.get("source_ip", ""),
                  event.get("destination_ip", ""), event.get("protocol", ""),
                  event.get("source_port", ""), event.get("destination_port", ""),
                  event.get("interface_in", ""))
        table.insert("", "end", values=values,
                     tags=("odd" if index % 2 else "even",))
    if not events:
        table.insert("", "end", values=("No parsed firewall events", "", "", "", "", "", ""))
    _bind_table_scroll(app, table, scrollbar)


def _embed(panel, figure):
    canvas = FigureCanvasTkAgg(figure, master=panel.content)
    canvas.draw()
    canvas.get_tk_widget().pack(fill="both", expand=True, padx=7, pady=6)
