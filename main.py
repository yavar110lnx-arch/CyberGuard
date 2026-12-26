import os
import math
import tkinter as tk
from datetime import datetime, timedelta
from matplotlib import dates as mdates
from tkinter import ttk, messagebox

from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.patches import Patch

from modules.log_reader import read_logs
from modules.system_analyzer import (
    analyze_system_logs,
    get_log_distribution,
    get_critical_logs,
    classify_log_line
)
from modules.firewall_analyzer import analyze_firewall_logs
from modules.report_generator import generate_report


# ============================================================
# 1. THEME
# ============================================================

BG = "#0b1220"
PANEL = "#151f32"
PANEL_DARK = "#101a2b"
GREEN = "#00e676"
WHITE = "#e6edf7"
RED = "#ff5252"
ORANGE = "#ffb74d"
BLUE = "#42a5f5"
PURPLE = "#b388ff"
CYAN = "#26c6da"
GREY = "#8291a8"
GRID = "#26344a"


# ============================================================
# 2. LOAD AND ANALYZE LOGS
# ============================================================

system_logs = read_logs("data/system.log")
firewall_logs = read_logs("data/firewall.log")

system = analyze_system_logs(system_logs)
firewall = analyze_firewall_logs(firewall_logs)

distribution = get_log_distribution(system_logs)
critical_logs = get_critical_logs(system_logs)

# Use .get() so the dashboard can handle missing optional fields.
source_ips = firewall.get("source_ips", {})
destination_ips = firewall.get("destination_ips", {})
protocols = firewall.get("protocols", {})
destination_ports = firewall.get("destination_ports", {})
interfaces = firewall.get("interfaces", {})
firewall_events = firewall.get("events", [])
source_activity = firewall.get("source_activity", [])
protocol_port_pairs = firewall.get("protocol_port_pairs", {})
activity_by_hour = firewall.get("activity_by_hour", {})
repeated_sources = firewall.get("repeated_sources", [])
busy_minutes = firewall.get("busy_minutes", [])
severity_counts = system.get("severity_counts", {})


def counter_items(counter, limit=5):
    """Return the most common entries from a Counter or dictionary."""
    if hasattr(counter, "most_common"):
        return counter.most_common(limit)

    return sorted(
        counter.items(),
        key=lambda item: item[1],
        reverse=True
    )[:limit]


def counter_total(counter):
    """Return the sum of all values in a Counter or dictionary."""
    return sum(counter.values()) if counter else 0


def parse_log_timestamp(value, fallback_year=None):
    """Parse ISO journal timestamps and traditional 'Mon DD HH:MM:SS' timestamps."""
    if not value:
        return None

    value = str(value).strip()
    parts = value.split()

    # Firewall event timestamps are saved as: Dec 26 19:31:32
    if len(parts) >= 3:
        try:
            parsed = datetime.strptime(" ".join(parts[:3]), "%b %d %H:%M:%S")
            return parsed.replace(year=fallback_year or datetime.now().year)
        except ValueError:
            pass

    # System logs use journalctl -o short-iso, for example:
    # 2026-12-26T19:31:32+0330
    if parts:
        try:
            parsed = datetime.fromisoformat(parts[0].replace("Z", "+00:00"))
            # Keep the displayed local clock time and make it timezone-naive
            # so it can be grouped together with the firewall timestamps.
            return parsed.replace(tzinfo=None)
        except ValueError:
            pass

    # Also support traditional journal timestamps in full log lines.
    if len(parts) >= 3:
        try:
            parsed = datetime.strptime(" ".join(parts[:3]), "%b %d %H:%M:%S")
            return parsed.replace(year=fallback_year or datetime.now().year)
        except ValueError:
            pass

    return None


def build_event_timeline(system_log_lines, firewall_event_list):
    """Count system and firewall events in hourly or daily time buckets."""
    raw_events = []
    parsed_system_times = []

    # First find a year from the ISO system log timestamps, if available.
    for line in system_log_lines:
        parts = line.split(maxsplit=1)
        if not parts:
            continue
        timestamp = parse_log_timestamp(parts[0])
        if timestamp:
            parsed_system_times.append(timestamp)

    fallback_year = (
        parsed_system_times[0].year if parsed_system_times
        else datetime.now().year
    )

    # Add system events. Each line is assigned to one category only.
    for line in system_log_lines:
        timestamp = parse_log_timestamp(line, fallback_year)
        if timestamp is None:
            continue

        severity = classify_log_line(line)
        category = {
            "Critical": "Critical",
            "Error": "Errors",
            "Warning": "Warnings"
        }.get(severity)
        if category is None:
            continue

        raw_events.append((timestamp, category))

    # Add firewall blocks using timestamps extracted by the firewall parser.
    for event in firewall_event_list:
        timestamp = parse_log_timestamp(
            event.get("timestamp", ""),
            fallback_year
        )
        if timestamp:
            raw_events.append((timestamp, "Firewall blocks"))

    if not raw_events:
        return [], {
            "Critical": [],
            "Errors": [],
            "Warnings": [],
            "Firewall blocks": []
        }, "hour"

    earliest = min(timestamp for timestamp, _ in raw_events)
    latest = max(timestamp for timestamp, _ in raw_events)

    # Use hourly buckets for shorter logs and daily buckets for longer logs.
    use_daily_buckets = latest - earliest > timedelta(days=2)
    if use_daily_buckets:
        bucket_start = earliest.replace(hour=0, minute=0, second=0, microsecond=0)
        bucket_end = latest.replace(hour=0, minute=0, second=0, microsecond=0)
        step = timedelta(days=1)
        unit = "day"
    else:
        bucket_start = earliest.replace(minute=0, second=0, microsecond=0)
        bucket_end = latest.replace(minute=0, second=0, microsecond=0)
        step = timedelta(hours=1)
        unit = "hour"

    timeline_times = []
    current = bucket_start
    while current <= bucket_end:
        timeline_times.append(current)
        current += step

    categories = ["Critical", "Errors", "Warnings", "Firewall blocks"]
    counts = {category: {stamp: 0 for stamp in timeline_times}
              for category in categories}

    for timestamp, category in raw_events:
        if use_daily_buckets:
            bucket = timestamp.replace(
                hour=0, minute=0, second=0, microsecond=0
            )
        else:
            bucket = timestamp.replace(minute=0, second=0, microsecond=0)
        counts[category][bucket] += 1

    timeline_values = {
        category: [counts[category][stamp] for stamp in timeline_times]
        for category in categories
    }
    return timeline_times, timeline_values, unit


unique_sources = len(source_ips)
unique_destinations = len(destination_ips)
unique_ports = len(destination_ports)


# ============================================================
# 3. MAIN WINDOW AND SCROLLABLE PAGE
# ============================================================

root = tk.Tk()
root.title("CyberGuard | System & Firewall Log Analyzer")
root.geometry("1500x1000")
root.minsize(1000, 700)
root.configure(bg=BG)

style = ttk.Style()
style.theme_use("clam")
style.configure(
    "Cyber.Treeview",
    background=PANEL_DARK,
    foreground=WHITE,
    fieldbackground=PANEL_DARK,
    rowheight=30,
    borderwidth=0,
    font=("Arial", 9)
)
style.configure(
    "Cyber.Treeview.Heading",
    background="#1d2b42",
    foreground=GREEN,
    relief="flat",
    font=("Arial", 9, "bold")
)
style.map(
    "Cyber.Treeview",
    background=[("selected", "#244b43")],
    foreground=[("selected", WHITE)]
)
style.configure(
    "Cyber.Vertical.TScrollbar",
    background="#26344a",
    troughcolor=BG,
    bordercolor=BG,
    arrowcolor=WHITE
)

main_container = tk.Frame(root, bg=BG)
main_container.pack(fill="both", expand=True)

page_canvas = tk.Canvas(
    main_container,
    bg=BG,
    highlightthickness=0
)

page_scrollbar = ttk.Scrollbar(
    main_container,
    orient="vertical",
    command=page_canvas.yview,
    style="Cyber.Vertical.TScrollbar"
)

page_canvas.configure(yscrollcommand=page_scrollbar.set)
page_scrollbar.pack(side="right", fill="y")
page_canvas.pack(side="left", fill="both", expand=True)

page_frame = tk.Frame(page_canvas, bg=BG)
page_window = page_canvas.create_window(
    (0, 0),
    window=page_frame,
    anchor="nw"
)


def update_scroll_region(event=None):
    page_canvas.configure(scrollregion=page_canvas.bbox("all"))


def update_page_width(event):
    page_canvas.itemconfigure(page_window, width=event.width)


page_frame.bind("<Configure>", update_scroll_region)
page_canvas.bind("<Configure>", update_page_width)


def wheel_direction(event):
    """Return -1 for wheel-up and 1 for wheel-down."""
    if getattr(event, "num", None) == 4:
        return -1
    if getattr(event, "num", None) == 5:
        return 1
    if getattr(event, "delta", 0) > 0:
        return -1
    return 1


def scroll_page(direction):
    """Move the main dashboard page."""
    page_canvas.yview_scroll(direction * 3, "units")


def scroll_inner_or_page(widget, event):
    """Scroll an inner panel when possible; hand off to the page at its edge."""
    direction = wheel_direction(event)
    first, last = widget.yview()

    can_scroll_up = first > 0.001
    can_scroll_down = last < 0.999

    if (direction < 0 and can_scroll_up) or \
       (direction > 0 and can_scroll_down):
        widget.yview_scroll(direction * 3, "units")
    else:
        scroll_page(direction)

    return "break"


def page_mousewheel(event):
    """Handle normal page scrolling outside independently scrollable panels."""
    scroll_page(wheel_direction(event))
    return "break"


page_canvas.bind_all("<MouseWheel>", page_mousewheel)
page_canvas.bind_all("<Button-4>", page_mousewheel)
page_canvas.bind_all("<Button-5>", page_mousewheel)


class RoundedPanel(tk.Frame):
    """A Tkinter panel with a softly rounded background."""

    def __init__(
        self,
        parent,
        panel_bg=PANEL,
        border_color="#26344a",
        radius=18,
        inset=10,
        height=150
    ):
        parent_bg = parent.cget("bg")
        super().__init__(parent, bg=parent_bg, height=height)

        self.panel_bg = panel_bg
        self.border_color = border_color
        self.radius = radius
        self.inset = inset
        self.configure(height=height)
        self.pack_propagate(False)

        self.canvas = tk.Canvas(
            self,
            bg=parent_bg,
            highlightthickness=0,
            bd=0
        )
        self.canvas.pack(fill="both", expand=True)

        self.shape = self.canvas.create_polygon(
            0, 0, 1, 0, 1, 1, 0, 1,
            smooth=True,
            splinesteps=24,
            fill=self.panel_bg,
            outline=self.border_color,
            width=1
        )

        self.content = tk.Frame(self.canvas, bg=self.panel_bg)
        self.window = self.canvas.create_window(
            self.inset,
            self.inset,
            window=self.content,
            anchor="nw"
        )
        self.canvas.bind("<Configure>", self._resize)

    def _resize(self, event):
        width = max(event.width, 2 * self.radius + 2)
        height = max(event.height, 2 * self.radius + 2)
        radius = min(self.radius, width / 2, height / 2)

        points = []
        corners = [
            (radius, radius, 180, 270),
            (width - radius, radius, 270, 360),
            (width - radius, height - radius, 0, 90),
            (radius, height - radius, 90, 180)
        ]

        for cx, cy, start, end in corners:
            for step in range(9):
                angle = math.radians(start + (end - start) * step / 8)
                points.extend((
                    cx + radius * math.cos(angle),
                    cy + radius * math.sin(angle)
                ))

        self.canvas.coords(self.shape, *points)
        self.canvas.coords(self.window, self.inset, self.inset)
        self.canvas.itemconfigure(
            self.window,
            width=max(1, width - 2 * self.inset),
            height=max(1, height - 2 * self.inset)
        )


# ============================================================
# 4. SMALL UI HELPERS
# ============================================================

def make_section_title(parent, title, subtitle=None, color=GREEN):
    heading = tk.Frame(parent, bg=BG)
    heading.pack(fill="x", padx=28, pady=(25, 10))

    tk.Label(
        heading,
        text=title,
        font=("Arial", 16, "bold"),
        fg=color,
        bg=BG
    ).pack(anchor="w")

    if subtitle:
        tk.Label(
            heading,
            text=subtitle,
            font=("Arial", 9),
            fg=GREY,
            bg=BG
        ).pack(anchor="w", pady=(4, 0))

    return heading


def make_stat_card(parent, title, value, accent, detail=""):
    card = RoundedPanel(
        parent,
        panel_bg=PANEL,
        border_color="#26344a",
        radius=16,
        inset=12,
        height=126
    )
    card_body = card.content

    value_label = tk.Label(
        card_body,
        text=f"{value:,}" if isinstance(value, int) else str(value),
        font=("Arial", 25, "bold"),
        fg=accent,
        bg=PANEL
    )
    value_label.pack(anchor="w")

    tk.Label(
        card_body,
        text=title,
        font=("Arial", 9, "bold"),
        fg=WHITE,
        bg=PANEL
    ).pack(anchor="w", pady=(6, 0))

    if detail:
        tk.Label(
            card_body,
            text=detail,
            font=("Arial", 8),
            fg=GREY,
            bg=PANEL
        ).pack(anchor="w", pady=(4, 0))

    return card


def style_axis(ax, title):
    ax.set_facecolor(PANEL)
    ax.set_title(
        title,
        color=GREEN,
        fontsize=11,
        fontweight="bold",
        pad=14
    )
    ax.tick_params(colors=WHITE, labelsize=8)

    for spine in ax.spines.values():
        spine.set_visible(False)

    ax.grid(
        axis="x",
        color=GRID,
        linestyle="--",
        linewidth=0.6,
        alpha=0.7
    )
    ax.set_axisbelow(True)


def show_empty(ax, message):
    ax.text(
        0.5,
        0.5,
        message,
        transform=ax.transAxes,
        ha="center",
        va="center",
        color=GREY,
        fontsize=10
    )
    ax.set_xticks([])
    ax.set_yticks([])


def draw_donut(ax, counter, title, colors):
    style_axis(ax, title)

    items = counter_items(counter, limit=8)
    items = [(name, value) for name, value in items if value > 0]

    total = sum(value for _, value in items)

    if total == 0:
        show_empty(ax, "No data available")
        return

    labels = [str(name) for name, _ in items]
    values = [value for _, value in items]
    chart_colors = [colors[index % len(colors)] for index in range(len(values))]

    ax.pie(
        values,
        startangle=90,
        colors=chart_colors,
        wedgeprops={"width": 0.38, "edgecolor": PANEL}
    )

    legend_labels = [
        f"{value / total * 100:.1f}% — {label} ({value})"
        for label, value in items
    ]

    ax.legend(
        handles=[
            Patch(facecolor=color, label=label)
            for color, label in zip(chart_colors, legend_labels)
        ],
        loc="lower center",
        bbox_to_anchor=(0.5, 1.02),
        frameon=False,
        labelcolor=WHITE,
        fontsize=8,
        ncol=2,
        borderaxespad=0
    )
    ax.set_aspect("equal")


def draw_horizontal_bars(ax, counter, title, color, value_label):
    style_axis(ax, title)

    items = counter_items(counter, limit=7)

    if not items:
        show_empty(ax, "No data available")
        return

    names = [str(name) for name, _ in reversed(items)]
    values = [value for _, value in reversed(items)]

    bars = ax.barh(
        names,
        values,
        color=color,
        height=0.58,
        edgecolor="none"
    )

    maximum = max(values) if values else 1
    ax.set_xlim(0, maximum * 1.2 if maximum else 1)
    ax.set_xlabel(value_label, color=GREY, fontsize=8)
    ax.grid(axis="y", visible=False)

    for bar, value in zip(bars, values):
        ax.text(
            bar.get_width() + maximum * 0.025,
            bar.get_y() + bar.get_height() / 2,
            str(value),
            va="center",
            color=WHITE,
            fontsize=8
        )


# ============================================================
# 5. HEADER
# ============================================================

header = tk.Frame(page_frame, bg=BG, pady=25)
header.pack(fill="x")

tk.Label(
    header,
    text="CYBERGUARD",
    font=("Arial", 30, "bold"),
    fg=GREEN,
    bg=BG
).pack()

tk.Label(
    header,
    text="SYSTEM  /  FIREWALL LOG ANALYZER",
    font=("Arial", 10, "bold"),
    fg=WHITE,
    bg=BG
).pack(pady=(6, 0))

tk.Label(
    header,
    text="LOCAL LOG ANALYSIS • LINUX",
    font=("Arial", 8),
    fg=GREY,
    bg=BG
).pack(pady=(5, 0))


# ============================================================
# 6. OVERVIEW CARDS
# ============================================================

make_section_title(
    page_frame,
    "OVERVIEW",
    "A summary of the log files currently loaded."
)

stats_frame = tk.Frame(page_frame, bg=BG)
stats_frame.pack(fill="x", padx=20, pady=(0, 12))

stats = [
    ("SYSTEM LOG LINES", system.get("total_lines", len(system_logs)), GREEN,
     "Loaded system records"),
    ("FIREWALL BLOCKS", firewall.get("total_blocks", 0), RED,
     "Blocked UFW events"),
    ("UNIQUE SOURCE IPs", unique_sources, BLUE,
     "Different source addresses"),
    ("DESTINATION PORTS", unique_ports, PURPLE,
     "Different destination ports"),
    ("FAILED LOGINS", system.get("failed_logins", 0), ORANGE,
     "Matching login-failure messages")
]

for index, (title, value, accent, detail) in enumerate(stats):
    card = make_stat_card(stats_frame, title, value, accent, detail)
    card.grid(
        row=0,
        column=index,
        padx=7,
        sticky="nsew"
    )
    stats_frame.columnconfigure(index, weight=1)


# ============================================================
# 7. EVENT TIMELINE
# ============================================================

make_section_title(
    page_frame,
    "EVENT TIMELINE",
    "See when critical events, errors, warnings, and firewall blocks occurred.",
    color=CYAN
)

timeline_panel = RoundedPanel(
    page_frame,
    panel_bg=PANEL,
    border_color="#26344a",
    radius=20,
    inset=10,
    height=350
)
timeline_panel.pack(fill="x", padx=27, pady=(0, 18))

timeline_times, timeline_data, timeline_unit = build_event_timeline(
    system_logs,
    firewall_events
)

timeline_fig = Figure(
    figsize=(14, 4.2),
    facecolor=PANEL,
    dpi=100
)
timeline_ax = timeline_fig.add_subplot(111)
timeline_ax.set_facecolor(PANEL)

for spine in timeline_ax.spines.values():
    spine.set_visible(False)

timeline_ax.tick_params(colors=WHITE, labelsize=8)
timeline_ax.grid(
    axis="y",
    color=GRID,
    linestyle="--",
    linewidth=0.6,
    alpha=0.7
)
timeline_ax.set_axisbelow(True)
timeline_ax.set_ylabel("Number of events", color=GREY, fontsize=8)

if timeline_times:
    timeline_series = [
        ("Critical", RED),
        ("Errors", ORANGE),
        ("Warnings", BLUE),
        ("Firewall blocks", CYAN)
    ]

    for label, color in timeline_series:
        values = timeline_data[label]
        timeline_ax.plot(
            timeline_times,
            values,
            label=label,
            color=color,
            linewidth=1.8,
            marker="o",
            markersize=4
        )

    timeline_ax.xaxis.set_major_locator(mdates.AutoDateLocator(minticks=3, maxticks=9))
    if timeline_unit == "day":
        timeline_ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %d"))
    else:
        timeline_ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %d  %H:%M"))

    timeline_ax.legend(
        loc="upper left",
        frameon=False,
        labelcolor=WHITE,
        fontsize=8,
        ncol=4
    )
    timeline_fig.autofmt_xdate(rotation=0, ha="center")
else:
    timeline_ax.text(
        0.5,
        0.5,
        "No usable timestamps found in the loaded logs",
        transform=timeline_ax.transAxes,
        ha="center",
        va="center",
        color=GREY,
        fontsize=10
    )
    timeline_ax.set_xticks([])
    timeline_ax.set_yticks([])

# Keep the timeline title separate from the section heading.
timeline_ax.set_title(
    f"EVENTS PER {timeline_unit.upper()}  •  LOG TIMESTAMPS",
    color=GREEN,
    fontsize=10,
    fontweight="bold",
    pad=12
)
timeline_fig.tight_layout(pad=2.2)

timeline_chart = FigureCanvasTkAgg(
    timeline_fig,
    master=timeline_panel.content
)
timeline_chart.draw()
timeline_chart.get_tk_widget().pack(
    fill="both",
    expand=True,
    padx=8,
    pady=8
)


# ============================================================
# 8. FIREWALL ANALYSIS CHARTS
# ============================================================

make_section_title(
    page_frame,
    "FIREWALL ANALYSIS",
    "Explore blocked traffic by source, destination port, protocol, and interface.",
    color=GREEN
)

firewall_chart_frame = RoundedPanel(
    page_frame,
    panel_bg=PANEL,
    border_color="#26344a",
    radius=20,
    inset=10,
    height=485
)
firewall_chart_frame.pack(fill="x", padx=27, pady=(0, 18))

firewall_fig = Figure(
    figsize=(14, 9),
    facecolor=PANEL,
    dpi=100
)

fw_ax_sources = firewall_fig.add_subplot(221)
fw_ax_ports = firewall_fig.add_subplot(222)
fw_ax_protocols = firewall_fig.add_subplot(223)
fw_ax_interfaces = firewall_fig.add_subplot(224)

draw_horizontal_bars(
    fw_ax_sources,
    source_ips,
    "TOP BLOCKED SOURCE IPs",
    GREEN,
    "Blocked events"
)

draw_horizontal_bars(
    fw_ax_ports,
    destination_ports,
    "TOP DESTINATION PORTS",
    ORANGE,
    "Blocked events"
)

draw_donut(
    fw_ax_protocols,
    protocols,
    "BLOCKED PROTOCOL DISTRIBUTION",
    [BLUE, PURPLE, CYAN, ORANGE, RED, GREEN]
)

draw_horizontal_bars(
    fw_ax_interfaces,
    interfaces,
    "INCOMING INTERFACES",
    CYAN,
    "Blocked events"
)

firewall_fig.tight_layout(pad=3.0)

firewall_chart = FigureCanvasTkAgg(
    firewall_fig,
    master=firewall_chart_frame.content
)
firewall_chart.draw()
firewall_chart.get_tk_widget().pack(
    fill="both",
    expand=True,
    padx=8,
    pady=8
)


# ============================================================
# 9. FIREWALL SOURCE ACTIVITY
# ============================================================

make_section_title(
    page_frame,
    "FIREWALL SOURCE ACTIVITY",
    "Compare how often each source appeared and when it was first and last seen.",
    color=CYAN
)

source_panel = RoundedPanel(
    page_frame,
    panel_bg=PANEL,
    border_color="#26344a",
    radius=18,
    inset=10,
    height=330
)
source_panel.pack(fill="x", padx=27, pady=(0, 18))

source_container = tk.Frame(source_panel.content, bg=PANEL)
source_container.pack(fill="both", expand=True, padx=12, pady=12)

source_columns = (
    "source_ip", "blocks", "first_seen", "last_seen", "protocols", "ports"
)
source_table = ttk.Treeview(
    source_container,
    columns=source_columns,
    show="headings",
    height=7,
    style="Cyber.Treeview"
)

source_column_config = {
    "source_ip": ("SOURCE IP", 150),
    "blocks": ("BLOCKED EVENTS", 110),
    "first_seen": ("FIRST SEEN", 155),
    "last_seen": ("LAST SEEN", 155),
    "protocols": ("PROTOCOLS", 130),
    "ports": ("DESTINATION PORTS", 170)
}

for column, (heading, width) in source_column_config.items():
    source_table.heading(column, text=heading)
    source_table.column(
        column, width=width, minwidth=75, anchor="center", stretch=True
    )

source_scrollbar = ttk.Scrollbar(
    source_container,
    orient="vertical",
    command=source_table.yview,
    style="Cyber.Vertical.TScrollbar"
)
source_table.configure(yscrollcommand=source_scrollbar.set)
source_table.pack(side="left", fill="both", expand=True)
source_scrollbar.pack(side="right", fill="y")
source_table.tag_configure("odd", background=PANEL_DARK)
source_table.tag_configure("even", background="#142238")

for index, item in enumerate(source_activity):
    protocols_text = ", ".join(
        f"{name} ({count})"
        for name, count in sorted(
            item["protocols"].items(), key=lambda pair: pair[1], reverse=True
        )
    ) or "Unknown"
    ports_text = ", ".join(
        f"{name} ({count})"
        for name, count in sorted(
            item["destination_ports"].items(),
            key=lambda pair: pair[1], reverse=True
        )[:5]
    ) or "Unknown"

    source_table.insert(
        "", "end",
        values=(
            item["source_ip"], item["count"], item["first_seen"],
            item["last_seen"], protocols_text, ports_text
        ),
        tags=("odd" if index % 2 else "even",)
    )

if not source_activity:
    source_table.insert(
        "", "end",
        values=("No source activity found", "", "", "", "", "")
    )


def source_table_mousewheel(event):
    """Scroll source activity table, then hand off to the full page."""
    return scroll_inner_or_page(source_table, event)


for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
    source_table.bind(sequence, source_table_mousewheel)
    source_scrollbar.bind(sequence, source_table_mousewheel)


# ============================================================
# 10. FIREWALL EVENT TABLE
# ============================================================

make_section_title(
    page_frame,
    "FIREWALL EVENT DETAILS",
    "Individual blocked events parsed from the firewall log."
)

table_panel = RoundedPanel(
    page_frame,
    panel_bg=PANEL,
    border_color="#26344a",
    radius=18,
    inset=10,
    height=315
)
table_panel.pack(fill="x", padx=27, pady=(0, 18))

table_container = tk.Frame(table_panel.content, bg=PANEL)
table_container.pack(fill="both", expand=True, padx=12, pady=12)

columns = (
    "timestamp",
    "source",
    "destination",
    "protocol",
    "source_port",
    "destination_port",
    "interface"
)

event_table = ttk.Treeview(
    table_container,
    columns=columns,
    show="headings",
    height=8,
    style="Cyber.Treeview"
)

column_config = {
    "timestamp": ("TIME", 155),
    "source": ("SOURCE IP", 155),
    "destination": ("DESTINATION IP", 155),
    "protocol": ("PROTOCOL", 85),
    "source_port": ("SRC PORT", 85),
    "destination_port": ("DST PORT", 85),
    "interface": ("IN INTERFACE", 105)
}

for column, (heading, width) in column_config.items():
    event_table.heading(column, text=heading)
    event_table.column(
        column,
        width=width,
        minwidth=65,
        anchor="center",
        stretch=True
    )

table_scrollbar = ttk.Scrollbar(
    table_container,
    orient="vertical",
    command=event_table.yview,
    style="Cyber.Vertical.TScrollbar"
)
event_table.configure(yscrollcommand=table_scrollbar.set)

event_table.pack(side="left", fill="both", expand=True)
table_scrollbar.pack(side="right", fill="y")

event_table.tag_configure("odd", background=PANEL_DARK)
event_table.tag_configure("even", background="#142238")

for index, event in enumerate(firewall_events):
    values = (
        event.get("timestamp", ""),
        event.get("source_ip", ""),
        event.get("destination_ip", ""),
        event.get("protocol", ""),
        event.get("source_port", ""),
        event.get("destination_port", ""),
        event.get("interface_in", "")
    )

    event_table.insert(
        "",
        "end",
        values=values,
        tags=("odd" if index % 2 else "even",)
    )

if not firewall_events:
    event_table.insert(
        "",
        "end",
        values=("No parsed firewall events", "", "", "", "", "", "")
    )


def table_mousewheel(event):
    """Scroll the firewall table, then continue with the page at its edges."""
    return scroll_inner_or_page(event_table, event)


event_table.bind("<MouseWheel>", table_mousewheel)
event_table.bind("<Button-4>", table_mousewheel)
event_table.bind("<Button-5>", table_mousewheel)
table_scrollbar.bind("<MouseWheel>", table_mousewheel)
table_scrollbar.bind("<Button-4>", table_mousewheel)
table_scrollbar.bind("<Button-5>", table_mousewheel)


# ============================================================
# 11. SYSTEM LOG ANALYSIS
# ============================================================

make_section_title(
    page_frame,
    "SYSTEM LOG ANALYSIS",
    "Overview of system log categories and selected event counts.",
    color=BLUE
)

system_chart_frame = RoundedPanel(
    page_frame,
    panel_bg=PANEL,
    border_color="#26344a",
    radius=20,
    inset=10,
    height=315
)
system_chart_frame.pack(fill="x", padx=27, pady=(0, 18))

system_fig = Figure(
    figsize=(14, 5.2),
    facecolor=PANEL,
    dpi=100
)

sys_ax_distribution = system_fig.add_subplot(121)
sys_ax_events = system_fig.add_subplot(122)

draw_donut(
    sys_ax_distribution,
    distribution,
    "SYSTEM LOG DISTRIBUTION",
    [RED, ORANGE, BLUE, GREY, PURPLE]
)

style_axis(sys_ax_events, "SYSTEM EVENT COUNTS")

event_names = [
    "Errors",
    "Warnings",
    "Critical",
    "Failed logins"
]
event_values = [
    system.get("errors", 0),
    system.get("warnings", 0),
    system.get("critical", 0),
    system.get("failed_logins", 0)
]
event_colors = [RED, ORANGE, PURPLE, BLUE]

bars = sys_ax_events.bar(
    event_names,
    event_values,
    color=event_colors,
    width=0.58
)
sys_ax_events.set_ylabel("Matching log lines", color=GREY, fontsize=8)
sys_ax_events.tick_params(axis="x", rotation=12)
sys_ax_events.grid(axis="y", visible=False)

for bar, value in zip(bars, event_values):
    sys_ax_events.text(
        bar.get_x() + bar.get_width() / 2,
        bar.get_height(),
        str(value),
        ha="center",
        va="bottom",
        color=WHITE,
        fontsize=8
    )

system_fig.tight_layout(pad=3.0)

system_chart = FigureCanvasTkAgg(
    system_fig,
    master=system_chart_frame.content
)
system_chart.draw()
system_chart.get_tk_widget().pack(
    fill="both",
    expand=True,
    padx=8,
    pady=8
)


# ============================================================
# 12. SYSTEM EVENT SEVERITY
# ============================================================

make_section_title(
    page_frame,
    "SYSTEM EVENT SEVERITY",
    "Each system log line is assigned one keyword-based category. These labels are review hints, not official journal priorities.",
    color=PURPLE
)

severity_panel = RoundedPanel(
    page_frame,
    panel_bg=PANEL,
    border_color="#26344a",
    radius=18,
    inset=12,
    height=145
)
severity_panel.pack(fill="x", padx=27, pady=(0, 18))
severity_row = tk.Frame(severity_panel.content, bg=PANEL)
severity_row.pack(fill="both", expand=True, padx=8, pady=8)

severity_cards = [
    ("CRITICAL", severity_counts.get("Critical", system.get("critical", 0)), RED,
     "Review first"),
    ("ERROR", severity_counts.get("Error", system.get("errors", 0)), ORANGE,
     "Something failed"),
    ("WARNING", severity_counts.get("Warning", system.get("warnings", 0)), BLUE,
     "Needs attention"),
    ("INFORMATIONAL", severity_counts.get("Info", system.get("info", 0)), GREY,
     "Other messages")
]

for index, (label, count, accent, description) in enumerate(severity_cards):
    severity_row.columnconfigure(index, weight=1)
    cell = tk.Frame(severity_row, bg=PANEL_DARK, padx=12, pady=10)
    cell.grid(row=0, column=index, padx=6, sticky="nsew")
    tk.Label(cell, text=f"{count:,}", font=("Arial", 22, "bold"),
             fg=accent, bg=PANEL_DARK).pack(anchor="w")
    tk.Label(cell, text=label, font=("Arial", 9, "bold"),
             fg=WHITE, bg=PANEL_DARK).pack(anchor="w", pady=(4, 0))
    tk.Label(cell, text=description, font=("Arial", 8),
             fg=GREY, bg=PANEL_DARK).pack(anchor="w", pady=(3, 0))


# ============================================================
# 13. FIREWALL ACTIVITY ANALYSIS
# ============================================================

make_section_title(
    page_frame,
    "FIREWALL ACTIVITY ANALYSIS",
    "Blocked events grouped by hour, plus frequently repeated protocol and destination-port combinations.",
    color=CYAN
)

activity_panel = RoundedPanel(
    page_frame,
    panel_bg=PANEL,
    border_color="#26344a",
    radius=20,
    inset=10,
    height=390
)
activity_panel.pack(fill="x", padx=27, pady=(0, 18))

activity_fig = Figure(figsize=(14, 4.8), facecolor=PANEL, dpi=100)
activity_ax_time = activity_fig.add_subplot(121)
activity_ax_pairs = activity_fig.add_subplot(122)

style_axis(activity_ax_time, "BLOCKED EVENTS PER HOUR")
if activity_by_hour:
    hour_items = sorted(
        activity_by_hour.items(),
        key=lambda item: datetime.strptime("2000 " + item[0], "%Y %b %d %H:00")
    )
    hour_labels = [item[0] for item in hour_items]
    hour_values = [item[1] for item in hour_items]
    activity_ax_time.bar(range(len(hour_labels)), hour_values, color=CYAN, width=0.68)
    activity_ax_time.set_xticks(range(len(hour_labels)))
    activity_ax_time.set_xticklabels(hour_labels, rotation=35, ha="right", fontsize=7)
    activity_ax_time.set_ylabel("Blocked events", color=GREY, fontsize=8)
    activity_ax_time.grid(axis="y", color=GRID, linestyle="--", linewidth=0.6)
else:
    show_empty(activity_ax_time, "No usable firewall timestamps")

style_axis(activity_ax_pairs, "PROTOCOL / DESTINATION PORT")
pair_items = counter_items(protocol_port_pairs, limit=8)
if pair_items:
    pair_names = [name for name, _ in reversed(pair_items)]
    pair_values = [value for _, value in reversed(pair_items)]
    activity_ax_pairs.barh(pair_names, pair_values, color=PURPLE, height=0.58)
    activity_ax_pairs.set_xlabel("Blocked events", color=GREY, fontsize=8)
    activity_ax_pairs.grid(axis="y", visible=False)
else:
    show_empty(activity_ax_pairs, "No protocol/port details available")

activity_fig.tight_layout(pad=3.0)
activity_chart = FigureCanvasTkAgg(activity_fig, master=activity_panel.content)
activity_chart.draw()
activity_chart.get_tk_widget().pack(fill="both", expand=True, padx=8, pady=8)

# Compact evidence notes: thresholds are simple review rules, not attack detection.
pattern_panel = RoundedPanel(
    page_frame,
    panel_bg=PANEL,
    border_color="#26344a",
    radius=18,
    inset=10,
    height=190
)
pattern_panel.pack(fill="x", padx=27, pady=(0, 18))
pattern_body = tk.Frame(pattern_panel.content, bg=PANEL)
pattern_body.pack(fill="both", expand=True, padx=12, pady=10)
tk.Label(pattern_body, text="ACTIVITY PATTERNS TO REVIEW",
         font=("Arial", 10, "bold"), fg=CYAN, bg=PANEL).pack(anchor="w", pady=(0, 7))

pattern_lines = []
if repeated_sources:
    pattern_lines.append(
        f"{len(repeated_sources)} source IP(s) appeared in at least 2 blocked events."
    )
else:
    pattern_lines.append("No repeated source IPs found in the loaded firewall events.")
if busy_minutes:
    busiest = busy_minutes[0]
    pattern_lines.append(
        f"Busiest minute: {busiest['minute']} ({busiest['count']} blocked events; review threshold: 5)."
    )
else:
    pattern_lines.append("No minute contained 5 or more blocked events.")
pattern_lines.append("These patterns describe log frequency only; they do not prove malicious activity.")
for line in pattern_lines:
    tk.Label(pattern_body, text="• " + line, font=("Arial", 9),
             fg=WHITE, bg=PANEL, wraplength=1250, justify="left").pack(anchor="w", pady=3)


# ============================================================
# 14. CRITICAL LOG MESSAGES
# ============================================================

make_section_title(
    page_frame,
    "CRITICAL LOG MESSAGES",
    f"{len(critical_logs):,} lines matched the current critical-keyword filter.",
    color=RED
)

critical_frame = RoundedPanel(
    page_frame,
    panel_bg=PANEL,
    border_color=RED,
    radius=20,
    inset=10,
    height=390
)
critical_frame.pack(
    fill="both",
    expand=True,
    padx=27,
    pady=(0, 22)
)

critical_container = tk.Frame(critical_frame.content, bg=PANEL)
critical_container.pack(
    fill="both",
    expand=True,
    padx=12,
    pady=12
)

critical_scrollbar = ttk.Scrollbar(
    critical_container,
    orient="vertical",
    style="Cyber.Vertical.TScrollbar"
)

critical_text = tk.Text(
    critical_container,
    bg=PANEL_DARK,
    fg=WHITE,
    insertbackground=GREEN,
    font=("monospace", 9),
    wrap="word",
    height=16,
    relief="flat",
    padx=12,
    pady=12,
    yscrollcommand=critical_scrollbar.set
)

critical_scrollbar.config(command=critical_text.yview)
critical_scrollbar.pack(side="right", fill="y")
critical_text.pack(side="left", fill="both", expand=True)

if critical_logs:
    for number, log in enumerate(critical_logs, start=1):
        critical_text.insert("end", f"[{number}] {log}\n\n")
else:
    critical_text.insert("end", "No critical messages found.")

critical_text.config(state="disabled")


def critical_mousewheel(event):
    """Scroll critical logs, then continue with the page at their edges."""
    return scroll_inner_or_page(critical_text, event)


critical_text.bind("<MouseWheel>", critical_mousewheel)
critical_text.bind("<Button-4>", critical_mousewheel)
critical_text.bind("<Button-5>", critical_mousewheel)
critical_scrollbar.bind("<MouseWheel>", critical_mousewheel)
critical_scrollbar.bind("<Button-4>", critical_mousewheel)
critical_scrollbar.bind("<Button-5>", critical_mousewheel)


# ============================================================
# 15. REPORT EXPORT
# ============================================================

make_section_title(
    page_frame,
    "ANALYSIS REPORTS",
    "Create a local text summary and CSV files for the loaded system and firewall logs.",
    color=GREEN
)

report_panel = RoundedPanel(
    page_frame,
    panel_bg=PANEL,
    border_color="#26344a",
    radius=18,
    inset=12,
    height=120
)
report_panel.pack(fill="x", padx=27, pady=(0, 18))
report_body = tk.Frame(report_panel.content, bg=PANEL)
report_body.pack(fill="both", expand=True, padx=12, pady=8)


def create_report_files():
    try:
        paths = generate_report(system, firewall, system_logs, firewall_events)
        messagebox.showinfo(
            "CyberGuard report created",
            "Your report files were saved locally:\n\n" + "\n".join(paths)
        )
    except OSError as error:
        messagebox.showerror("Report error", f"Could not create report files:\n{error}")


tk.Label(
    report_body,
    text="The export includes a summary report, firewall event CSV, and system log CSV. Keep these files private because logs may contain IP addresses and device details.",
    font=("Arial", 9), fg=GREY, bg=PANEL, wraplength=1050, justify="left"
).pack(anchor="w", pady=(0, 10))
report_button = tk.Button(
    report_body,
    text="GENERATE REPORT FILES",
    command=create_report_files,
    bg=GREEN,
    fg="#07130d",
    activebackground="#00c965",
    activeforeground="#07130d",
    font=("Arial", 9, "bold"),
    relief="flat",
    padx=18,
    pady=8,
    cursor="hand2"
)
report_button.pack(anchor="w")


# ============================================================
# 16. FOOTER
# ============================================================

footer = tk.Frame(page_frame, bg=BG, pady=22)
footer.pack(fill="x")

tk.Label(
    footer,
    text="CYBERGUARD  •  SYSTEM & FIREWALL LOG ANALYZER",
    font=("Arial", 9, "bold"),
    fg=GREY,
    bg=BG
).pack()

tk.Label(
    footer,
    text="Results are based on the log files currently loaded. A blocked packet alone does not prove malicious activity.",
    font=("Arial", 8),
    fg=GREY,
    bg=BG,
    wraplength=1100,
    justify="center"
).pack(pady=(5, 0))


# ============================================================
# 14. SAVE CHARTS AND START
# ============================================================

os.makedirs("reports", exist_ok=True)

firewall_fig.savefig(
    "reports/cyberguard_firewall_charts.png",
    dpi=150,
    facecolor=PANEL,
    bbox_inches="tight"
)

system_fig.savefig(
    "reports/cyberguard_system_charts.png",
    dpi=150,
    facecolor=PANEL,
    bbox_inches="tight"
)

timeline_fig.savefig(
    "reports/cyberguard_event_timeline.png",
    dpi=150,
    facecolor=PANEL,
    bbox_inches="tight"
)

activity_fig.savefig(
    "reports/cyberguard_firewall_activity.png",
    dpi=150,
    facecolor=PANEL,
    bbox_inches="tight"
)

print("\n========== CYBERGUARD ==========")
print(f"System log lines: {system.get('total_lines', len(system_logs)):,}")
print(f"Firewall blocks: {firewall.get('total_blocks', 0)}")
print(f"Unique source IPs: {unique_sources}")
print(f"Unique destination IPs: {unique_destinations}")
print(f"Unique destination ports: {unique_ports}")
print(f"Source IP activity records: {len(source_activity)}")
print(f"Critical messages: {len(critical_logs)}")
print("\n[+] Dashboard ready!")
print("[+] Firewall chart saved to reports/cyberguard_firewall_charts.png")
print("[+] System chart saved to reports/cyberguard_system_charts.png")
print("[+] Event timeline saved to reports/cyberguard_event_timeline.png")
print("[+] Firewall activity saved to reports/cyberguard_firewall_activity.png")
print(f"[+] Repeated source IPs: {len(repeated_sources)}")
print(f"[+] Busy minutes: {len(busy_minutes)}")

root.mainloop()
