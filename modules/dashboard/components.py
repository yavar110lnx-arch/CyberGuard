"""Reusable Tkinter and Matplotlib components for the dashboard."""

import math
import tkinter as tk
from tkinter import ttk

from matplotlib.patches import Patch

from modules.dashboard.theme import (
    BG, BORDER, GRID, GREY, PANEL, WHITE, GREEN, FONT,
)


def configure_ttk_style(root):
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(
        "Cyber.Treeview", background="#101a2b", foreground=WHITE,
        fieldbackground="#101a2b", rowheight=32, borderwidth=0,
        font=(FONT, 9),
    )
    style.configure(
        "Cyber.Treeview.Heading", background="#1d2b42", foreground=GREEN,
        relief="flat", font=(FONT, 9, "bold"), padding=(7, 8),
    )
    style.map("Cyber.Treeview", background=[("selected", "#244b43")],
              foreground=[("selected", WHITE)])
    style.configure("Cyber.Vertical.TScrollbar", background="#26344a",
                    troughcolor=BG, bordercolor=BG, arrowcolor=WHITE)


class RoundedPanel(tk.Frame):
    """Resizable dark panel with a soft rounded outline."""

    def __init__(self, parent, panel_bg=PANEL, border_color=BORDER,
                 radius=18, inset=10, height=150):
        super().__init__(parent, bg=parent.cget("bg"), height=height)
        self.panel_bg = panel_bg
        self.border_color = border_color
        self.radius = radius
        self.inset = inset
        self.pack_propagate(False)
        self.canvas = tk.Canvas(self, bg=parent.cget("bg"),
                                highlightthickness=0, bd=0)
        self.canvas.pack(fill="both", expand=True)
        self.shape = self.canvas.create_polygon(
            0, 0, 1, 0, 1, 1, 0, 1, smooth=True,
            splinesteps=24, fill=panel_bg, outline=border_color, width=1,
        )
        self.content = tk.Frame(self.canvas, bg=panel_bg)
        self.window = self.canvas.create_window(
            inset, inset, window=self.content, anchor="nw")
        self.canvas.bind("<Configure>", self._resize)

    def _resize(self, event):
        width = max(event.width, self.radius * 2 + 2)
        height = max(event.height, self.radius * 2 + 2)
        radius = min(self.radius, width / 2, height / 2)
        corners = (
            (radius, radius, 180, 270),
            (width - radius, radius, 270, 360),
            (width - radius, height - radius, 0, 90),
            (radius, height - radius, 90, 180),
        )
        points = []
        for cx, cy, start, end in corners:
            for index in range(9):
                angle = math.radians(start + (end - start) * index / 8)
                points.extend((cx + radius * math.cos(angle),
                               cy + radius * math.sin(angle)))
        self.canvas.coords(self.shape, *points)
        self.canvas.coords(self.window, self.inset, self.inset)
        self.canvas.itemconfigure(
            self.window, width=max(1, width - 2 * self.inset),
            height=max(1, height - 2 * self.inset),
        )


def make_section_title(parent, title, subtitle=None, color=GREEN):
    heading = tk.Frame(parent, bg=BG)
    heading.pack(fill="x", padx=28, pady=(25, 10))
    tk.Label(heading, text=title, font=(FONT, 16, "bold"), fg=color,
             bg=BG).pack(anchor="w")
    if subtitle:
        tk.Label(heading, text=subtitle, font=(FONT, 9), fg=GREY,
                 bg=BG, wraplength=1300, justify="left").pack(anchor="w", pady=(4, 0))
    return heading


def make_stat_card(parent, title, value, accent, detail=""):
    card = RoundedPanel(parent, panel_bg=PANEL, border_color=BORDER,
                        radius=16, inset=12, height=130)
    body = card.content
    display_value = f"{value:,}" if isinstance(value, int) else str(value)
    tk.Label(body, text=display_value, font=(FONT, 24, "bold"), fg=accent,
             bg=PANEL).pack(anchor="w")
    tk.Label(body, text=title, font=(FONT, 9, "bold"), fg=WHITE,
             bg=PANEL, wraplength=220, justify="left").pack(anchor="w", pady=(6, 0))
    if detail:
        tk.Label(body, text=detail, font=(FONT, 8), fg=GREY, bg=PANEL,
                 wraplength=220, justify="left").pack(anchor="w", pady=(4, 0))
    return card


def style_axis(ax, title):
    ax.set_facecolor(PANEL)
    ax.set_title(title, color=GREEN, fontsize=10, fontweight="bold", pad=12)
    ax.tick_params(colors=WHITE, labelsize=8, pad=5)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.grid(axis="x", color=GRID, linestyle="--", linewidth=0.6, alpha=0.7)
    ax.set_axisbelow(True)


def show_empty(ax, message):
    ax.text(0.5, 0.48, message, transform=ax.transAxes, ha="center",
            va="center", color=GREY, fontsize=9, wrap=True)
    ax.set_xticks([])
    ax.set_yticks([])


def counter_items(counter, limit=7):
    """Return top entries from a Counter or plain dictionary."""
    if hasattr(counter, "most_common"):
        return counter.most_common(limit)
    return sorted((counter or {}).items(), key=lambda item: item[1], reverse=True)[:limit]


def draw_donut(ax, counter, title, colors):
    style_axis(ax, title)
    items = [(name, value) for name, value in counter_items(counter, 6) if value > 0]
    total = sum(value for _, value in items)
    if not total:
        show_empty(ax, "No data available")
        return
    if isinstance(colors, dict):
        chart_colors = [colors.get(name, GREY) for name, _ in items]
    else:
        chart_colors = [colors[index % len(colors)] for index in range(len(items))]
    ax.pie([value for _, value in items], startangle=90, colors=chart_colors,
           wedgeprops={"width": 0.38, "edgecolor": PANEL}, radius=0.82)
    ax.text(0, 0, f"{total:,}\nTOTAL", ha="center", va="center",
            color=WHITE, fontsize=10, fontweight="bold")
    labels = [f"{name}  ·  {value:,}" for name, value in items]
    ax.legend([Patch(facecolor=color) for color in chart_colors], labels,
              loc="center left", bbox_to_anchor=(0.96, 0.5), frameon=False,
              labelcolor=WHITE, fontsize=7, handlelength=0.9,
              handletextpad=0.5, borderaxespad=0.0)
    ax.set_aspect("equal")


def draw_horizontal_bars(ax, counter, title, color, value_label="Events", limit=7):
    style_axis(ax, title)
    items = counter_items(counter, limit)
    if not items:
        show_empty(ax, "No data available")
        return
    labels = [str(name) for name, _ in reversed(items)]
    values = [value for _, value in reversed(items)]
    bars = ax.barh(labels, values, color=color, height=0.58, edgecolor="none")
    maximum = max(values, default=1) or 1
    ax.set_xlim(0, maximum * 1.22)
    ax.set_xlabel(value_label, color=GREY, fontsize=8, labelpad=5)
    ax.tick_params(axis="y", labelsize=7, pad=5)
    ax.grid(axis="y", visible=False)
    for bar, value in zip(bars, values):
        ax.text(bar.get_width() + maximum * 0.025,
                bar.get_y() + bar.get_height() / 2, f"{value:,}",
                va="center", color=WHITE, fontsize=7, clip_on=True)
