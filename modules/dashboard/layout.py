"""Window, scrollable dashboard canvas, and shared interaction helpers."""

import tkinter as tk
from tkinter import ttk

from modules.dashboard.components import configure_ttk_style
from modules.dashboard.theme import BG, WHITE, GREEN, GREY


class DashboardLayout:
    """Builds the root window and a width-responsive scrollable page."""

    def __init__(self, title="CyberGuard | System & Firewall Log Analyzer"):
        self.root = tk.Tk()
        self.root.title(title)
        self.root.geometry("1440x960")
        self.root.minsize(900, 680)
        self.root.configure(bg=BG)
        configure_ttk_style(self.root)

        container = tk.Frame(self.root, bg=BG)
        container.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(container, bg=BG, highlightthickness=0,
                                yscrollincrement=24)
        scrollbar = ttk.Scrollbar(container, orient="vertical",
                                  command=self.canvas.yview,
                                  style="Cyber.Vertical.TScrollbar")
        self.canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.page = tk.Frame(self.canvas, bg=BG)
        self.window = self.canvas.create_window((0, 0), window=self.page,
                                                anchor="nw")
        self.page.bind("<Configure>", self._update_scroll_region)
        self.canvas.bind("<Configure>", self._update_page_width)
        self.canvas.bind_all("<MouseWheel>", self._page_wheel)
        self.canvas.bind_all("<Button-4>", self._page_wheel)
        self.canvas.bind_all("<Button-5>", self._page_wheel)

    def _update_scroll_region(self, _event=None):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _update_page_width(self, event):
        self.canvas.itemconfigure(self.window, width=event.width)

    @staticmethod
    def wheel_direction(event):
        if getattr(event, "num", None) == 4 or getattr(event, "delta", 0) > 0:
            return -1
        return 1

    def _page_wheel(self, event):
        self.canvas.yview_scroll(self.wheel_direction(event) * 3, "units")
        return "break"

    def scroll_inner_or_page(self, widget, event):
        """Scroll a table/text area while possible, otherwise continue page."""
        direction = self.wheel_direction(event)
        first, last = widget.yview()
        can_scroll = (direction < 0 and first > 0.001) or (
            direction > 0 and last < 0.999)
        if can_scroll:
            widget.yview_scroll(direction * 3, "units")
        else:
            self.canvas.yview_scroll(direction * 3, "units")
        return "break"

    def section_title(self, title, subtitle=None, color=GREEN):
        from modules.dashboard.components import make_section_title
        return make_section_title(self.page, title, subtitle, color)

    def run(self):
        self.root.mainloop()
