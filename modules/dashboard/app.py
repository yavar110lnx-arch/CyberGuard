"""Coordinate data loading, dashboard sections, chart exports, and startup."""

from pathlib import Path

from modules.dashboard.data import load_dashboard_data
from modules.dashboard.layout import DashboardLayout
from modules.dashboard import activity, firewall, overview, reports, system
from modules.dashboard.theme import PANEL


class DashboardApp(DashboardLayout):
    """Top-level application object passed to each focused UI section."""

    def __init__(self, project_dir=None):
        default_root = Path(__file__).resolve().parents[2]
        self.project_dir = Path(project_dir or default_root).resolve()
        self.data = load_dashboard_data(self.project_dir)
        super().__init__()
        self.chart_figures = {}
        overview.build(self)
        firewall.build(self)
        activity.build(self)
        system.build(self)
        reports.build(self)
        self._save_charts()
        self._print_summary()

    def _save_charts(self):
        output_dir = self.project_dir / "reports"
        output_dir.mkdir(parents=True, exist_ok=True)
        for key, figure in self.chart_figures.items():
            figure.savefig(output_dir / f"cyberguard_{key}.png", dpi=150,
                           facecolor=PANEL, bbox_inches="tight")

    def _print_summary(self):
        data = self.data
        print("\n========== CYBERGUARD ==========")
        print(f"System log lines: {data.system.get('total_lines', 0):,}")
        print(f"Firewall blocks: {data.firewall.get('total_blocks', 0):,}")
        print(f"Unique source IPs: {len(data.source_ips):,}")
        print(f"Unique destination IPs: {len(data.destination_ips):,}")
        print(f"Unique destination ports: {len(data.destination_ports):,}")
        print(f"Critical messages: {len(data.critical_logs):,}")
        print("Dashboard ready. Reports and chart previews are saved locally.")
