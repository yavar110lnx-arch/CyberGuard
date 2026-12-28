"""Load CyberGuard log data and prepare values used by dashboard sections."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from modules.firewall_analyzer import analyze_firewall_logs
from modules.log_reader import read_logs
from modules.system_analyzer import (
    analyze_system_logs,
    classify_log_line,
    get_critical_logs,
    get_log_distribution,
)


@dataclass
class DashboardData:
    """All source logs and computed summaries for a single dashboard run."""

    project_dir: Path
    system_logs: list
    firewall_logs: list
    system: dict
    firewall: dict
    distribution: dict
    critical_logs: list
    timeline_times: list
    timeline_data: dict
    timeline_unit: str

    @property
    def source_ips(self):
        return self.firewall.get("source_ips", {})

    @property
    def destination_ips(self):
        return self.firewall.get("destination_ips", {})

    @property
    def destination_ports(self):
        return self.firewall.get("destination_ports", {})

    @property
    def firewall_events(self):
        return self.firewall.get("events", [])


def parse_log_timestamp(value, fallback_year=None):
    """Parse ISO journal timestamps and traditional UFW timestamps."""
    if not value:
        return None

    parts = str(value).strip().split()
    if len(parts) >= 3:
        try:
            parsed = datetime.strptime(" ".join(parts[:3]), "%b %d %H:%M:%S")
            return parsed.replace(year=fallback_year or datetime.now().year)
        except ValueError:
            pass

    if parts:
        try:
            parsed = datetime.fromisoformat(parts[0].replace("Z", "+00:00"))
            return parsed.replace(tzinfo=None)
        except ValueError:
            pass
    return None


def build_event_timeline(system_log_lines, firewall_events):
    """Count system and firewall activity in hourly or daily buckets."""
    parsed_system_times = []
    for line in system_log_lines:
        first = line.split(maxsplit=1)
        if first:
            timestamp = parse_log_timestamp(first[0])
            if timestamp:
                parsed_system_times.append(timestamp)

    fallback_year = parsed_system_times[0].year if parsed_system_times else datetime.now().year
    raw_events = []
    for line in system_log_lines:
        timestamp = parse_log_timestamp(line, fallback_year)
        if timestamp:
            category = {
                "Critical": "Critical",
                "Error": "Errors",
                "Warning": "Warnings",
            }.get(classify_log_line(line))
            if category:
                raw_events.append((timestamp, category))

    for event in firewall_events:
        timestamp = parse_log_timestamp(event.get("timestamp", ""), fallback_year)
        if timestamp:
            raw_events.append((timestamp, "Firewall blocks"))

    categories = ("Critical", "Errors", "Warnings", "Firewall blocks")
    if not raw_events:
        return [], {category: [] for category in categories}, "hour"

    earliest = min(stamp for stamp, _ in raw_events)
    latest = max(stamp for stamp, _ in raw_events)
    daily = latest - earliest > timedelta(days=2)
    step = timedelta(days=1) if daily else timedelta(hours=1)
    bucket_start = earliest.replace(hour=0, minute=0, second=0, microsecond=0)
    if not daily:
        bucket_start = earliest.replace(minute=0, second=0, microsecond=0)
    bucket_end = latest.replace(hour=0, minute=0, second=0, microsecond=0)
    if not daily:
        bucket_end = latest.replace(minute=0, second=0, microsecond=0)

    stamps = []
    current = bucket_start
    while current <= bucket_end:
        stamps.append(current)
        current += step

    counts = {category: {stamp: 0 for stamp in stamps} for category in categories}
    for timestamp, category in raw_events:
        bucket = timestamp.replace(hour=0, minute=0, second=0, microsecond=0)
        if not daily:
            bucket = timestamp.replace(minute=0, second=0, microsecond=0)
        counts[category][bucket] += 1

    return stamps, {
        category: [counts[category][stamp] for stamp in stamps]
        for category in categories
    }, "day" if daily else "hour"


def load_dashboard_data(project_dir):
    """Read project log files and compute analyzer summaries once."""
    root = Path(project_dir).resolve()
    system_logs = read_logs(str(root / "data" / "system.log"))
    firewall_logs = read_logs(str(root / "data" / "firewall.log"))
    system = analyze_system_logs(system_logs)
    firewall = analyze_firewall_logs(firewall_logs)
    timeline = build_event_timeline(system_logs, firewall.get("events", []))
    return DashboardData(
        project_dir=root,
        system_logs=system_logs,
        firewall_logs=firewall_logs,
        system=system,
        firewall=firewall,
        distribution=get_log_distribution(system_logs),
        critical_logs=get_critical_logs(system_logs),
        timeline_times=timeline[0],
        timeline_data=timeline[1],
        timeline_unit=timeline[2],
    )
