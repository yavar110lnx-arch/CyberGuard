# CyberGuard

CyberGuard is a local **System and Firewall Log Analyzer** for Linux. It reads saved system journal and UFW firewall logs, summarizes their contents, and presents the results in a modular Tkinter dashboard.

## Features

- System log counts with keyword-based Critical, Error, Warning, and Informational categories.
- Failed-login message counting.
- Firewall blocked-event summaries by source IP, destination IP, protocol, destination port, and interface.
- Source activity table and event-level firewall details.
- Event timeline, system severity, and firewall activity charts.
- Lightweight review indicators for repeated source IPs and busy minutes.
- Local text and CSV report export.
- Resizable, scrollable panels and improved chart spacing to keep labels and legends readable.

**Important:** Severity labels are based on text matching, not the original systemd journal priority field. Repeated IPs or blocked packets do not prove malicious activity. Review original log lines and surrounding context.

## Requirements

- Python 3.9 or later
- Tkinter (on Arch Linux: `sudo pacman -S tk` if it is missing)
- Matplotlib

Install Python dependencies with:

```bash
python -m pip install -r requirements.txt
```

## Collect logs on Arch Linux

From the CyberGuard project folder:

```bash
mkdir -p data reports
journalctl -b -o short-iso > data/system.log
sudo journalctl -k -b | grep -F '[UFW' > data/firewall.log
```

If the firewall log command returns no lines, there may simply be no UFW block messages in the current boot. CyberGuard can still analyze the system log.

## Run

```bash
python main.py
```

Run from any working directory; input and output paths are resolved relative to the project folder. Use **GENERATE REPORT FILES** in the dashboard to save a report summary and CSV exports under `reports/`.

## Project layout

```text
CyberGuard/
├── main.py                         # Small application entry point
├── config.py                       # Reserved configuration placeholder
├── modules/
│   ├── log_reader.py
│   ├── system_analyzer.py
│   ├── firewall_analyzer.py
│   ├── report_generator.py
│   ├── intrusion_detector.py       # Reserved module placeholder
│   └── dashboard/
│       ├── app.py                  # App coordinator
│       ├── data.py                 # Log loading and timeline preparation
│       ├── layout.py               # Main window and scrolling
│       ├── components.py           # Reusable cards, panels, and chart helpers
│       ├── overview.py             # Header, metrics, and event timeline
│       ├── firewall.py             # Firewall charts and event tables
│       ├── activity.py             # Firewall activity and review notes
│       ├── system.py               # System charts and critical messages
│       ├── reports.py              # Export controls and footer
│       └── theme.py                # Shared colors and typography
├── data/
└── reports/
```

Existing empty placeholders and `.gitkeep` files are intentionally retained. Log files and generated CSVs may contain private IP addresses, usernames, hostnames, and device details. Keep them local and do not commit them to a public repository.
