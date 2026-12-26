# CyberGuard

CyberGuard is a local **System and Firewall Log Analyzer** for Linux. It reads saved system journal and UFW firewall logs, summarizes their contents, and creates a Tkinter dashboard.

## Features

- System log counts with keyword-based Critical, Error, Warning, and Informational categories.
- Failed-login message counting.
- Firewall blocked-event parsing and summaries by source IP, destination IP, protocol, destination port, and interface.
- Source activity table with event counts and first/last timestamps.
- Event timeline and firewall activity charts.
- Simple activity review indicators for repeated source IPs and busy minutes.
- Local text and CSV report export from the dashboard.

**Important:** Severity labels are based on text matching, not the original systemd journal priority field. Repeated IPs or blocked packets do not prove malicious activity. Review original log lines and surrounding context.

## Requirements

- Python 3
- Tkinter (on Arch Linux: `sudo pacman -S tk` if it is missing)
- Matplotlib (`sudo pacman -S python-matplotlib`)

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

## Reports

Use **GENERATE REPORT FILES** in the dashboard. The report summary and CSV exports are saved under `reports/`.

Log files and generated CSVs may contain private IP addresses, usernames, hostnames, and device details. Keep them local and do not commit them to a public repository.

## Project layout

```text
CyberGuard/
├── main.py
├── modules/
│   ├── __init__.py
│   ├── log_reader.py
│   ├── system_analyzer.py
│   ├── firewall_analyzer.py
│   └── report_generator.py
├── data/
└── reports/
```
