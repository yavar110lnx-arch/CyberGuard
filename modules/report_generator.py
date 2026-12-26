import csv
import os
from datetime import datetime


def generate_report(system, firewall, system_logs, firewall_events, output_dir="reports"):
    """Write a readable local summary and CSV exports. Returns created paths."""
    os.makedirs(output_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    summary_path = os.path.join(output_dir, f"cyberguard_report_{stamp}.txt")
    events_path = os.path.join(output_dir, f"firewall_events_{stamp}.csv")
    logs_path = os.path.join(output_dir, f"system_logs_{stamp}.csv")

    severity = system.get("severity_counts", {})
    with open(summary_path, "w", encoding="utf-8") as report:
        report.write("CYBERGUARD - SYSTEM & FIREWALL LOG ANALYSIS\n")
        report.write("=" * 58 + "\n")
        report.write(f"Generated: {datetime.now().astimezone().isoformat(timespec='seconds')}\n\n")
        report.write("SYSTEM LOG SUMMARY\n")
        report.write("-" * 58 + "\n")
        report.write(f"Total lines: {system.get('total_lines', 0)}\n")
        report.write(f"Critical (keyword-classified): {severity.get('Critical', system.get('critical', 0))}\n")
        report.write(f"Errors (keyword-classified): {severity.get('Error', system.get('errors', 0))}\n")
        report.write(f"Warnings (keyword-classified): {severity.get('Warning', system.get('warnings', 0))}\n")
        report.write(f"Informational: {severity.get('Info', system.get('info', 0))}\n")
        report.write(f"Login-failure matches: {system.get('failed_logins', 0)}\n\n")

        report.write("FIREWALL SUMMARY\n")
        report.write("-" * 58 + "\n")
        report.write(f"Blocked events parsed: {firewall.get('total_blocks', 0)}\n")
        report.write(f"Unique source IPs: {len(firewall.get('source_ips', {}))}\n")
        report.write(f"Unique destination ports: {len(firewall.get('destination_ports', {}))}\n\n")

        report.write("TOP BLOCKED SOURCE IPs\n")
        for ip, count in firewall.get("source_ips", {}).most_common(10):
            report.write(f"  {ip}: {count}\n")
        report.write("\nTOP DESTINATION PORTS\n")
        for port, count in firewall.get("destination_ports", {}).most_common(10):
            report.write(f"  {port}: {count}\n")

        report.write("\nINTERPRETATION NOTES\n")
        report.write("- Severity labels are based on keyword matching, not journal priority fields.\n")
        report.write("- A blocked packet or frequently seen source IP does not by itself prove malicious activity.\n")
        report.write("- Review the original log lines and surrounding system context before drawing conclusions.\n")

    firewall_fields = [
        "timestamp", "action", "source_ip", "destination_ip", "protocol",
        "source_port", "destination_port", "interface_in", "interface_out", "packet_length"
    ]
    with open(events_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=firewall_fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(firewall_events)

    with open(logs_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(["severity", "message"])
        from modules.system_analyzer import classify_log_line
        for line in system_logs:
            writer.writerow([classify_log_line(line), line.rstrip("\n")])

    return summary_path, events_path, logs_path
