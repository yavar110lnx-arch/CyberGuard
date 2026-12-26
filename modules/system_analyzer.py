from collections import Counter


CRITICAL_MARKERS = (
    "critical", "emergency", "emerg:", "alert:", "kernel panic",
    "out of memory", "oom-killer", "segfault", "general protection fault"
)
ERROR_MARKERS = (
    " error", "error:", "failed", "failure", "unable to", "cannot",
    "i/o error", "read-only file system"
)
WARNING_MARKERS = (
    "warning", "warn:", "authentication failure", "failed password",
    "invalid user", "permission denied", "timed out", "timeout"
)


def classify_log_line(line):
    """Assign one practical severity label to a log line.

    This is keyword-based classification, not the original journal priority.
    A match is a review hint, not proof of an attack or system failure.
    """
    text = str(line).lower()

    if any(marker in text for marker in CRITICAL_MARKERS):
        return "Critical"
    if any(marker in text for marker in WARNING_MARKERS):
        return "Warning"
    if any(marker in text for marker in ERROR_MARKERS):
        return "Error"
    return "Info"


def analyze_system_logs(logs):
    severity_counts = Counter(classify_log_line(line) for line in logs)
    failed_logins = sum(
        1 for line in logs
        if any(marker in line.lower() for marker in (
            "failed password", "authentication failure", "invalid user"
        ))
    )

    return {
        "total_lines": len(logs),
        "critical": severity_counts["Critical"],
        "errors": severity_counts["Error"],
        "warnings": severity_counts["Warning"],
        "info": severity_counts["Info"],
        "failed_logins": failed_logins,
        "severity_counts": dict(severity_counts),
    }


def get_log_distribution(logs):
    """Return exclusive severity categories for the system-log donut chart."""
    counts = Counter(classify_log_line(line) for line in logs)
    return {
        "Critical": counts["Critical"],
        "Errors": counts["Error"],
        "Warnings": counts["Warning"],
        "Informational": counts["Info"],
    }


def get_critical_logs(logs):
    return [line.strip() for line in logs if classify_log_line(line) == "Critical"]


def get_severity_events(logs):
    return [
        {"severity": classify_log_line(line), "message": line.strip()}
        for line in logs
    ]


def get_common_messages(logs, severity=None, limit=10):
    selected = []
    for line in logs:
        if severity and classify_log_line(line) != severity:
            continue
        # Keep the original message content; remove only surrounding whitespace.
        selected.append(line.strip())
    return Counter(selected).most_common(limit)
