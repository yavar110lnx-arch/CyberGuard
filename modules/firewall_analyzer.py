from collections import Counter, defaultdict
from datetime import datetime


def _extract_timestamp(parts):
    """Read UFW timestamps with or without a weekday prefix."""
    if len(parts) >= 4 and parts[0] in {
        "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"
    }:
        return " ".join(parts[1:4])
    if len(parts) >= 3:
        return " ".join(parts[:3])
    return ""


def _parse_event_time(value):
    """Convert a UFW timestamp such as 'Dec 26 19:31:32' for sorting."""
    if not value:
        return None
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def parse_firewall_logs(logs):
    """Parse UFW BLOCK records into dictionaries of packet details."""
    events = []

    for line in logs:
        if "[UFW BLOCK]" not in line:
            continue

        fields = {}
        for item in line.split():
            if "=" in item:
                key, value = item.split("=", 1)
                fields[key] = value

        parts = line.split()
        timestamp = _extract_timestamp(parts)

        events.append({
            "timestamp": timestamp,
            "action": "BLOCK",
            "interface_in": fields.get("IN", ""),
            "interface_out": fields.get("OUT", ""),
            "source_ip": fields.get("SRC", ""),
            "destination_ip": fields.get("DST", ""),
            "protocol": fields.get("PROTO", "UNKNOWN").upper(),
            "source_port": fields.get("SPT", ""),
            "destination_port": fields.get("DPT", ""),
            "packet_length": fields.get("LEN", ""),
        })

    return events


def analyze_firewall_logs(logs):
    """Summarize blocked UFW events and source-IP activity."""
    events = parse_firewall_logs(logs)

    source_ips = Counter()
    destination_ips = Counter()
    protocols = Counter()
    destination_ports = Counter()
    interfaces = Counter()
    protocol_port_pairs = Counter()
    activity_by_hour = Counter()
    activity_by_minute = Counter()
    source_details = defaultdict(lambda: {
        "count": 0,
        "first_seen": "",
        "last_seen": "",
        "protocols": Counter(),
        "destination_ports": Counter(),
        "_first_dt": None,
        "_last_dt": None,
    })

    for event in events:
        source = event["source_ip"]
        destination = event["destination_ip"]
        protocol = event["protocol"]
        destination_port = event["destination_port"]
        interface = event["interface_in"]
        timestamp = event["timestamp"]
        event_dt = _parse_event_time(timestamp)
        if event_dt:
            activity_by_hour[event_dt.strftime("%b %d %H:00")] += 1
            activity_by_minute[event_dt.strftime("%b %d %H:%M")] += 1

        if source:
            source_ips[source] += 1
            detail = source_details[source]
            detail["count"] += 1
            if protocol:
                detail["protocols"][protocol] += 1
            if destination_port:
                detail["destination_ports"][destination_port] += 1
            if event_dt:
                if detail["_first_dt"] is None or event_dt < detail["_first_dt"]:
                    detail["_first_dt"] = event_dt
                    detail["first_seen"] = timestamp
                if detail["_last_dt"] is None or event_dt > detail["_last_dt"]:
                    detail["_last_dt"] = event_dt
                    detail["last_seen"] = timestamp
            elif not detail["first_seen"]:
                detail["first_seen"] = timestamp
                detail["last_seen"] = timestamp

        if destination:
            destination_ips[destination] += 1
        if protocol:
            protocols[protocol] += 1
        if destination_port:
            destination_ports[destination_port] += 1
        if interface:
            interfaces[interface] += 1
        if protocol and destination_port:
            protocol_port_pairs[f"{protocol} / {destination_port}"] += 1

    # Remove private sorting fields and convert nested Counters to plain dicts.
    source_activity = []
    for ip, detail in source_details.items():
        source_activity.append({
            "source_ip": ip,
            "count": detail["count"],
            "first_seen": detail["first_seen"] or "Unknown",
            "last_seen": detail["last_seen"] or "Unknown",
            "protocols": dict(detail["protocols"]),
            "destination_ports": dict(detail["destination_ports"]),
        })

    source_activity.sort(key=lambda item: item["count"], reverse=True)

    # These are activity indicators for review, not attack verdicts.
    repeated_sources = [item for item in source_activity if item["count"] >= 2]
    busy_minutes = [
        {"minute": minute, "count": count}
        for minute, count in activity_by_minute.most_common()
        if count >= 5
    ]

    return {
        "total_blocks": len(events),
        "events": events,
        "source_ips": source_ips,
        "destination_ips": destination_ips,
        "protocols": protocols,
        "destination_ports": destination_ports,
        "interfaces": interfaces,
        "protocol_port_pairs": protocol_port_pairs,
        "source_activity": source_activity,
        "activity_by_hour": activity_by_hour,
        "activity_by_minute": activity_by_minute,
        "repeated_sources": repeated_sources,
        "busy_minutes": busy_minutes,
    }
