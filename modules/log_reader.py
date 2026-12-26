def read_logs(file_path):
    """
    Read a log file and return its lines.
    """

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as file:
            logs = file.readlines()

        print(f"[+] Loaded {len(logs)} lines from {file_path}")
        return logs

    except FileNotFoundError:
        print(f"[-] File not found: {file_path}")
        return []

    except PermissionError:
        print(f"[-] Permission denied: {file_path}")
        return []
