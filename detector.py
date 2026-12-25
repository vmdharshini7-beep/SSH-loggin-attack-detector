"""SSH Login Attack Detector: finds possible brute-force attacks in an SSH log."""

import csv
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

MAX_FAILURES = 5                  # alert at this many failed logins...
TIME_WINDOW = timedelta(minutes=10)  # ...within this much time
REPORT_FILE = "report.csv"

# Matches: Dec 25 12:10:03 server sshd[1234]: Failed password for root from 203.0.113.5 port 52144
PATTERN = re.compile(
    r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) .*sshd.*Failed password for "
    r"(?:invalid user )?(.*) from (\S+) port \d+"
)


def read_failures(log_file):
    """Return {ip: [(time, username), ...]} for every failed login."""
    failures = defaultdict(list)
    with open(log_file, encoding="utf-8", errors="replace") as file:
        for line in file:
            match = PATTERN.search(line)
            if match:
                time_text, user, ip = match.groups()
                # These logs have no year, so we add a fixed one to compare times.
                time = datetime.strptime("2024 " + time_text, "%Y %b %d %H:%M:%S")
                failures[ip].append((time, user))
    return failures


def is_attack(times):
    """True if MAX_FAILURES failed logins happened within TIME_WINDOW."""
    times = sorted(times)
    for i in range(len(times) - MAX_FAILURES + 1):
        if times[i + MAX_FAILURES - 1] - times[i] <= TIME_WINDOW:
            return True
    return False


def main():
    log_file = sys.argv[1] if len(sys.argv) > 1 else "sample_auth.log"
    try:
        failures = read_failures(log_file)
    except OSError as error:
        sys.exit(f"Could not read {log_file}: {error.strerror}")

    rows = []
    for ip, attempts in failures.items():
        status = "ATTACK" if is_attack([time for time, _ in attempts]) else "OK"
        users = ", ".join(sorted({user for _, user in attempts}))
        rows.append([ip, len(attempts), users, status])
    rows.sort(key=lambda row: row[1], reverse=True)

    print(f"Checked: {log_file}\n")
    for ip, count, users, status in rows:
        print(f"[{status}] {ip} - {count} failed logins (users: {users})")
    if not rows:
        print("No failed logins found.")

    with open(REPORT_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["IP Address", "Failed Logins", "Usernames Tried", "Status"])
        writer.writerows(rows)
    print(f"\nReport saved to {REPORT_FILE}")


if __name__ == "__main__":
    main()
