# SSH Login Attack Detector

A simple Python tool that reads SSH logs and detects possible brute-force login attacks.

## Problem Statement

Servers that use SSH for remote login are often targeted by brute-force attacks, where attackers try many passwords to gain access. Checking thousands of log lines by hand is slow, and attacks can be missed. This tool reads the log, counts failed logins from each IP address, and flags possible attacks.

## How It Works

1. Reads the SSH log file
2. Finds every "Failed password" line and takes out the time, username and IP
3. Marks an IP as `ATTACK` if it has 5 or more failed logins within 10 minutes
4. Saves the results to `report.csv`

## How to Run

You need Python 3. There is nothing else to install.

```
python detector.py
```

To check a different log file:

```
python detector.py path/to/auth.log
```

## Limitations

- It detects attacks but does not block them
- A real user who forgets their password may be flagged
- Slow attacks, or attacks spread across many IPs, may be missed
- It reads the classic log time format (`Dec 25 12:10:03`) only

## Note

The log in this project is made-up sample data. Do not upload real server logs to a public repository.
