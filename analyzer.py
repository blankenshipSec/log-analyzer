#!/usr/bin/env python3
"""
Log Analyzer - A CLI-based log analyzer for detecting suspicious activity
and security threats in system and web server logs.
Author: Joshua Blankenship (blankenshipSec)
GitHub: https://github.com/blankenshipSec/log-analyzer
License: MIT
"""

import argparse
import re
import sys
from collections import defaultdict, Counter
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import print as rprint

# ------ Global Constants ------
console = Console()

# Severity levels
CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"
INFO     = "INFO"

# Severity colors for rich output
SEVERITY_COLORS = {
    CRITICAL: "bold red",
    HIGH:     "red",
    MEDIUM:   "yellow",
    LOW:      "cyan",
    INFO:     "white",
}

# Thresholds
BRUTE_FORCE_THRESHOLD = 5     # failed logins before flagging as brute force
SUSPICIOUS_IP_THRESHOLD = 20  # requests from one IP before flagging as suspicious

# Regex patterns for log parsing
PATTERNS = {
    "linux_failed_login": re.compile(
        r"(\w+\s+\d+\s+[\d:]+).*Failed password for (?:invalid user )?(\w+) from ([\d.]+)"
    ),
    "linux_successful_login": re.compile(
        r"(\w+\s+\d+\s+[\d:]+).*Accepted password for (\w+) from ([\d.]+)"
    ),
    "linux_invalid_user": re.compile(
        r"(\w+\s+\d+\s+[\d:]+).*Invalid user (\w+) from ([\d.]+)"
    ),
    "apache_access": re.compile(
        r'([\d.]+).*\[(.+)\] "(\w+) (.+?) HTTP.*" (\d+) (\d+|-)'
    ),
    "apache_error": re.compile(
        r'\[(.+)\] \[(\w+)\].*\[client ([\d.]+)\] (.*)'
    ),
}


# ------ Argument Parser ------
def parse_arguments():
    """Parse and return CLI arguments."""
    parser = argparse.ArgumentParser(
        prog="analyzer",
        description="A CLI-based log analyzer for detecting suspicious activity.",
        epilog="Example: python analyzer.py -f auth.log -t linux",
    )
    parser.add_argument(
        "-f", "--file",
        required=True,
        help="Path to the log file to analyze.",
    )
    parser.add_argument(
        "-t", "--type",
        choices=["linux", "apache"],
        default="linux",
        help="Log file type: linux (auth.log) or apache (access/error log) (default: linux).",
    )
    parser.add_argument(
        "-o", "--output",
        help="Save report to a file (e.g. report.txt)",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=BRUTE_FORCE_THRESHOLD,
        help=f"Failed login threshold for brute force detection (default: {BRUTE_FORCE_THRESHOLD})",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show all findings including low severity",
    )
    return parser.parse_args()


# ------ File Validator ------
def validate_file(filepath: str) -> Path:
    """Validate that the log file exists and is readable."""
    path = Path(filepath)
    if not path.exists():
        console.print(f"[red]Error: File '{filepath}' not found.[/red]")
        sys.exit(1)
    if not path.is_file():
        console.print(f"[red]Error: '{filepath}' is not a file.[/red]")
        sys.exit(1)
    if path.stat().st_size == 0:
        console.print(f"[red]Error: '{filepath}' is empty.[/red]")
        sys.exit(1)
    return path


# ------ Linux Log Parser ------
def parse_linux_log(path: Path, threshold: int) -> dict:
    """Parse Linux auth.log and return findings."""
    findings = {
        "failed_logins": defaultdict(list),
        "successful_logins": [],
        "invalid_users": defaultdict(list),
        "brute_force": [],
        "suspicious_ips": [],
    }

    with open(path, "r", errors="ignore") as f:
        for line in f:
            # Check for failed login attempts
            match = PATTERNS["linux_failed_login"].search(line)
            if match:
                timestamp, user, ip = match.groups()
                findings["failed_logins"][ip].append({
                    "timestamp": timestamp,
                    "user": user,
                    "ip": ip,
                })

            # Check for successful logins
            match = PATTERNS["linux_successful_login"].search(line)
            if match:
                timestamp, user, ip = match.groups()
                findings["successful_logins"].append({
                    "timestamp": timestamp,
                    "user": user,
                    "ip": ip,
                })

            # Check for invalid users
            match = PATTERNS["linux_invalid_user"].search(line)
            if match:
                timestamp, user, ip = match.groups()
                findings["invalid_users"][ip].append({
                    "timestamp": timestamp,
                    "user": user,
                    "ip": ip,
                })

    # Detect brute force attempts
    for ip, attempts in findings["failed_logins"].items():
        if len(attempts) >= threshold:
            findings["brute_force"].append({
                "ip": ip,
                "attempts": len(attempts),
                "users": list(set(a["user"] for a in attempts)),
            })

    return findings


# ------ Apache/Nginx Log Parser ------
def parse_apache_log(path: Path, threshold: int) -> dict:
    """Parse Apache/Nginx access and error logs and return findings."""
    findings = {
        "requests": defaultdict(int),
        "errors": defaultdict(list),
        "suspicious_ips": [],
        "top_paths": Counter(),
        "status_codes": Counter(),
    }

    with open(path, "r", errors="ignore") as f:
        for line in f:
            # Check for access log entries
            match = PATTERNS["apache_access"].search(line)
            if match:
                ip, timestamp, method, path_str, status, size = match.groups()
                findings["requests"][ip] += 1
                findings["top_paths"][path_str] += 1
                findings["status_codes"][status] += 1

            # Check for error log entries
            match = PATTERNS["apache_error"].search(line)
            if match:
                timestamp, level, ip, message = match.groups()
                findings["errors"][level].append({
                    "timestamp": timestamp,
                    "ip": ip,
                    "message": message[:150],
                })

    # Flag suspicious IPs exceeding threshold
    for ip, count in findings["requests"].items():
        if count >= SUSPICIOUS_IP_THRESHOLD:
            findings["suspicious_ips"].append({
                "ip": ip,
                "requests": count,
            })

    return findings


# ----- Severity Calculator ------
def calculate_severity(findings: dict, log_type: str) -> list[dict]:
    """Analyze findings and return scored alerts sorted by severity."""
    alerts = []

    if log_type == "linux":
        # Brute force attempts are critical
        for bf in findings.get("brute_force", []):
            alerts.append({
                "severity": CRITICAL,
                "title": "Brute Force Attack Detected",
                "detail": f"IP {bf['ip']} made {bf['attempts']} failed login attempts targeting users: {', '.join(bf['users'])}",
                "ip": bf["ip"],
            })

        # Successful logins after failures are high severity
        failed_ips = set(findings.get("failed_logins", {}).keys())
        for login in findings.get("successful_logins", []):
            if login["ip"] in failed_ips:
                alerts.append({
                    "severity": HIGH,
                    "title": "Successful Login After Failures",
                    "detail": f"IP {login['ip']} successfully logged in as '{login['user']}' after previous failures at {login['timestamp']}",
                    "ip": login["ip"],
                })

        # Invalid user attempts are medium severity
        for ip, attempts in findings.get("invalid_users", {}).items():
            alerts.append({
                "severity": MEDIUM,
                "title": "Invalid User Login Attempts",
                "detail": f"IP {ip} attempted {len(attempts)} logins with invalid usernames",
                "ip": ip,
            })

    elif log_type == "apache":
        # Suspicious IPs are high severity
        for sus in findings.get("suspicious_ips", []):
            alerts.append({
                "severity": HIGH,
                "title": "Suspicious IP Activity",
                "detail": f"IP {sus['ip']} made {sus['requests']} requests exceeding threshold of {SUSPICIOUS_IP_THRESHOLD}",
                "ip": sus["ip"],
            })

    # Sort by severity
    severity_order = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}
    return sorted(alerts, key=lambda x: severity_order[x["severity"]])


# ----- Results Display ------
def display_results(alerts: list[dict], findings: dict, log_type: str, filepath: str) -> None:
    """Display analysis results in formatted tables."""

    # Summary panel
    total_alerts = len(alerts)
    critical = sum(1 for a in alerts if a["severity"] == CRITICAL)
    high = sum(1 for a in alerts if a["severity"] == HIGH)
    medium = sum(1 for a in alerts if a["severity"] == MEDIUM)

    summary = (
        f"[bold]File:[/bold] {filepath}\n"
        f"[bold]Total Alerts:[/bold] {total_alerts}\n"
        f"[bold red]Critical:[/bold red] {critical}  "
        f"[red]High:[/red] {high}  "
        f"[yellow]Medium:[/yellow] {medium}"
    )

    console.print(Panel(summary, title="[bold cyan]Log Analysis Summary[/bold cyan]", border_style="cyan"))
    console.print()

    if not alerts:
        console.print("[green]No suspicious activity detected.[/green]")
        return

    # Alerts table
    table = Table(
        title="Security Alerts",
        show_header=True,
        header_style="bold magenta",
        border_style="cyan",
    )

    table.add_column("Severity", width=10)
    table.add_column("Title", width=35)
    table.add_column("Detail", style="white")

    for alert in alerts:
        color = SEVERITY_COLORS[alert["severity"]]
        table.add_row(
            f"[{color}]{alert['severity']}[/{color}]",
            f"[{color}]{alert['title']}[/{color}]",
            alert["detail"],
        )

    console.print(table)

    # Show additional stats for apache logs
    if log_type == "apache" and findings.get("top_paths"):
        console.print()
        paths_table = Table(
            title="Top 10 Requested Paths",
            header_style="bold magenta",
            border_style="cyan",
        )
        paths_table.add_column("Path", style="cyan")
        paths_table.add_column("Requests", style="yellow", width=10)

        for path_str, count in findings["top_paths"].most_common(10):
            paths_table.add_row(path_str[:80], str(count))

        console.print(paths_table)


# ----- Report Exporter ------
def export_report(alerts: list[dict], findings: dict, log_type: str, filepath: str, output: str) -> None:
    """Export analysis report to a text file."""
    try:
        with open(output, "w") as f:
            f.write("Log Analysis Report\n")
            f.write("=" * 50 + "\n")
            f.write(f"File Analyzed: {filepath}\n")
            f.write(f"Log Type:      {log_type}\n")
            f.write(f"Date:          {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Total Alerts:  {len(alerts)}\n")
            f.write("=" * 50 + "\n\n")

            if not alerts:
                f.write("No suspicious activity detected.\n")
            else:
                f.write("SECURITY ALERTS\n")
                f.write("-" * 50 + "\n")
                for alert in alerts:
                    f.write(f"[{alert['severity']}] {alert['title']}\n")
                    f.write(f"  {alert['detail']}\n\n")

            if log_type == "apache" and findings.get("top_paths"):
                f.write("\nTOP 10 REQUESTED PATHS\n")
                f.write("-" * 50 + "\n")
                for path_str, count in findings["top_paths"].most_common(10):
                    f.write(f"  {count:6} requests — {path_str}\n")

        console.print(f"\n[green]Report saved to [bold]{output}[/bold][/green]")

    except IOError as e:
        console.print(f"[red]Error saving report: {e}[/red]")


# ----- Main Function ------
def main() -> None:
    """Main entry point for the log analyzer."""
    console.print("[bold cyan]blankenshipSec Log Analyzer[/bold cyan]")
    console.print("[dim]For authorized use only.[/dim]\n")

    args = parse_arguments()
    path = validate_file(args.file)
    start_time = datetime.now()

    console.print(f"[white]File:[/white]    [yellow]{args.file}[/yellow]")
    console.print(f"[white]Type:[/white]    [yellow]{args.type}[/yellow]")
    console.print(f"[white]Threshold:[/white] [yellow]{args.threshold} failed attempts[/yellow]\n")

    console.print("[cyan]Analyzing log file...[/cyan]\n")

    # Parse the log file based on type
    if args.type == "linux":
        findings = parse_linux_log(path, args.threshold)
    else:
        findings = parse_apache_log(path, args.threshold)

    # Calculate severity of findings
    alerts = calculate_severity(findings, args.type)

    # Display results
    display_results(alerts, findings, args.type, args.file)

    elapsed = datetime.now() - start_time
    console.print(f"\n[dim]Analysis completed in {elapsed.seconds}s[/dim]")

    # Export if requested
    if args.output:
        export_report(alerts, findings, args.type, args.file, args.output)


if __name__ == "__main__":
    main()