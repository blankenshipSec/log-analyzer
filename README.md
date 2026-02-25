# 🔍 Log Analyzer

> A CLI-based security log analyzer for detecting brute force attacks, unauthorized access attempts, and suspicious activity in Linux and Apache logs.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

Built by [blankenshipSec](https://github.com/blankenshipSec) | [Portfolio](https://jblankenship.me)

## ✨ Features

- **Brute Force Detection** — Flags IPs exceeding failed login threshold
- **Compromise Detection** — Alerts on successful logins following failed attempts
- **Invalid User Tracking** — Identifies attempts against non-existent accounts
- **Severity Scoring** — Ranks findings as Critical, High, Medium, Low, or Info
- **Multi-Format Support** — Parses Linux auth logs and Apache/Nginx access logs
- **Rich Terminal Output** — Color coded alerts with summary panel and formatted tables
- **Export Reports** — Save findings to a text file for documentation
- **Configurable Thresholds** — Adjust brute force detection sensitivity via CLI

## 📋 Requirements

- Python 3.10+
- [rich](https://github.com/Textualize/rich)

Install dependencies:
```bash
pip install -r requirements.txt
```

## 🚀 Installation
```bash
git clone git@github.com:blankenshipSec/log-analyzer.git
cd log-analyzer
python -m venv venv
source venv/Scripts/activate  # Windows
pip install -r requirements.txt
```

## 🛠️ Usage
```bash
python analyzer.py -f <logfile> [options]
```

### Arguments

| Argument | Short | Default | Description |
|----------|-------|---------|-------------|
| `--file` | `-f` | Required | Path to the log file |
| `--type` | `-t` | `linux` | Log type: `linux` or `apache` |
| `--output` | `-o` | None | Save report to a file |
| `--threshold` | None | `5` | Failed login threshold |
| `--verbose` | None | `False` | Show all findings |

### Examples
```bash
# Analyze a Linux auth log
python analyzer.py -f auth.log -t linux

# Analyze with custom threshold
python analyzer.py -f auth.log -t linux --threshold 3

# Analyze Apache access log
python analyzer.py -f access.log -t apache

# Save report to file
python analyzer.py -f auth.log -t linux -o report.txt
```

## 📊 Example Output
```
blankenshipSec Log Analyzer
For authorized use only.

File:    sample_auth.log
Type:    linux
Threshold: 5 failed attempts

Analyzing log file...

╭─────────────────── Log Analysis Summary ───────────────────╮
│ File: sample_auth.log                                       │
│ Total Alerts: 3                                             │
│ Critical: 1  High: 1  Medium: 1                             │
╰─────────────────────────────────────────────────────────────╯

                    Security Alerts
┏━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity   ┃ Title                               ┃ Detail                                   ┃
┡━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ CRITICAL   │ Brute Force Attack Detected         │ IP 192.168.1.100 made 6 failed attempts  │
│ HIGH       │ Successful Login After Failures     │ IP 192.168.1.100 logged in as 'root'     │
│ MEDIUM     │ Invalid User Login Attempts         │ IP 10.0.0.5 attempted 1 invalid logins   │
└────────────┴─────────────────────────────────────┴──────────────────────────────────────────┘

Analysis completed in 0s
```

## ⚠️ Known Limitations & Roadmap

### Current Limitations
- Limited to Linux auth.log and Apache log formats
- No support for Windows Event Logs
- No real-time log monitoring

### Planned Improvements
- [ ] Add Windows Event Log support
- [ ] Add real-time log monitoring mode
- [ ] Add IP geolocation lookup for suspicious IPs
- [ ] Add JSON export format
- [ ] Add support for additional log formats (Nginx, Syslog)
- [ ] Add IOC correlation against threat intelligence feeds

## ⚖️ Legal Disclaimer

This tool is intended for **authorized security analysis and educational purposes only**.
Always obtain proper authorization before analyzing logs from systems you do not own.
The author assumes no liability for misuse of this tool.

## 📄 License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

*Built with Python & [Rich](https://github.com/Textualize/rich) | [blankenshipSec](https://github.com/blankenshipSec)*