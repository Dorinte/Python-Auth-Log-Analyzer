# Python Auth Log Analyzer

A simple Python command-line tool that parses auth. logs and flags suspicious login activity: brute-force attempts, successful logins after repeated failures, most targeted usernames, top failed IPs and off-hours access. It prints a ranked summary, with a menu giving concise information about the threats and ability to dive deeper into threat information.

![Main screen](Images/MainScreen.png)

## What it can detect:

| Alert | Severity | Logic |
|---|---|---|
| Success after failures | HIGH | A successful login from an IP that had 3+ failed attempts in the last 60 seconds |
| Brute force | MED | 5+ failed logins from one IP within a 60-second time frame |
| Off-hours login | LOW | A successful login before 06:00 or after 20:00 |

The summary screen also provides a list of the most targeted usernames and the top IPs which have failed to login.

## How it works: 

1. Reads the log line by line and parses `Failed password` and `Accepted` events from `sshd` entries (gathers timestamp, host, user, source IP, and whether the username was valid).
2. Skips lines that aren't login events and reports how many were skipped.
3. Runs each detection once and shows a summary screen.
4. A menu lets you view the full details for each alert type.

5. ## Usage: 

Requires Python 3.9+ and no external packages.

```
python auth_log_analyzer.py
```

The log file name is set at the top of the script (`filename = "auth.txt"`) and is read from the same folder as the script. Detection settings are constants near the middle of the file:

```python
BF_THRESHOLD, BF_WINDOW = 5, 60     # brute force: failures, seconds
SAF_FAILS, SAF_WINDOW = 3, 60       # success after failure: failures, seconds
```

## Limitations: 

- Handles only classic syslog formatted SSH lines. Others such as journalctl outputs or ISO timestamps aren't supported properly.
- Syslog timestamps don't include the year, so the year is hard-coded at 2026 (when I wrote the script).
- The brute force detection would fail to catch an attempt that spanned over a long period of time. Something like a total IP failure counter might remediate this.
- The off-hour detection is subjective to timezone.\
- Some activity such as 'Invalid user' or 'Connection closed' lines are ignored so some activity isn't accounted for.

## Possible improvements: 
- Ability to choose file path, thresholds, and time-frame dynamically through command-line instead of having them hard-coded.
- CSV or JSON exporting.
- Flagging correlation events with IPs that appear in multiple alert types.
- Support for '/var/log/secure' and 'journalctl' formats.

## Sample data:

Sample data (auth.log) came from a public Github repository at 'https://github.com/elastic/examples/blob/master/Machine%20Learning/Security%20Analytics%20Recipes/suspicious_login_activity/data/auth.log'.
