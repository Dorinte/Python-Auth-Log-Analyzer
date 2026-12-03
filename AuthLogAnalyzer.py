from pathlib import Path
from datetime import datetime
from dataclasses import dataclass
import re
import sys
from collections import Counter

filename = "auth.txt"
script_dir = Path(__file__).resolve().parent
log_path = script_dir / filename

@dataclass
class LogEntry:
    time: datetime
    host: str
    kind : str
    user: str
    ip: str
    valid_user: bool
    line_no: int

Failed = re.compile(
    r"^(?P<ts>\w{3}\s+\d+ [\d:]{8}) (?P<host>\S+) sshd\[\d+\]: "
    r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)

Accepted = re.compile(
    r"^(?P<ts>\w{3}\s+\d+ [\d:]{8}) (?P<host>\S+) sshd\[\d+\]: "
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)

##Parses text line by line and returns the log entry in dataclass form if it matches required regex patterns; otherwise it returns nothing.
def parse_line(line, line_no, year):
    for kind, pattern in (("Failed", Failed), ("Accepted", Accepted)):
        m = pattern.match(line)
        if m:
            ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
            return LogEntry(
                ts,
                m["host"],
                kind,
                m["user"],
                m["ip"],
                valid_user = not m.groupdict().get("invalid"),
                line_no = line_no
            )
    return None

##Reads log file and returns list of entries and number of lines skipped
def read_log(path, year):
    events, skipped = [], 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, start=1):
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                event = parse_line(line, line_no, year)
                if event:
                    events.append(event)
                else:
                    skipped += 1
    except FileNotFoundError:
        sys.exit(f"Error: file not found: {path}")
    return events, skipped

##Detects brute force attempts by counting failed logins from the same IP in given time frame
def bruteforce(events, threshold = 5, window = 60):
    failed = {}
    medalert = False
    for e in events:
        if e.kind == "Failed":
            failed.setdefault(e.ip, []).append(e)

    alerts = []
    for ip, attempts in failed.items():
        attempts.sort(key=lambda e: e.time)
        left = 0
        flagged = set()
        peak = 0

        for right in range(len(attempts)):
            while (attempts[right].time - attempts[left].time).total_seconds() > window:
                left += 1

            count = right - left + 1
            if count >= threshold:
                flagged.update(range(left, right + 1))
                peak = max(peak, count)

        if flagged:
            burst = [attempts[i] for i in sorted(flagged)]
            medalert = True
            alerts.append({
                "ip": ip,
                "peak": peak,
                "total": len(burst),
                "first": burst[0].time,
                "last": burst[-1].time,
                "events": burst,
            })
    return alerts, medalert

def printbruteforce(alerts, threshold, window):
    if not alerts:
        print(f"No brute force detected ({threshold}+ failures within {window}s).")
        return
    for a in alerts:
        print(f"\nBrute force from {a['ip']}: {a['peak']} failures within {window}s "
              f"({a['total']} in burst, {a['first']:%H:%M:%S} to {a['last']:%H:%M:%S})")
        for e in a["events"]:
            print(f"  line {e.line_no:<5}{e.time:%Y-%m-%d %H:%M:%S} {e.user:<12}{e.valid_user}")

##Returns the top n users with the most failed login attempts
def mosttargeted(events, top_n = 5):
    failed = {}
    for e in events:
        if e.kind == "Failed":
            failed[e.user] = failed.get(e.user, 0) + 1
    return sorted(failed.items(), key=lambda x: x[1], reverse=True)[:top_n]

def topfailedips(events, top_n=2):
    return Counter(e.ip for e in events if e.kind == "Failed").most_common(top_n)

##Detects successful login after a number of failed attempts from the same IP
def flagsuccessafterfailure(events, required_failures = 3, window = 60):
    recent_fails = {}
    alerts = []
    highalert = False
    for e in sorted(events, key=lambda x: x.time):
        if e.kind == "Failed":
            recent_fails.setdefault(e.ip, []).append(e)

        elif e.kind == "Accepted":
            fails = [
                f for f in recent_fails.get(e.ip, [])
                if 0 <= (e.time - f.time).total_seconds() <= window
            ]
            if len(fails) >= required_failures:
                highalert = True
                alerts.append({
                    "ip": e.ip,
                    "user": e.user,
                    "failures": len(fails),
                    "users_tried": sorted({f.user for f in fails}),
                    "success_time": e.time,
                    "line_no": e.line_no,
                })
    return alerts, highalert

def printsuccessafterfailure(alerts, required_failures, window):
    if not alerts:
        print(f"No successful logins after {required_failures}+ failures within {window}s.")
        return

    for a in alerts:
        print(f"\n[HIGH] Login succeeded from {a['ip']} as '{a['user']}' "
              f"after {a['failures']} failures in {window}s "
              f"(line {a['line_no']}, {a['success_time']:%Y-%m-%d %H:%M:%S})")
        print(f"       Usernames tried: {', '.join(a['users_tried'])}")

##Detects successful login attempts that occur outside of normal business hours with some margin for error.
def detectoffhourlogin(events):
    off_hour_logins = []
    for e in events:
        if e.kind == "Accepted" and (e.time.hour < 6 or e.time.hour >= 20):
            off_hour_logins.append({
                "ip": e.ip,
                "user": e.user,
                "time": e.time,
                "line_no": e.line_no
            })
    return off_hour_logins

def printoffhourlogin(alerts):
    if not alerts:
        print("No off-hour logins detected.")
    else:
        print("\nOff-hour logins detected:")
        for a in alerts:
            print(f"  line {a['line_no']:<5}{a['time']:%Y-%m-%d %H:%M:%S} "
                  f"{a['user']:<12} from {a['ip']}")

BF_THRESHOLD, BF_WINDOW = 5, 60
SAF_FAILS, SAF_WINDOW = 3, 6000

def main_screen(events, skipped, filename, bf_alerts, saf_alerts, oh_alerts):
    print(f"\nSSH Log Analysis: {filename}")
    print(f"Parsed {len(events)} events ({skipped} skipped) | "
          f"Accepted: {sum(1 for e in events if e.kind == 'Accepted')}  "
          f"Failed: {sum(1 for e in events if e.kind == 'Failed')}\n")

    print("ALERTS")
    if saf_alerts:
        first = saf_alerts[0]
        print(f"[HIGH] Success after failures: {first['ip']} -> user {first['user']} "
              f"(line {first['line_no']})")
        if len(saf_alerts) > 1:
            print(f"       {len(saf_alerts) - 1} more alert(s) detected.")
    else:
        print(f"[OK]   No successful logins after {SAF_FAILS}+ failures within {SAF_WINDOW}s.")

    if bf_alerts:
        top = bf_alerts[0]
        print(f"[MED]  Brute force: {top['ip']} ({top['peak']} failures within {BF_WINDOW}s)")
        if len(bf_alerts) > 1:
            print(f"       {len(bf_alerts) - 1} more brute force source(s) detected.")
    else:
        print(f"[OK]   No brute force detected ({BF_THRESHOLD}+ failures within {BF_WINDOW}s).")

    if oh_alerts:
        first_oh = oh_alerts[0]
        print(f"[LOW]  Off-hour login: {first_oh['user']} from {first_oh['ip']} "
              f"at {first_oh['time']:%H:%M:%S} (line {first_oh['line_no']})")
        if len(oh_alerts) > 1:
            print(f"       {len(oh_alerts) - 1} more off-hour login(s) detected.")
    else:
        print("[OK]   No off-hour logins detected.")

    print("\nMost targeted users:")
    for user, count in mosttargeted(events, top_n=2):
        print(f"  {user:<16}{count} failed attempts")

    print("\nTop failed IPs:")
    for ip, count in topfailedips(events, top_n=2):
        print(f"  {ip:<16}{count} failed attempts")


def run_menu(events, skipped, filename):
    bf_alerts, _ = bruteforce(events, threshold=BF_THRESHOLD, window=BF_WINDOW)
    saf_alerts, _ = flagsuccessafterfailure(events, required_failures=SAF_FAILS, window=SAF_WINDOW)
    oh_alerts = detectoffhourlogin(events)
    bf_alerts.sort(key=lambda a: a["peak"], reverse=True)
    saf_alerts.sort(key=lambda a: a["failures"], reverse=True)
    oh_alerts.sort(key=lambda a: a["time"])

    while True:
        main_screen(events, skipped, filename, bf_alerts, saf_alerts, oh_alerts)

        options = {}
        print("\nOPTIONS")
        if saf_alerts:
            options["1"] = ("View success-after-failure details",
                            lambda: printsuccessafterfailure(saf_alerts, SAF_FAILS, SAF_WINDOW))
        if bf_alerts:
            options["2"] = ("View brute-force details",
                            lambda: printbruteforce(bf_alerts, BF_WINDOW, BF_THRESHOLD))
        if oh_alerts:
            options["3"] = ("View off-hour login details",
                            lambda: printoffhourlogin(oh_alerts))

        for key, (label, _) in options.items():
            print(f"  [{key}] {label}")
        print("  [q] Quit")

        choice = input("\nSelect an option: ").strip().lower()
        if choice == "q":
            print("Exiting.")
            break
        elif choice in options:
            options[choice][1]()
            input("\nPress Enter to return to the menu...")
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    events, skipped = read_log(log_path, year=2026)
    run_menu(events, skipped, filename)
