import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
LOG_FILE = ROOT / "logs" / "cloud_logs.jsonl"
RULES_DIR = ROOT / "rules"
ALERT_FILE = ROOT / "alerts" / "alerts.json"

# Off-hours = 00:00-05:59 and 22:00-23:59 UTC (matches rule-003)
def is_offhours(dt):
    return dt.hour < 6 or dt.hour >= 22


def load_events():
    events = []
    with open(LOG_FILE) as f:
        for line in f:
            e = json.loads(line)
            e["_t"] = datetime.strptime(e["eventTime"], "%Y-%m-%dT%H:%M:%SZ")
            events.append(e)
    events.sort(key=lambda e: e["_t"])
    return events


def load_rules():
    rules = {}
    for path in sorted(RULES_DIR.glob("*.yml")):
        with open(path) as f:
            rule = yaml.safe_load(f)
        rules[rule["id"]] = rule
    return rules


def make_alert(rule, user, time, details):
    return {
        "rule_id": rule["id"],
        "title": rule["title"],
        "severity": rule["level"],
        "mitre": [t for t in rule["tags"] if t.startswith("attack.t")],
        "user": user,
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "details": details,
    }


# ---------- rule-001: brute force then success from new country ----------
def detect_bruteforce(events, rule):
    p = rule["detection"]["params"]
    threshold = p["failure_threshold"]
    window = timedelta(minutes=p["window_minutes"])

    by_user = defaultdict(list)
    for e in events:
        by_user[e["userIdentity"]["userName"]].append(e)

    alerts = []
    for user, evs in by_user.items():
        for e in evs:
            if e["eventName"] != "ConsoleLogin" or e["outcome"] != "Success":
                continue
            t = e["_t"]
            fails = [f for f in evs
                     if f["eventName"] == "ConsoleLogin"
                     and f["outcome"] == "Failure"
                     and f["sourceIPAddress"] == e["sourceIPAddress"]
                     and t - window <= f["_t"] < t]
            if len(fails) < threshold:
                continue
            start = min(f["_t"] for f in fails)
            known = {x["geo"]["country"] for x in evs if x["_t"] < start}
            country = e["geo"]["country"]
            if country in known:
                continue
            alerts.append(make_alert(rule, user, t, {
                "failed_attempts": len(fails),
                "source_ip": e["sourceIPAddress"],
                "new_country": country,
                "usual_countries": sorted(known),
            }))
    return alerts


# ---------- rule-002: user grants themselves admin ----------
def detect_self_admin(events, rule):
    alerts = []
    for e in events:
        if e["eventName"] != "AttachUserPolicy" or e["outcome"] != "Success":
            continue
        params = e["requestParameters"]
        actor = e["userIdentity"]["userName"]
        if (params.get("policyArn", "").endswith("AdministratorAccess")
                and params.get("userName") == actor):
            alerts.append(make_alert(rule, actor, e["_t"], {
                "policy": params["policyArn"],
                "source_ip": e["sourceIPAddress"],
            }))
    return alerts


# ---------- rule-003: large off-hours download ----------
def detect_offhours_download(events, rule):
    p = rule["detection"]["params"]
    threshold = p["bytes_threshold"]
    window = timedelta(minutes=p["window_minutes"])

    by_user = defaultdict(list)
    for e in events:
        if e["eventName"] == "GetObject" and is_offhours(e["_t"]):
            by_user[e["userIdentity"]["userName"]].append(e)

    alerts = []
    for user, evs in by_user.items():
        i = 0
        while i < len(evs):
            j, total = i, 0
            while j < len(evs) and evs[j]["_t"] - evs[i]["_t"] <= window:
                total += evs[j]["bytesTransferred"]
                j += 1
            if total >= threshold:
                alerts.append(make_alert(rule, user, evs[i]["_t"], {
                    "total_gb": round(total / 1e9, 2),
                    "files_downloaded": j - i,
                    "source_ip": evs[i]["sourceIPAddress"],
                    "country": evs[i]["geo"]["country"],
                    "bucket": evs[i]["requestParameters"].get("bucketName"),
                }))
                i = j  # skip past this burst so it alerts only once
            else:
                i += 1
    return alerts


DETECTORS = {
    "rule-001": detect_bruteforce,
    "rule-002": detect_self_admin,
    "rule-003": detect_offhours_download,
}


def main():
    events = load_events()
    rules = load_rules()
    print(f"Loaded {len(events)} events and {len(rules)} rules\n")

    all_alerts = []
    for rule_id, rule in rules.items():
        found = DETECTORS[rule_id](events, rule)
        all_alerts.extend(found)
        print(f"[{rule['level'].upper():8}] {rule['title']}: {len(found)} alert(s)")
        for a in found:
            print(f"    user={a['user']}  time={a['time']}  {a['details']}")

    ALERT_FILE.parent.mkdir(exist_ok=True)
    ALERT_FILE.write_text(json.dumps(all_alerts, indent=2))
    print(f"\nSaved {len(all_alerts)} alerts to {ALERT_FILE}")


if __name__ == "__main__":
    main()