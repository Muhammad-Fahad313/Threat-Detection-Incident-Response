import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(42)  # same data every run, so results are repeatable

ROOT = Path(__file__).resolve().parent.parent
LOG_FILE = ROOT / "logs" / "cloud_logs.jsonl"
TRUTH_FILE = ROOT / "logs" / "ground_truth.json"

START = datetime(2026, 12, 1, tzinfo=timezone.utc)
DAYS = 7

# Fake users. IPs come from reserved documentation ranges, so none are real.
USERS = {
    "john.smith":   {"country": "US", "ip": "203.0.113.10"},
    "maria.lopez":  {"country": "US", "ip": "203.0.113.11"},
    "dev.intern":   {"country": "US", "ip": "203.0.113.12"},
    "data.analyst": {"country": "US", "ip": "203.0.113.13"},
    "sara.admin":   {"country": "US", "ip": "203.0.113.14"},
    "new.hire":     {"country": "US", "ip": "203.0.113.15"},
}


def make_event(time, user, name, source, ip, country,
               outcome="Success", params=None, bytes_out=0):
    return {
        "eventTime": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": name,
        "userIdentity": {"userName": user},
        "sourceIPAddress": ip,
        "geo": {"country": country},
        "outcome": outcome,
        "requestParameters": params or {},
        "bytesTransferred": bytes_out,
    }


def normal_activity():
    events = []
    for day in range(DAYS):
        for user, info in USERS.items():
            for _ in range(random.randint(5, 12)):
                t = START + timedelta(days=day, hours=random.randint(8, 17),
                                      minutes=random.randint(0, 59),
                                      seconds=random.randint(0, 59))
                choice = random.choice(
                    ["login", "get", "get", "list", "describe", "put"])
                ip, cc = info["ip"], info["country"]
                if choice == "login":
                    outcome = "Failure" if random.random() < 0.05 else "Success"
                    events.append(make_event(t, user, "ConsoleLogin",
                                  "signin.amazonaws.com", ip, cc, outcome))
                elif choice == "get":
                    events.append(make_event(t, user, "GetObject", "s3.amazonaws.com",
                                  ip, cc, params={"bucketName": "team-docs"},
                                  bytes_out=random.randint(1_000, 5_000_000)))
                elif choice == "put":
                    events.append(make_event(t, user, "PutObject", "s3.amazonaws.com",
                                  ip, cc, params={"bucketName": "team-docs"},
                                  bytes_out=random.randint(1_000, 2_000_000)))
                elif choice == "list":
                    events.append(make_event(t, user, "ListBuckets",
                                  "s3.amazonaws.com", ip, cc))
                else:
                    events.append(make_event(t, user, "DescribeInstances",
                                  "ec2.amazonaws.com", ip, cc))
    return events


def benign_lookalikes():
    """Harmless events that resemble attacks. They test for false alarms."""
    events = []
    # An admin legitimately gives ANOTHER user read-only access
    t = START + timedelta(days=2, hours=10, minutes=15)
    events.append(make_event(
        t, "sara.admin", "AttachUserPolicy", "iam.amazonaws.com",
        USERS["sara.admin"]["ip"], "US",
        params={"userName": "new.hire",
                "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}))
    # An analyst legitimately downloads a big file during work hours
    t = START + timedelta(days=3, hours=14, minutes=30)
    events.append(make_event(
        t, "data.analyst", "GetObject", "s3.amazonaws.com",
        USERS["data.analyst"]["ip"], "US",
        params={"bucketName": "team-docs", "key": "reports/quarterly.zip"},
        bytes_out=900_000_000))
    return events


def attack_1_bruteforce():
    """Many failed sign-ins, then a success from a new country."""
    events = []
    t = START + timedelta(days=1, hours=22, minutes=40)
    ip, cc = "198.51.100.77", "RU"
    for _ in range(12):
        t += timedelta(seconds=random.randint(15, 30))
        events.append(make_event(t, "john.smith", "ConsoleLogin",
                      "signin.amazonaws.com", ip, cc, "Failure"))
    t += timedelta(seconds=20)
    events.append(make_event(t, "john.smith", "ConsoleLogin",
                  "signin.amazonaws.com", ip, cc, "Success"))
    return events


def attack_2_privilege_escalation():
    """A user grants themselves admin rights."""
    t = START + timedelta(days=3, hours=11, minutes=5)
    user = "dev.intern"
    return [make_event(
        t, user, "AttachUserPolicy", "iam.amazonaws.com",
        USERS[user]["ip"], "US",
        params={"userName": user,
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})]


def attack_3_exfiltration():
    """Large, unusual download from storage at 3 a.m."""
    events = []
    t = START + timedelta(days=4, hours=3, minutes=12)
    for i in range(40):
        t += timedelta(seconds=random.randint(20, 45))
        events.append(make_event(
            t, "maria.lopez", "GetObject", "s3.amazonaws.com",
            "192.0.2.55", "NL",
            params={"bucketName": "finance-records",
                    "key": f"export/part-{i:02d}.csv"},
            bytes_out=random.randint(100_000_000, 150_000_000)))
    return events


def main():
    events = (normal_activity() + benign_lookalikes() + attack_1_bruteforce()
              + attack_2_privilege_escalation() + attack_3_exfiltration())
    events.sort(key=lambda e: e["eventTime"])

    LOG_FILE.parent.mkdir(exist_ok=True)
    with open(LOG_FILE, "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")

    truth = {
        "attack_1_bruteforce": "john.smith, day 2 around 22:40 UTC, from RU",
        "attack_2_privilege_escalation": "dev.intern, day 4 around 11:05 UTC",
        "attack_3_exfiltration": "maria.lopez, day 5 around 03:12 UTC, to NL",
        "benign_lookalikes": ["sara.admin ReadOnly grant", "data.analyst 900MB download"],
    }
    TRUTH_FILE.write_text(json.dumps(truth, indent=2))
    print(f"Wrote {len(events)} events to {LOG_FILE}")


if __name__ == "__main__":
    main()