import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import detect

events = detect.load_events()
rules = detect.load_rules()


def run(rule_id):
    return detect.DETECTORS[rule_id](events, rules[rule_id])


def test_bruteforce_caught():
    alerts = run("rule-001")
    assert len(alerts) == 1
    assert alerts[0]["user"] == "john.smith"
    assert alerts[0]["details"]["new_country"] == "RU"


def test_self_admin_caught():
    alerts = run("rule-002")
    assert len(alerts) == 1
    assert alerts[0]["user"] == "dev.intern"


def test_exfiltration_caught():
    alerts = run("rule-003")
    assert len(alerts) == 1
    assert alerts[0]["user"] == "maria.lopez"


def test_no_false_alarms_on_decoys():
    all_alerts = [a for r in rules for a in run(r)]
    users = {a["user"] for a in all_alerts}
    assert "sara.admin" not in users      # harmless ReadOnly grant
    assert "data.analyst" not in users    # 900 MB download at 2:30 p.m.
    assert len(all_alerts) == 3           # nothing extra