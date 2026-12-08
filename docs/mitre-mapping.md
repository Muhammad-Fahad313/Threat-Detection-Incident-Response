# MITRE ATT&CK Mapping

| Rule | Detects | Tactic | Technique | Severity |
|---|---|---|---|---|
| rule-001 | Many failed sign-ins, then success from a new country | Credential Access | T1110 Brute Force; T1078.004 Valid Accounts: Cloud Accounts | High |
| rule-002 | User grants themselves AdministratorAccess | Privilege Escalation | T1098.003 Account Manipulation: Additional Cloud Roles | Critical |
| rule-003 | Large off-hours download from cloud storage | Collection | T1530 Data from Cloud Storage | High |

# Known Gaps (what these rules miss)

## rule-001: brute force
- Password spraying: a few attempts per account across many accounts stays under the per-user threshold.
- Slow attacks that spread failures over more than 10 minutes.
- Attackers who sign in from a country the user already uses, such as through a local VPN.
- Stolen credentials used with no failed attempts at all.

## rule-002: self-granted admin
- Only checks AttachUserPolicy. It misses PutUserPolicy, AddUserToGroup (admin group), CreateAccessKey for another user, and role assumption.
- A compromised admin account granting rights to an attacker-controlled account looks like normal admin work.
- Custom policies that allow everything but are not named AdministratorAccess.

## rule-003: large off-hours download
- Daytime exfiltration blends in with normal work hours.
- Slow downloads that stay under 1 GB per hour.
- Off-hours uses fixed UTC hours, not each user's own time zone.
- Copying data to another bucket or account instead of downloading it.

## General
- All data is synthetic, so real-world noise and false-positive rates are unknown.
- Each rule works alone. Nothing links the three alerts into one incident.
- Detection logic lives in Python, so it is not portable to a real Sigma backend.