# PB-001: Brute Force Followed by Login From a New Country

**Triggered by:** rule-001 | **Severity:** High | **MITRE:** T1110, T1078.004
**Example:** john.smith, 12 failed logins from 198.51.100.77 (RU), then a success. Usual country: US.

## 1. Triage (first 15 minutes)
- Confirm the alert: pull the failed and successful ConsoleLogin events for the user.
- Contact the user by phone or chat, not email, and ask: "Were you travelling or using a VPN?"
- Check whether the successful login used MFA.
- If the user confirms it was them, close as a false positive and note why.
- If the user denies it or can't be reached, treat it as a confirmed compromise.

## 2. Containment
- Disable the console login and revoke active sessions for the user.
- Force a password reset and require MFA re-enrolment.
- Block the source IP at the firewall or WAF.
- Deactivate any access keys created or used since the suspicious login.

## 3. Investigation
- List everything the account did after the successful login (CloudTrail by username).
- Look for new IAM users, access keys, or policy changes (persistence).
- Look for data access, especially large downloads.
- Check whether the same IP tried other accounts.
- Record the login time, IP, country, and user agent as evidence.

## 4. Recovery
- Restore access only after the password is reset and MFA is on.
- Remove any persistence found (rogue users, keys, roles).
- Add the IP to a blocklist and watch the account for 30 days.
- Report: what happened, how it was found, and how long the attacker had access.

## Lessons / tuning
- Consider alerting on repeated failures even when there is no success.
- Require MFA for all console users.