# PB-003: Large Off-Hours Download From Cloud Storage

**Triggered by:** rule-003 | **Severity:** High | **MITRE:** T1530
**Example:** maria.lopez downloaded 4.85 GB (40 files) from finance-records at 03:12 UTC to 192.0.2.55 (NL).

## 1. Triage (first 15 minutes)
- Confirm the volume, file list, bucket, source IP, and country.
- Check whether the user normally downloads from this bucket or from this country.
- Contact the user and ask whether they ran this download.
- Check for scheduled backups or migration jobs that explain it.
- No explanation means treat as suspected data theft.

## 2. Containment
- Revoke the user's sessions and disable their access keys.
- Block the source IP.
- Apply a deny policy to the affected bucket for this user.
- Preserve the logs before anything else changes.

## 3. Investigation
- Determine how the account was accessed. Look for a preceding suspicious login (see PB-001).
- Identify exactly which files were downloaded and how sensitive they are.
- Check whether data was copied elsewhere or the bucket's sharing settings changed.
- Check for the same IP touching other accounts or buckets.

## 4. Recovery
- Reset credentials and require MFA.
- Assess legal and regulatory notification duties if sensitive or personal data left.
- Tighten bucket permissions to least privilege and turn on access logging and alerts.
- Report: files affected, time window, and what was done.

## Lessons / tuning
- Add a per-user baseline for normal download volume.
- Add a rule for downloads from a country the user has never used.