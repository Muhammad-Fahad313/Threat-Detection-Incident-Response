# PB-002: User Grants Themselves Administrator Access

**Triggered by:** rule-002 | **Severity:** Critical | **MITRE:** T1098.003
**Example:** dev.intern attached AdministratorAccess to their own account from 203.0.113.12.

## 1. Triage (first 10 minutes)
- Confirm the event: who performed it, who received the policy, and from what IP.
- Check for a change ticket or approval. Legitimate admin changes should have one.
- Ask the user's manager whether the access was requested.
- No approval means treat as a privilege escalation incident right away.

## 2. Containment
- Detach AdministratorAccess from the user immediately.
- Disable the user's console access and deactivate their access keys.
- Revoke the user's active sessions.
- Check whether the account was compromised or the user acted deliberately.

## 3. Investigation
- Review everything the user did while holding admin rights (the window between attach and detach).
- Look for new users, roles, access keys, or policy changes made with that access.
- Check for data access, disabled logging, or changed security settings.
- Work out how the user was able to attach the policy at all. That is a misconfiguration in itself.

## 4. Recovery
- Remove anything the user created while they had admin rights.
- Fix the permissions gap so lower-privileged users cannot attach policies (use permission boundaries).
- Restore the user's normal access only after review.
- Document the root cause and the fix.

## Lessons / tuning
- Restrict iam:AttachUserPolicy to a small admin group.
- Alert on any change to admin-level permissions, not only self-grants.