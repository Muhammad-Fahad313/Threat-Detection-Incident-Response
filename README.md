# Threat Detection and Incident Response Lab

A small detection engine that reads cloud-style logs (modelled on AWS CloudTrail), applies Sigma-style rules, and raises alerts. Each alert maps to a MITRE ATT&CK technique and has a response playbook.

This is a local, cloud-log version of a detection lab. It runs on a laptop with no cloud account, using synthetic data.

## Goal

Show the full detection lifecycle on a small scale: generate logs, write detection rules, catch attacks, tune out false alarms, and document how to respond.

## What it detects

| Rule | Scenario | Severity | MITRE ATT&CK | Playbook |
|---|---|---|---|---|
| rule-001 | Many failed sign-ins, then a success from a new country | High | T1110, T1078.004 | [PB-001](playbooks/PB-001-bruteforce-new-country.md) |
| rule-002 | User grants themselves AdministratorAccess | Critical | T1098.003 | [PB-002](playbooks/PB-002-self-granted-admin