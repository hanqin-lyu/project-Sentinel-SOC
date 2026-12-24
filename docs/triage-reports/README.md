# Triage reports

## Worked example

[SSH alert triage and handover, Defender Case 10](R2-case-10.md): why I would escalate after an automatic IP block. It is a retrospective review of an authorised lab exercise, based on captured evidence.

## Reusable templates

Both templates are drafts with placeholders, in a fixed format: Summary, Actions Taken, Findings, Decisions, References. The download attempt and the analyst-run session termination in TR-002 belong to its planned scenario. They are not findings from Case 10.

| Template | Planned scenario |
|---|---|
| [TR-001](TR-001-incident-a-bruteforce-low-risk.md) | Incident A (P3): sustained brute force, no login, no block, daily review, closed by the analyst |
| [TR-002](TR-002-incident-b-high-severity-compromise.md) | Incident B (P1): successful compromise, `wget` download attempt, automatic block, analyst-run session termination |

Conventions: timestamps in UTC with AEDT alongside; IPs and URLs defanged (`203[.]0[.]113[.]10`, `hxxp://`); every finding tied to a query or a redacted screenshot in `docs/evidence/`; findings separate evidence from inference and state confidence.

Replace every bracketed placeholder with real data before using a template as a report.
