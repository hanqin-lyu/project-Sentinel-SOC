# TR-002: Incident B, SSH compromise with malicious download

> **Status: DRAFT TEMPLATE.** Every `[bracketed]` value is a placeholder. Replace it with real data from the simulated incident, and attach redacted screenshots under `docs/evidence/`. Nothing in this file is a measured result. Delete this note when the report is final.

| Field | Value |
|---|---|
| Report ID | TR-002 |
| Incident | [Sentinel incident number and title] |
| Scenario | Successful brute force, `wget` download attempt, automatic IP block, analyst-run session termination |
| Rule | R2 Compromise after brute force |
| Priority / Severity / Status | P1 / [High] / [Active, or Closed if a closure was recorded] |
| Classification | [True Positive – Suspicious Activity] |
| Detected | [UTC time] · [AEDT time] |
| Contained | [UTC time] · [AEDT time] |
| Analyst | [name] |
| Report date | [date] |
| Affected asset | [honeypot host name] |
| Attacker indicators | [defanged IP, decoy account, defanged download URL, file hash if captured] |

## 1. Summary

[Two to four sentences, readable by a non-technical reader. Example structure: On [date], [host] recorded a successful SSH login for [account] from [defanged IP] after [N] failed attempts. The attacker then ran [command] to fetch a file from [defanged URL]. The playbook added a time-limited network block at [time]. The analyst ran the Contain host playbook at [time], which ended the session and locked the account. Status: [contained / pending review].]

## 2. Actions Taken

| Time (UTC) | Action | Performed by | Result |
|---|---|---|---|
| [time] | Incident created from R2 | Sentinel | [incident number] |
| [time] | Enrichment query for [defanged IP] | PB1 (automatic) | [score, country, verdict] |
| [time] | P1 Slack message | PB4 (automatic) | [success / failure] |
| [time] | NSG block added with TTL [N days] | PB5 (automatic) | [success / failure, rule name] |
| [time] | Analyst acknowledged the incident | [analyst] | [time to acknowledge] |
| [time] | Active SSH session ended and decoy account locked via Run Command | PB7 (manual) | [exit status, session no longer present] |
| [time] | Report draft comment posted | PB8 (manual) | [success / failure] |
| [time, or not closed] | Record the closure method, classification and reason. For a true positive, use an authorised closure path outside PB9. | [person or playbook that closed it] | [success / failure, or still Active] |

Keep only the rows for steps that were actually performed. If the incident was not closed, leave its status as Active. Every row must be traceable to a playbook run ID, an incident comment or the incident activity log: [run IDs or log entries].

## 3. Findings

1. **Initial access.** Brute force from [defanged IP]: [N] failures across [M] usernames between [time] and [time], then a successful login for [account] at [time]. Evidence: [R1/R2 queries, screenshot files]. Confidence: [confirmed].
2. **Post-login activity.** auditd recorded `[command]` at [time], an attempt to download from [defanged URL]. The honeypot's egress deny rule [blocked the download / did not apply]. Evidence: [auditd query on Syslog local6, screenshot]. Confidence: [confirmed / likely].
3. **Persistence of the session.** After the NSG block at [time], the established SSH session [remained connected] until the Contain host playbook ended it at [time]. This confirms that NSG changes affect new connections only. Evidence: [screenshot, command output]. Confidence: [confirmed].
4. **Scope.** [Other accounts, hosts or source IPs involved, from the entity and investigation graph]. Evidence: [screenshot]. Confidence: [confirmed / possible].
5. **Reputation.** Threat-intelligence score [score] ([source]); weight given: [how much it influenced the decision]. Confidence: [likely].

Keep what the logs show separate from what you conclude. If something could not be confirmed, say so.

## 4. Decisions

| Decision | Reason | Alternative considered and rejected |
|---|---|---|
| Classify as True Positive – Suspicious Activity | [successful login plus download attempt] | [benign positive] rejected because [reason] |
| P1 / High | [R2: successful login after brute force] | [P2] rejected because [reason] |
| Automatic NSG block with TTL [N days] | [reversible, supported by evidence] | [wait for the analyst] rejected because [reason] |
| Session kill and account lock by a manual playbook | [disruptive, so the analyst decides and runs it] | [fully automatic] rejected because [reason] |
| Follow-up | [rule tuning / new detection / none], owner [name] | |

## 5. References

- MITRE ATT&CK (keep only techniques actually observed): T1110.001 Brute Force: Password Guessing, https://attack.mitre.org/techniques/T1110/001/ · T1078.003 Valid Accounts: Local Accounts, https://attack.mitre.org/techniques/T1078/003/ · T1105 Ingress Tool Transfer, https://attack.mitre.org/techniques/T1105/ · T1548.003 Sudo and Sudo Caching, https://attack.mitre.org/techniques/T1548/003/ (only if sudo probing occurred).
- Sentinel analytics rules: [rule names and versions]. Playbook runs: [run IDs].
- Microsoft Learn: Automate threat response with playbooks in Microsoft Sentinel, https://learn.microsoft.com/azure/sentinel/automate-responses-with-playbooks
- Microsoft Learn: Network security groups overview, https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview
- Evidence files: [docs/evidence/...].

## Evidence checklist (remove when complete)

- [ ] Incident page showing alerts, entities and timeline
- [ ] KQL results for R2 and the auditd commands (redacted)
- [ ] Slack message as received
- [ ] Run history for each playbook that was actually run (PB1, PB4, PB5, PB7, PB8)
- [ ] If the incident was closed: a record of the closure method, classification and reason. Attach PB9 run history only if PB9 was run
- [ ] NSG rule showing the block and its TTL record
- [ ] Run Command output showing the session ended and the account locked
- [ ] Incident comments, including the PB8 draft
