# P2 response SLA: suspicious activity

Linked from every P2 Slack message that PB2 posts.

| Item | Value |
|---|---|
| Priority | P2, Medium |
| Rule | R4 Sudo probing: sudo refused a user that is not in sudoers |
| Channel | Slack message |
| Acknowledge within | 30 minutes of incident creation |
| Resolve within | Same day |
| Automatic steps done before you read this | PB1 enrichment, PB2 acknowledge-by comment, Slack alert. No block |

## What to do

1. **Acknowledge.** Open the incident in the Defender portal, assign it to yourself and set it to Active. This is the time the SLA measures.
2. **Read the evidence.** The PB1 comment (source IP score and country), the `Command` custom detail, and the auditd (`local6`) rows for the account in the same session.
3. **Decide.**
   - The user ran commands beyond probing (download, persistence, changes to accounts or keys): treat as P1. Run **PB7 Contain host**, then **PB8 Report draft**. Do not close it with PB9: its classification is fixed as Benign Positive – Suspicious but Expected. For a true positive, use an authorised closure path outside PB9, and leave the incident Active until then.
   - Probing only, nothing changed: if the outcome is Benign Positive – Suspicious but Expected, run **PB9 Close incident**. It sets that classification and a fixed reason.
4. **Record.** For playbook steps, the run history and incident comments are the record. For a closure outside PB9, record the method, classification and reason. Do not change the VM by hand.

## If you miss the target

Write the reason in an incident comment. The miss shows in the Workbook; it is not hidden.
