# SSH alert triage and handover — Defender Case 10

*Retrospective review of an authorised SSH honeypot exercise, 12–13 November 2026. The handover below illustrates the decision I would make from the captured evidence.*

**Decision** — Under the lab’s priority scheme, I would retain P1 and request immediate host review. The block was recorded, but the available evidence does not establish whether an SSH session remained active.

## What I found

The Defender case list paired Case ID 10 with Incident ID 9. The incident graph showed two active R2 alerts associated with the same lab host, account and source. Slack reported incident numbers 9 and 10 with the same source and creation times within the same second. I would review the two alerts together and retain both references until their histories were reconciled. \[[E1][e1]–[E3][e3]\]

| Date | UTC | AEDT | Evidence |
|---|---|---|---|
| 12 Nov | 10:04:07–10:04:29 | 21:04:07–21:04:29 | First and last activity displayed in the incident graph. \[[E2][e2]\] |
| 12 Nov | 10:11:09 | 21:11:09 | Incident creation time shown in the P1 notifications. \[[E3][e3]\] |
| 12 Nov | 10:11:32 | 21:11:32 | PB5 recorded a block for the source. The case also contained an enrichment comment from PB1. \[[E4][e4]–[E5][e5]\] |

The case view showed **High, New, Unassigned**. The lab calls for immediate acknowledgement. I could not establish an acknowledgement time or a final case disposition from the captured records. \[[E4][e4]\]

## Why I would escalate

[R2](https://github.com/hanqin-lyu/project-Sentinel-SOC/blob/8402677a6c8f33c438144a1f1476e8addaccf9de/sentinel.tf#L211-L233) joins a recently ingested successful password login to at least ten failure-related log entries from the same source IP in a day. The rule does not require the failed attempts to target the same account or precede the successful login. I would verify that sequence in the authentication logs before attributing the login to password guessing.

**Proposed escalation to L2** — Review the authentication sequence, session end events and post-login activity. Confirm whether all observed activity was within the authorised exercise.

**Shift handover if still open** — Defender Case 10 / Incident ID 9. PB5 recorded an IP block. Session status and post-login activity remain unverified. Check whether L2 has accepted ownership, reconcile both R2 notifications and record the outcome before closure.

## Follow-up on 13 November

PB6 logged an unblock at 10:14:02 UTC (21:14:02 AEDT), about 24 hours and 2½ minutes after the block. I matched the entries by source and time in the original workbook. The table has no incident ID. The entry verifies expiry of the network block. The host outcome remains unknown. \[[E5][e5]\]

*Time basis — The 21:11:09 portal creation time matches 10:11:09 UTC in Slack. Portal and workbook times are interpreted as AEDT (UTC+11). Times are shown to the second.*

## Evidence & references

**Lab evidence.** [E1][e1]–[E2][e2] document the case and alert relationships. [E3][e3] shows the notifications. [E4][e4] records the playbook comments. [E5][e5] shows the block and unblock entries. The [R2 query](https://github.com/hanqin-lyu/project-Sentinel-SOC/blob/8402677a6c8f33c438144a1f1476e8addaccf9de/sentinel.tf#L211-L233) defines the detection criteria. P1 follows the [lab’s priority scheme](https://github.com/hanqin-lyu/project-Sentinel-SOC/blob/8402677a6c8f33c438144a1f1476e8addaccf9de/docs/sla.md?plain=1#L1-L9).

**Reading the redacted copies.** Source A, Host A and Account A stand for the same source, host and account in E2–E4. The IP column in E5 is blacked out. I matched them in the original screenshots before redaction. In E5, the relevant rows are the `Block` at 9:11:32 PM on 12 November and the `Unblock` at 9:14:02 PM on 13 November.

**Technical basis.** Microsoft describes [how Azure NSGs handle established connections](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview#security-rules). A recorded IP block alone cannot establish whether an SSH session ended.

**Response guidance.** [NIST CSF 2.0, Appendix A, p. 22](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=27) covers triage, prioritisation, escalation and investigation records (RS.MA-02, RS.MA-03, RS.MA-04, RS.AN-06). [Microsoft Sentinel incident tasks](https://learn.microsoft.com/en-us/azure/sentinel/incident-investigation) support continuity across shifts and escalations. The decision and handover format are my own for this lab.

[e1]: ../evidence/case10-e1-case-list.png
[e2]: ../evidence/case10-e2-incident-graph.png
[e3]: ../evidence/case10-e3-slack-p1-notifications.png
[e4]: ../evidence/case10-e4-case-comments.png
[e5]: ../evidence/pb6-soarblocks-block-unblock.png
