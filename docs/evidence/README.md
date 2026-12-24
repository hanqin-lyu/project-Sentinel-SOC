# Evidence

Redacted screenshots of the lab running. The account name, tenant, the owner's
management IP and real attacker IPs are blacked out (CLAUDE.md rule 4). The raw
originals stay in `raw/`, which is gitignored and never committed.

| File | Shows |
|---|---|
| `case10-e1-case-list.png` | Defender case list: Case ID 10 and Incident ID 9 on the same row, status New. |
| `case10-e2-incident-graph.png` | Incident 9 graph: two active R2 alerts, first and last activity, creation time and the related entities. |
| `case10-e3-slack-p1-notifications.png` | Slack: two P1 notifications, #9 and #10, for the same source, with creation times in UTC. |
| `case10-e4-case-comments.png` | Case 10: High, New, Unassigned, with the PB5 block comment and the PB1 enrichment comment. |
| `pb6-soarblocks-block-unblock.png` | `SOARBlocks_CL`: PB5 wrote `Block` rows, and PB6 wrote matching `Unblock` rows when each block's TTL expired. |
| `pb6-nsg-rule-reverted.png` | `nsg-honeypot`: after PB6 ran, `SOAR-Block-Attackers` is back to its placeholder source (`192.0.2.1`); no live attacker IP remains in the deny rule. |
| `pb6-advanced-hunting-unblock.png` | Defender advanced hunting: the PB6 `Unblock` row for the expired test block. |

The `case10-*` files support the [Case 10 triage record](../triage-reports/R2-case-10.md).
Source A, Host A and Account A are labels added during redaction. Each stands for the
same source, host or account in E2–E4.

To publish another shot, copy it from `raw/`, black out the account area
(top-right), any management IP and any real attacker IP, then save it here.
`192.0.2.1`, `203.0.113.0/24` and similar are documentation ranges and are safe
to keep.
