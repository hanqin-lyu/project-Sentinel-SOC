# P3 response SLA: follow-up

Linked from every P3 Slack message that PB3 posts.

| Item | Value |
|---|---|
| Priority | P3, Low |
| Rule | R5 Sustained brute force: 50 or more failed SSH logins from one IP in 10 minutes, no successful login in 24 hours |
| Channel | Slack message |
| Acknowledge within | The next daily review |
| Resolve within | Same day as the review |
| Automatic steps done before you read this | PB1 enrichment, PB3 acknowledge-target comment, Slack alert. No block |

## What to do

1. **Acknowledge.** At the daily review, open the incident, assign it to yourself and set it to Active.
2. **Check for a login.** Confirm there is still no `Accepted` login from the source IP. If there is one, R2 raises a P1 incident; follow that one and link the two.
3. **Read the evidence.** The PB1 comment (score, country), failed count and usernames tried.
4. **Close.** Run **PB9 Close incident** only if the outcome is Benign Positive – Suspicious but Expected. PB9 sets a fixed classification and closing comment. Record any follow-up (threshold tuning or a watchlist entry) separately.

## If you miss the target

Write the reason in an incident comment. The miss shows in the Workbook; it is not hidden.
