# Access-Audit report

practice organisation, 1528 sign-ins, 51 accounts (all made up): **6 high**, 3 medium, 7 low.

| Severity | What | When (UTC) | Evidence | ATT&CK |
|---|---|---|---|---|
| high | jun.patel signed in from Lagos, NG too soon after SG | 2026-11-05 08:15 | 2026-11-05 05:53 UTC from Singapore (100.86.23.166), then 2026-11-05 08:15 UTC from Lagos (192.0.2.254): 11,138 km in 2.4 h. MFA on the odd one: not asked | T1078 |
| high | Account jun.patel signed in from the spraying source 192.0.2.254 | 2026-11-05 08:15 | 192.0.2.254 failed on 29 accounts, then jun.patel signed in from it at 2026-11-05 08:15 UTC | T1078 |
| high | uma.jones signed in from Moscow, RU too soon after SG | 2026-11-10 14:18 | 2026-11-10 10:41 UTC from Singapore (203.0.113.10), then 2026-11-10 14:18 UTC from Moscow (192.0.2.40): 8,423 km in 3.6 h. MFA on the odd one: not asked | T1078 |
| high | uma.jones approved an MFA prompt after 11 refused ones | 2026-11-11 14:03 | 11 refused or unanswered prompts from 2026-11-11 13:36 UTC, then approved at 2026-11-11 14:03 UTC | T1621 |
| high | Admin account divya.wong has no MFA | 2026-11-15 21:03 | admin rights, MFA not registered | T1078 |
| high | wei.toh.left is still enabled after its owner left on 2026-10-13 | 2026-11-15 21:03 | end date 2026-10-13, enabled | T1078 |
| medium | Password spraying from 192.0.2.254 | 2026-11-05 07:35 | 39 failed sign-ins on 29 accounts between 2026-11-05 07:35 UTC and 2026-11-05 08:14 UTC (0 for user names that do not exist). Accounts: bella.jones, ben.low, ben.nair, divya.ali, divya.wong ... | T1110.003 |
| medium | divya.wong signed in with an old protocol (imap, pop, smtp) that skips MFA | 2026-11-09 12:16 | 6 sign-ins from 192.0.2.135 (6) | T1078 |
| medium | uma.jones signed in from Kyiv, UA too soon after SG | 2026-11-11 14:03 | 2026-11-11 05:52 UTC from Singapore (100.75.232.166), then 2026-11-11 14:03 UTC from Kyiv (192.0.2.90): 8,723 km in 8.2 h. MFA on the odd one: passed | T1078 |
| low | jun.patel signed in from NG for the first time in this log | 2026-11-05 08:15 | Before this: SG | T1078 |
| low | grace.low signed in from DE for the first time in this log | 2026-11-09 07:22 | Before this: SG | T1078 |
| low | divya.wong signed in from RU for the first time in this log | 2026-11-09 12:16 | Before this: SG | T1078 |
| low | uma.jones signed in from RU for the first time in this log | 2026-11-10 14:18 | Before this: SG | T1078 |
| low | uma.jones signed in from UA for the first time in this log | 2026-11-11 14:03 | Before this: RU, SG | T1078 |
| low | qing.ali signed in from AU for the first time in this log | 2026-11-13 05:34 | Before this: JP | T1078 |
| low | 3 of 46 people have no MFA | 2026-11-15 21:03 | gopal.yeo, hana.ho, omar.seah | T1078 |
