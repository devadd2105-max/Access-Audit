<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Access-Audit: who signed in, and should they have" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Access-Audit/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Access-Audit/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Access-Audit

Checks an organisation's accounts and sign-in log for the ways attackers usually get in with a real account: password spraying, password guessing, stolen passwords used from far away, MFA prompt bombing, old mail protocols that skip MFA, and accounts that should not exist any more. It is the **identity layer** of a defence-in-depth set of tools, and it writes the shared `defence-alert/1` format so a hub can join its alerts with the other layers.

Python 3.10+ with no other packages. It only reads files; it never signs in anywhere, locks an account or contacts anyone.

## What it checks

| Check | What it looks for | ATT&CK |
|---|---|---|
| Password spraying | One place fails on 5+ accounts within 2 hours, none of those five guessed fast enough for the single-account rule below (10 in 15 minutes). People who mistyped and then got in from the same place are left out, so a morning of expired passwords is not a spray | T1110.003 (T1110.004 when most names do not exist) |
| Spray that worked | An account that had never signed in from the spraying source does so during or right after the spray (**high**) | T1078 |
| Password guessing | 10+ failures on one account within 15 minutes, and **high** if it then signs in from the same source | T1110.001 |
| Impossible travel | Two successful sign-ins further apart than a plane could go in the time (500+ km at over 1,000 km/h). VPN exits are skipped: listed ones, and shared addresses that sit in a different country from the people using them | T1078 |
| MFA prompt bombing | 4+ refused or unanswered MFA prompts in an hour, and **high** when one is then approved | T1621 |
| Old mail protocols | Successful IMAP, POP, SMTP or other basic sign-ins, which skip MFA | T1078 |
| Accounts that should be off | Sign-ins to disabled accounts or those of people who left (**high**), accounts back after 60+ quiet days, service accounts used from a browser | T1078 |
| Account list hygiene | Admins without MFA, leavers still enabled, shared or generic accounts, 90+ days unused, never used, service accounts with admin rights, too many admins | T1078 |

## Run it

```bash
python3 -m accessaudit simulate practice --seed 7 --attack spray-success
python3 -m accessaudit check --signins practice/signins.csv --accounts practice/accounts.csv --known-ips practice/known-ips.txt
python3 -m accessaudit check --signins export.csv --format html > report.html
python3 -m accessaudit check --signins security-events.zip            # Windows 4624/4625/4771/4776 as JSON lines
python3 -m accessaudit check --accounts users.csv --format alerts       # one defence-alert/1 line per finding
python3 -m accessaudit evaluate heldout
python3 -m accessaudit hard
```

Sign-in files can be CSV or JSON lines with columns `time, user, result, ip, country, city, lat, lon, reason, client, mfa`. Common Entra ID and Okta export names (`createdDateTime`, `userPrincipalName`, `status.errorCode`, `clientAppUsed`, `location.geoCoordinates.latitude`, `outcome.result` and others) are mapped too. Windows Security events can be JSON lines or a `.zip` of them. The account list is a CSV with `user, enabled, admin, mfa, last_sign_in, created, kind, end_date`.

## Results

**Practice organisations.** Each one has 30 to 110 made-up people in Singapore, London and Sydney, two weeks of sign-ins with normal noise (typos, an accidental MFA refusal, business trips, a company VPN in the US, phones on mobile data, a morning when many passwords expire) and, on attack fortnights, one of 17 planted attacks. Dev seeds were used while tuning; held-out seeds were run once at the end.

| Test | Attacks caught | Normal fortnights with a medium or high |
|---|---|---|
| Dev (85 attack, 30 normal fortnights) | 85 of 85 | 0 of 30 |
| Held-out (204 attack, 100 normal fortnights) | 204 of 204 | 0 of 100 |
| Held-out normal fortnights with no VPN list given | | 0 of 100 |

The first dev run caught 83 of 85 and raised 8 false travel alerts: offices were wrongly skipped as travel points, and the simulator flew people home faster than a plane can. Both were fixed before the held-out run. Normal fortnights still get about 3 **low** notes each (first sign-in from a new country, people without MFA).

The rules and the practice organisations were written together, so these numbers are an upper bound, not a measure of real-world accuracy.

**Real recorded attacks** ([OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), public lab recordings):

| Recording | Sign-ins | What Access-Audit said |
|---|---|---|
| PurpleSharp AD playbook I (password spray, T1110.003) | 26 | The spray: 7 accounts from WORKSTATION5 in one second. 0 false alarms on the 19 real sign-ins |
| APT29 evaluation, day 1 and day 2 | 87 | Nothing. The attackers there used passwords they already had, which a sign-in log alone cannot tell apart from the owner |

1,500 damaged CSV, JSON and Windows event files ran with **0** errors.

## Honest limits

| Case | Should warn? | Said |
|---|---|---|
| Whole office's passwords expire the same morning | no | nothing (right) |
| Real 7-hour flight to Tokyo, sign-in on landing | no | nothing (right) |
| Slow spray: one guess every 50 minutes for a day | yes | nothing |
| Spray from 30 addresses, one guess each | yes | nothing |
| Stolen password used through a proxy in the same city | yes | nothing |
| Spray from inside the office, at a busy hour | yes | nothing |
| Person on a VPN exit nobody listed, used by few people | no | high (impossible travel) |
| Office scanner sending mail with basic sign-in | no | medium (old protocol) |
| MFA prompt approved after only 3 refusals | yes | nothing |
| 9 guesses an hour, just under the limit | yes | nothing |
| Stolen session cookie replayed (no sign-in at all) | yes | nothing |

`python3 -m accessaudit hard` re-runs these. Fixed limits catch noisy attackers; patient ones stay under them. Places come from the log's own location fields, or the centre of the country when there are no coordinates, so it is rough for big countries. An office or proxy address where 5+ people each fail several times and none gets in within 30 minutes (old saved passwords on phones, say) looks the same as a spray. It has not been tried on a real Entra ID or Okta export, only on the column names their documentation gives. **A quiet report does not mean nobody has a password.**

## Safety

Every person, address and attack in the practice data is made up. Addresses come from ranges kept for documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and from 100.64.0.0/10. The real recordings are public lab data from a test domain.
