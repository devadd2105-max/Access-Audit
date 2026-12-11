"""Score Access-Audit on practice organisations.

dev seeds were used while tuning the rules; held-out seeds were run once at the end.
An attack counts as caught when the alert named in simulate.EXPECT is raised for the
planted account or address at the right severity or above. A false alarm is a medium or
high alert on a normal fortnight, or one on an attack fortnight that has nothing to do
with the planted account or address.
"""
import json
import sys
from collections import Counter

from . import detect, simulate

DEV = {"attack": range(1, 6), "normal": range(1, 31)}
HELD_OUT = {"attack": range(1001, 1013), "normal": range(5001, 5101)}
RANK = {"high": 0, "medium": 1, "low": 2}


def caught(f, t):
    rule, user, ip = t[:3]
    want = t[3] if len(t) > 3 else simulate.EXPECT[rule][1]
    return f.rule == rule and RANK[f.severity] <= RANK[want] and ((user and f.user == user) or (not user and f.ip == ip))


def score(org):
    fs = detect.run(org.events, org.accounts, org.known_ips)
    hit = [any(caught(f, t) for f in fs) for t in org.truth]
    touched = {x for t in org.truth for x in t[1:3] if x}
    false = [f for f in fs if f.severity != "low" and f.user not in touched and f.ip not in touched]
    return hit, false, fs


def run(split):
    found, total, fa_rules = Counter(), Counter(), Counter()
    normal_fa_days, attack_fa = 0, 0
    lows = 0
    for kind in simulate.ATTACKS:
        for s in split["attack"]:
            org = simulate.make(s * 100 + len(kind), kind)
            hit, false, _ = score(org)
            total[kind] += 1
            found[kind] += all(hit)
            attack_fa += len(false)
            fa_rules.update(f.rule for f in false)
    for s in split["normal"]:
        org = simulate.make(s)
        hit, false, fs = score(org)
        normal_fa_days += bool(false)
        fa_rules.update(f.rule for f in false)
        lows += sum(f.severity == "low" for f in fs)
    n = len(split["normal"])
    return {"attack_fortnights": sum(total.values()), "caught": f"{sum(found.values())}/{sum(total.values())}",
            "by_attack": {k: f"{found[k]}/{total[k]}" for k in simulate.ATTACKS},
            "normal_fortnights": n, "normal_with_medium_or_high": f"{normal_fa_days}/{n}",
            "unrelated_alerts_on_attack_fortnights": attack_fa, "false_alarm_rules": dict(fa_rules),
            "low_notes_per_normal_fortnight": round(lows / max(n, 1), 1)}


if __name__ == "__main__":
    print(json.dumps(run(DEV if (sys.argv[1:] or ["dev"])[0] == "dev" else HELD_OUT), indent=1))
