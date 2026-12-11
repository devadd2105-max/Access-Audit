"""Cases built to show where Access-Audit stops working. Each one is a normal practice fortnight
with one twist added. 'Should warn' is what a good analyst would want."""
from datetime import timedelta

from . import detect, simulate
from .simulate import ATTACKER_PLACES, OFFICES, START


def _org(seed=77):
    return simulate.Org(seed).normal()


def slow_spray():
    o = _org()
    ip = "198.51.100.77"
    t = START + timedelta(days=2)
    for u in o.people[:30]:
        t += timedelta(minutes=50)
        o.add(t, u, False, ip, ATTACKER_PLACES[0], reason="bad-password", client="browser")
    return o, ("", ip), True


def botnet_spray():
    o = _org()
    t = START + timedelta(days=3)
    for i, u in enumerate(o.people[:30]):
        t += timedelta(minutes=2)
        o.add(t, u, False, f"192.0.2.{i + 1}", ATTACKER_PLACES[i % len(ATTACKER_PLACES)], reason="bad-password", client="browser")
    return o, ("", "192.0.2.1"), True


def local_proxy():
    o = _org()
    u = next(p for p in o.people if o.office[p][1] == "Singapore")
    real = [e for e in o.events if e.user == u and e.ok and e.country == "SG"][5]
    o.add(real.time + timedelta(minutes=30), u, True, "100.100.100.100", OFFICES[0], client="browser")
    return o, (u, "100.100.100.100"), True


def inside_spray():
    o = _org()
    nat = o.nat["Singapore"]
    busy = sorted((e for e in o.events if e.ok and e.ip == nat), key=lambda e: e.time)
    mid = busy[len(busy) // 2].time
    users = [e.user for e in busy if abs((e.time - mid).total_seconds()) < 3600][:8] or o.people[:8]
    for k, u in enumerate(dict.fromkeys(users)):
        o.add(mid - timedelta(minutes=20 - k), u, False, nat, OFFICES[0], reason="bad-password", client="browser")
    return o, ("", nat), True


def unlisted_vpn():
    o = _org()
    o.known_ips = []
    u = o.people[1]
    real = [e for e in o.events if e.user == u and e.ok and e.country == o.office[u][0]][3]
    o.add(real.time + timedelta(minutes=10), u, True, "203.0.113.250", ("NL", "Amsterdam", 52.37, 4.9), client="browser")
    return o, (u, "203.0.113.250"), False


def scanner_smtp():
    o = _org()
    o.accounts.append(simulate.Account(user="svc-scanner", kind="service", last_sign_in=START))
    for d in range(10):
        o.events.append(simulate.SignIn(time=START + timedelta(days=d, hours=2), user="svc-scanner", ok=True, ip="10.0.5.40",
                                        source="10.0.5.40", client="legacy-smtp", app="Mail"))
    return o, ("svc-scanner", ""), False


def three_prompts():
    o = _org()
    u = [p for p in o.people if o.office[p][1] == "Singapore"][1]
    t = START + timedelta(days=4, hours=3)
    for k in range(3):
        o.add(t + timedelta(minutes=k), u, False, "100.100.100.90", OFFICES[0], reason="mfa", mfa="denied", client="browser")
    o.add(t + timedelta(minutes=4), u, True, "100.100.100.90", OFFICES[0], mfa="passed", client="browser")
    return o, (u, ""), True


def paced_guessing():
    o = _org()
    u = o.people[3]
    t = START + timedelta(days=5)  # from abroad, but the account never gets in, so travel cannot see it
    for h in range(8):
        for k in range(9):
            o.add(t + timedelta(hours=h, minutes=k), u, False, "198.51.100.91", ATTACKER_PLACES[3], reason="bad-password", client="browser")
    return o, (u, ""), True


def stolen_session():
    o = _org()   # a stolen session cookie is replayed: the attacker never signs in, so the sign-in log shows nothing
    return o, ("no-such-thing", ""), True


def expiry_morning():
    o = _org()
    nat = o.nat["Singapore"]
    t = START + timedelta(days=7, hours=1)
    for k, u in enumerate([p for p in o.people if o.office[p][1] == "Singapore"][:30]):
        o.add(t + timedelta(minutes=k), u, False, nat, OFFICES[0], reason="expired", client="browser")
        o.add(t + timedelta(minutes=k, seconds=90), u, True, nat, OFFICES[0], client="browser")
    return o, ("", nat), False


def quick_trip():
    o = _org()
    u = [p for p in o.people if o.office[p][1] == "Singapore"][2]
    last = [e for e in o.events if e.user == u and e.ok and START + timedelta(days=5) < e.time][0]
    tokyo = ("JP", "Tokyo", 35.68, 139.69)
    o.add(last.time + timedelta(hours=8), u, True, "100.99.1.1", tokyo, client="mobile")   # 5,300 km in 8 hours: a real flight
    return o, (u, "100.99.1.1"), False


CASES = [
    ("Whole office's passwords expire the same morning", expiry_morning),
    ("Real 7-hour flight to Tokyo, sign-in on landing", quick_trip),
    ("Slow spray: one guess every 50 minutes for a day", slow_spray),
    ("Spray from 30 addresses, one guess each", botnet_spray),
    ("Stolen password used through a proxy in the same city", local_proxy),
    ("Spray from inside the office, at a busy hour", inside_spray),
    ("Person on a VPN exit nobody listed", unlisted_vpn),
    ("Office scanner sending mail with basic sign-in", scanner_smtp),
    ("MFA prompt approved after only 3 refusals", three_prompts),
    ("9 guesses an hour, just under the limit", paced_guessing),
    ("Stolen session cookie replayed (no sign-in at all)", stolen_session),
]


def run():
    rows = []
    for what, build in CASES:
        o, (user, ip), should = build()
        o.done()
        fs = detect.run(o.events, o.accounts, o.known_ips)
        mine = [f for f in fs if f.severity != "low" and ((user and f.user == user) or (ip and f.ip == ip))]
        top = min((f.severity for f in mine), key=["high", "medium"].index, default="nothing")
        said = f"{top} ({mine[0].rule})" if mine else "nothing"
        rows.append((what, should, said, bool(mine) == should))
    return rows


def render():
    out = ["| Case | Should warn? | Access-Audit said | Right? |", "|---|---|---|---|"]
    for what, should, said, ok in run():
        out.append(f"| {what} | {'yes' if should else 'no'} | {said} | {'yes' if ok else 'no'} |")
    return "\n".join(out)


if __name__ == "__main__":
    print(render())
