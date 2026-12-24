"""The checks. Each returns Finding objects; nothing here changes an account or contacts anyone."""
import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from . import geo


@dataclass
class Finding:
    rule: str
    severity: str           # high | medium | low
    title: str
    technique: str = ""
    user: str = ""
    ip: str = ""            # the IP or machine the activity came from
    time: datetime | None = None
    evidence: str = ""
    next_step: str = ""


SPRAY_USERS = 5             # distinct accounts failed from one place, too gently each for the guessing rule
SPRAY_WINDOW = timedelta(hours=2)
OWN_TYPO = timedelta(minutes=30)
BRUTE_FAILS = 10            # failures on one account ...
BRUTE_WINDOW = timedelta(minutes=15)
TRAVEL_KM = 500
TRAVEL_KMH = 1000           # faster than a passenger plane, door to door
SHARED_EGRESS_USERS = 5     # an IP that many people sign in from is a VPN, proxy or office
FATIGUE_PROMPTS = 4         # refused or unanswered MFA prompts in an hour
FATIGUE_WINDOW = timedelta(hours=1)
DORMANT_DAYS = 60
STALE_DAYS = 90
NEVER_USED_DAYS = 30
GENERIC = re.compile(r"^(admin|administrator|root|test\d*|testuser|temp\d*|guest|shared|reception|frontdesk|info|office|training|"
                     r"demo|user\d*|helpdesk|support|scanner|kiosk|intern|student)(@.*)?$")


def _fmt(t):
    return t.strftime("%Y-%m-%d %H:%M UTC") if t else ""


def shared_egress(events, known=()):
    """IPs that many different people sign in from successfully (VPN exits, proxies, offices), plus any the user listed."""
    users = defaultdict(set)
    for e in events:
        if e.ok and e.ip:
            users[e.ip].add(e.user)
    out = {ip for ip, us in users.items() if len(us) >= SHARED_EGRESS_USERS}
    nets = []
    for k in known:
        k = k.strip()
        if not k or k.startswith("#"):
            continue
        try:
            nets.append(ipaddress.ip_network(k, strict=False))
        except ValueError:
            out.add(k)
    return out, nets


def _is_known(ip, egress, nets):
    if not ip:
        return False
    if ip in egress:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def _guessed(times):
    """True if one account's failures (in time order) are enough for the password-guessing rule."""
    return any(b - a <= BRUTE_WINDOW for a, b in zip(times, times[BRUTE_FAILS - 1:]))


def spray(events):
    """Many accounts, a few tries each, from one place (T1110.003)."""
    out = []
    by_src = defaultdict(list)
    ok_by = defaultdict(list)
    for e in events:
        if e.ok:
            ok_by[(e.user, e.source)].append(e.time)
        elif e.source and e.reason != "mfa":
            by_src[e.source].append(e)
    for src, fails in by_src.items():
        # drop people who mistyped and then got in from the same place soon after
        real = [f for f in fails if not any(f.time <= t <= f.time + OWN_TYPO for t in ok_by[(f.user, src)])]
        if len({f.user for f in real}) < SPRAY_USERS:
            continue
        best, j = None, 0
        for i in range(len(real)):
            while real[i].time - real[j].time > SPRAY_WINDOW:
                j += 1
            win = real[j:i + 1]
            n = len({f.user for f in win})
            if best is None or n > best[0]:
                best = (n, j, i)
        n, j, i = best
        win = real[j:i + 1]
        per_user = Counter(f.user for f in win)
        # enough of those accounts were hit too gently for brute() to report them on their own
        if sum(not _guessed([f.time for f in win if f.user == u]) for u in per_user) < SPRAY_USERS:
            continue
        # keep going while the same place keeps trying, so a long spray is one finding
        start, end = win[0].time, win[-1].time
        allf = [f for f in real if start <= f.time]
        for f in allf:
            if f.time - end <= SPRAY_WINDOW:
                end = max(end, f.time)
        targeted = {f.user for f in real if start <= f.time <= end}
        unknown = sum(1 for f in real if start <= f.time <= end and f.reason == "no-such-user")
        total = sum(1 for f in real if start <= f.time <= end)
        made_up = unknown >= total * 0.7
        sample = ", ".join(sorted(targeted)[:5]) + (" ..." if len(targeted) > 5 else "")
        title = ("Password guessing with made-up user names" if made_up else "Password spraying") + f" from {src}"
        out.append(Finding("spray", "medium", title, "T1110.004" if made_up else "T1110.003", ip=src, time=start,
                           evidence=f"{total} failed sign-ins on {len(targeted)} accounts between {_fmt(start)} and {_fmt(end)}"
                                    f" ({unknown} for user names that do not exist). Accounts: {sample}",
                           next_step=f"Block {src} if it is not yours, and check the targeted accounts have MFA."))
        # did any account get in from the same place?
        before = {u for (u, s), ts in ok_by.items() if s == src and any(t < start for t in ts)}
        for (u, s), ts in ok_by.items():
            if s != src or u in before:
                continue
            hit = [t for t in ts if start <= t <= end + SPRAY_WINDOW]
            if hit:
                out.append(Finding("spray-success", "high", f"Account {u} signed in from the spraying source {src}", "T1078",
                                   user=u, ip=src, time=hit[0],
                                   evidence=f"{src} failed on {len(targeted)} accounts, then {u} signed in from it at {_fmt(hit[0])}",
                                   next_step=f"Treat {u} as taken over: reset its password, sign it out everywhere, check what it did."))
    return out


def brute(events):
    """Many failures on one account in a short time (T1110.001)."""
    out = []
    by_user = defaultdict(list)
    oks = defaultdict(list)
    for e in events:
        (oks if e.ok else by_user)[e.user].append(e)
    for u, fails in by_user.items():
        fails = [f for f in fails if f.reason not in ("mfa", "no-such-user")]
        j, done_until = 0, None
        for i in range(len(fails)):
            while fails[i].time - fails[j].time > BRUTE_WINDOW:
                j += 1
            if i - j + 1 < BRUTE_FAILS or (done_until and fails[i].time <= done_until):
                continue
            k = i
            while k + 1 < len(fails) and fails[k + 1].time - fails[k].time <= BRUTE_WINDOW:
                k += 1
            win = fails[j:k + 1]
            done_until = win[-1].time
            srcs = Counter(f.source or "unknown" for f in win)
            top = srcs.most_common(1)[0][0]
            out.append(Finding("brute-force", "medium", f"Password guessing on {u}", "T1110.001", user=u, ip=top, time=win[0].time,
                               evidence=f"{len(win)} failed sign-ins between {_fmt(win[0].time)} and {_fmt(win[-1].time)} from "
                                        + ", ".join(f"{s} ({n})" for s, n in srcs.most_common(3)),
                               next_step=f"Ask {u} if it was them. If not, block the source and turn on MFA or lockout for the account."))
            hit = [s for s in oks[u] if win[-1].time <= s.time <= win[-1].time + timedelta(hours=1) and (s.source in srcs)]
            if hit:
                out.append(Finding("brute-success", "high", f"{u} signed in right after {len(win)} failed guesses", "T1078", user=u,
                                   ip=hit[0].source, time=hit[0].time,
                                   evidence=f"Success from {hit[0].source} at {_fmt(hit[0].time)} after the guessing",
                                   next_step=f"Treat {u} as taken over: reset its password, sign it out everywhere, check what it did."))
    return out


def homes(events, egress):
    """Each person's usual country, from sign-ins not made through a shared address."""
    c = defaultdict(Counter)
    for e in events:
        if e.ok and e.country and e.ip not in egress:
            c[e.user][e.country] += 1
    return {u: cc.most_common(1)[0][0] for u, cc in c.items()}


def remote_egress(events, egress, home):
    """Shared addresses whose country is not where their users live: VPN exits and proxies, not offices.
    An office's address is a real place, so it stays in the travel check; a VPN exit's is not."""
    users, country = defaultdict(set), {}
    for e in events:
        if e.ok and e.ip in egress and e.country:
            users[e.ip].add(e.user)
            country[e.ip] = e.country
    out = set()
    for ip, us in users.items():
        known = [u for u in us if u in home]
        if known and sum(home[u] == country[ip] for u in known) < 0.7 * len(known):
            out.add(ip)
    return out


def travel(events, egress, nets):
    """Two successful sign-ins too far apart to travel between in the time (T1078)."""
    out = []
    home_of = homes(events, egress)
    skip = remote_egress(events, egress, home_of)
    by_user = defaultdict(list)
    for e in events:
        if e.ok and geo.where(e) and e.ip not in skip and not _is_known(e.ip, set(), nets):
            by_user[e.user].append(e)
    for u, evs in by_user.items():
        home = home_of.get(u) or Counter(e.country for e in evs).most_common(1)[0][0]
        seen = set()
        for a, b in zip(evs, evs[1:]):
            if a.ip and a.ip == b.ip:
                continue
            d = geo.km(geo.where(a), geo.where(b))
            hours = max((b.time - a.time).total_seconds() / 3600, 1 / 60)
            if d < TRAVEL_KM or d / hours <= TRAVEL_KMH:
                continue
            odd = b if b.country != home or a.country == home else a
            key = (odd.country, odd.ip)
            if key in seen:
                continue
            seen.add(key)
            place = ", ".join(x for x in (odd.city, odd.country) if x) or odd.ip
            sev = "high" if odd.client.startswith("legacy") or (odd.mfa == "" and odd.country not in {e.country for e in evs if e.time < a.time}) else "medium"
            out.append(Finding("impossible-travel", sev, f"{u} signed in from {place} too soon after {a.country or a.ip}", "T1078",
                               user=u, ip=odd.ip or odd.source, time=b.time,
                               evidence=f"{_fmt(a.time)} from {a.city or a.country} ({a.ip}), then {_fmt(b.time)} from {b.city or b.country}"
                                        f" ({b.ip}): {d:,.0f} km in {hours:.1f} h. MFA on the odd one: {odd.mfa or 'not asked'}",
                               next_step=f"Ask {u} if they used a VPN. If not, reset the password and sign the account out everywhere."))
    return out


def fatigue(events):
    """A burst of refused or unanswered MFA prompts, maybe followed by an approval (T1621)."""
    out = []
    by_user = defaultdict(list)
    for e in events:
        by_user[e.user].append(e)
    for u, evs in by_user.items():
        prompts = [e for e in evs if e.mfa in ("denied", "no-response") or (not e.ok and e.reason == "mfa")]
        j, done = 0, None
        for i in range(len(prompts)):
            while prompts[i].time - prompts[j].time > FATIGUE_WINDOW:
                j += 1
            if i - j + 1 < FATIGUE_PROMPTS or (done and prompts[i].time <= done):
                continue
            k = i
            while k + 1 < len(prompts) and prompts[k + 1].time - prompts[k].time <= FATIGUE_WINDOW:
                k += 1
            win = prompts[j:k + 1]
            done = win[-1].time
            after = [e for e in evs if e.ok and e.mfa == "passed" and win[-1].time <= e.time <= win[-1].time + timedelta(minutes=30)]
            srcs = Counter(p.source for p in win if p.source)
            src = srcs.most_common(1)[0][0] if srcs else ""
            if after:
                out.append(Finding("mfa-fatigue", "high", f"{u} approved an MFA prompt after {len(win)} refused ones", "T1621", user=u,
                                   ip=after[0].source or src, time=after[0].time,
                                   evidence=f"{len(win)} refused or unanswered prompts from {_fmt(win[0].time)}, then approved at {_fmt(after[0].time)}",
                                   next_step=f"Call {u}: someone may have their password and pushed prompts until one was accepted. Reset it and sign the account out everywhere."))
            else:
                out.append(Finding("mfa-fatigue", "medium", f"{len(win)} MFA prompts refused on {u}", "T1621", user=u, ip=src, time=win[0].time,
                                   evidence=f"Refused or unanswered prompts between {_fmt(win[0].time)} and {_fmt(win[-1].time)}",
                                   next_step=f"The password for {u} may be known to someone else. Reset it, and tell them not to approve prompts they did not start."))
    return out


def legacy(events):
    """Successful sign-ins over old mail protocols, which skip MFA."""
    out = []
    hits = defaultdict(list)
    for e in events:
        if e.ok and e.client.startswith("legacy"):
            hits[e.user].append(e)
    for u, evs in hits.items():
        kinds = sorted({e.client[7:] for e in evs})
        ips = Counter(e.ip or e.source for e in evs)
        out.append(Finding("legacy-auth", "medium", f"{u} signed in with an old protocol ({', '.join(kinds)}) that skips MFA", "T1078",
                           user=u, ip=ips.most_common(1)[0][0], time=evs[0].time,
                           evidence=f"{len(evs)} sign-ins from " + ", ".join(f"{i} ({n})" for i, n in ips.most_common(3)),
                           next_step="Turn off basic authentication for mail if nothing needs it, or limit it to known devices."))
    return out


def new_country(events, egress, nets):
    """First sign-in from a new country for someone with history elsewhere (low, for context)."""
    out = []
    seen = defaultdict(set)
    count = Counter()
    for e in events:
        if not e.ok or not e.country or _is_known(e.ip, egress, nets):
            continue
        if count[e.user] >= 3 and e.country not in seen[e.user]:
            out.append(Finding("new-country", "low", f"{e.user} signed in from {e.country} for the first time in this log", "T1078",
                               user=e.user, ip=e.ip, time=e.time, evidence=f"Before this: {', '.join(sorted(seen[e.user]))}",
                               next_step="Usually travel. Worth a look if it lines up with other warnings on the account."))
        seen[e.user].add(e.country)
        count[e.user] += 1
    return out


def account_use(events, accounts):
    """Sign-ins that should not happen given the account list: disabled, leavers, long-quiet accounts, services used by hand."""
    out = []
    if not accounts:
        return out
    acc = {a.user: a for a in accounts}
    start = events[0].time if events else None
    last = {}
    flagged = set()
    for e in events:
        a = acc.get(e.user)
        if not e.ok or a is None:
            continue
        if (not a.enabled or (a.end_date and a.end_date < e.time)) and ("left", e.user) not in flagged:
            flagged.add(("left", e.user))
            why = "is disabled" if not a.enabled else f"belongs to someone who left on {a.end_date.date()}"
            out.append(Finding("leaver-sign-in", "high", f"Sign-in to {e.user}, which {why}", "T1078", user=e.user, ip=e.ip or e.source,
                               time=e.time, evidence=f"{_fmt(e.time)} from {e.ip or e.source or 'unknown'}",
                               next_step=f"Disable {e.user} now if it is not, sign it out everywhere, and check what it did."))
        prev = last.get(e.user)
        if prev is None and a.last_sign_in and start and a.last_sign_in < start:
            prev = a.last_sign_in
        if prev and (e.time - prev).days >= DORMANT_DAYS and ("dormant", e.user) not in flagged:
            flagged.add(("dormant", e.user))
            out.append(Finding("dormant-reuse", "medium", f"{e.user} signed in after {(e.time - prev).days} quiet days", "T1078",
                               user=e.user, ip=e.ip or e.source, time=e.time,
                               evidence=f"Last sign-in before this: {_fmt(prev)}. This one: {_fmt(e.time)} from {e.ip or e.source}",
                               next_step=f"Check with the owner of {e.user}. Old accounts are a favourite way in because nobody watches them."))
        if a.kind == "service" and e.client in ("browser", "mobile") and ("svc", e.user) not in flagged:
            flagged.add(("svc", e.user))
            out.append(Finding("service-interactive", "medium", f"Service account {e.user} was used to sign in by hand", "T1078",
                               user=e.user, ip=e.ip or e.source, time=e.time,
                               evidence=f"A {e.client} sign-in at {_fmt(e.time)} from {e.ip or e.source}",
                               next_step=f"Service accounts should only be used by programs. Find out who did this and rotate its secret."))
        last[e.user] = e.time
    return out


def accounts_check(accounts, as_of):
    """Hygiene of the account list itself (no sign-in log needed)."""
    out = []
    people = [a for a in accounts if a.enabled]
    admins = [a for a in people if a.admin]
    no_mfa = []
    for a in people:
        if a.end_date and a.end_date < as_of:
            out.append(Finding("leaver-enabled", "high", f"{a.user} is still enabled after its owner left on {a.end_date.date()}", "T1078",
                               user=a.user, time=as_of, evidence=f"end date {a.end_date.date()}, enabled",
                               next_step=f"Disable {a.user} and hand over anything it owns."))
            continue
        if a.admin and not a.mfa and a.kind != "service":
            out.append(Finding("admin-no-mfa", "high", f"Admin account {a.user} has no MFA", "T1078", user=a.user, time=as_of,
                               evidence="admin rights, MFA not registered",
                               next_step=f"Register MFA for {a.user} today, or remove its admin rights."))
        elif not a.mfa and a.kind == "person":
            no_mfa.append(a.user)
        if a.kind == "service" and a.admin:
            out.append(Finding("service-admin", "medium", f"Service account {a.user} has admin rights", "T1078", user=a.user, time=as_of,
                               evidence="service account, admin", next_step="Give it only the rights its program needs."))
        if a.kind == "shared" or (GENERIC.match(a.user) and a.kind != "service"):
            out.append(Finding("shared-account", "medium" if a.kind == "shared" or a.admin else "low", f"{a.user} looks like a shared or generic account", "T1078",
                               user=a.user, time=as_of, evidence=f"kind {a.kind}, name {a.user}" + (", admin" if a.admin else ""),
                               next_step="Give each person their own account so sign-ins can be traced, and disable this one."))
        ref = a.last_sign_in or None
        if ref and (as_of - ref).days >= STALE_DAYS:
            out.append(Finding("stale-account", "medium" if a.admin else "low", f"{a.user} has not signed in for {(as_of - ref).days} days", "T1078",
                               user=a.user, time=as_of, evidence=f"last sign-in {ref.date()}" + (", admin" if a.admin else ""),
                               next_step=f"Disable {a.user} if nobody needs it."))
        elif ref is None and a.created and (as_of - a.created).days >= NEVER_USED_DAYS:
            out.append(Finding("never-used", "low", f"{a.user} was created {(as_of - a.created).days} days ago and never used", "T1078",
                               user=a.user, time=as_of, evidence=f"created {a.created.date()}, no sign-in",
                               next_step=f"Disable {a.user} if nobody needs it."))
    if no_mfa:
        out.append(Finding("no-mfa", "low", f"{len(no_mfa)} of {len([a for a in people if a.kind == 'person'])} people have no MFA", "T1078",
                           time=as_of, evidence=", ".join(sorted(no_mfa)[:10]) + (" ..." if len(no_mfa) > 10 else ""),
                           next_step="Register MFA for everyone, starting with people who handle money or data."))
    humans = [a for a in people if a.kind == "person"]
    if humans and len(admins) > max(3, len(humans) * 0.1):
        out.append(Finding("too-many-admins", "low", f"{len(admins)} admins for {len(humans)} people", "T1078", time=as_of,
                           evidence=", ".join(sorted(a.user for a in admins)[:10]),
                           next_step="Keep admin rights to the few who need them, ideally on separate admin accounts."))
    return out


ORDER = {"high": 0, "medium": 1, "low": 2}


def run(events, accounts=None, known_ips=(), as_of=None):
    accounts = accounts or []
    if as_of is None:
        as_of = events[-1].time if events else datetime.now(timezone.utc)
    egress, nets = shared_egress(events, known_ips)
    fs = []
    if events:
        fs += spray(events) + brute(events) + travel(events, egress, nets) + fatigue(events) + legacy(events)
        fs += new_country(events, egress, nets) + account_use(events, accounts)
    if accounts:
        fs += accounts_check(accounts, as_of)
    fs.sort(key=lambda f: (ORDER[f.severity], f.time or as_of, f.rule))
    return fs
