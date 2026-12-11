"""access-audit: account and sign-in hygiene checks (the identity layer).

  python3 -m accessaudit check [--signins FILE] [--accounts FILE] [--known-ips FILE] [--as-of DATE]
                               [--format text|md|json|html|alerts] [--fail-on high|medium|low|none]
  python3 -m accessaudit simulate FOLDER [--seed N] [--attack NAME]
  python3 -m accessaudit evaluate dev|heldout
  python3 -m accessaudit hard

Sign-in files: CSV or JSON lines (Entra ID and Okta column names are understood), or Windows
Security events as JSON lines or a .zip of them (4624, 4625, 4771, 4776).
"""
import argparse
import json
import os
import sys

from . import detect, evaluate, hard_cases, readers, report, simulate

LEVEL = {"high": 0, "medium": 1, "low": 2}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="access-audit", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check a sign-in log and/or an account list")
    c.add_argument("--signins")
    c.add_argument("--accounts")
    c.add_argument("--known-ips", help="file of your VPN exits and proxies, one IP or range per line")
    c.add_argument("--as-of", help="date to judge 'stale' against (default: the last sign-in, or today)")
    c.add_argument("--format", default="text", choices=list(report.FORMATS) + ["alerts"])
    c.add_argument("--fail-on", default="none", choices=["high", "medium", "low", "none"])
    m = sub.add_parser("simulate", help="write a practice organisation (made-up people and addresses)")
    m.add_argument("folder")
    m.add_argument("--seed", type=int, default=7)
    m.add_argument("--attack", choices=sorted(simulate.ATTACKS))
    e = sub.add_parser("evaluate", help="score on practice organisations")
    e.add_argument("split", choices=["dev", "heldout"])
    sub.add_parser("hard", help="run the hard cases that show its limits")
    a = ap.parse_args(argv)

    if a.cmd == "evaluate":
        print(json.dumps(evaluate.run(evaluate.DEV if a.split == "dev" else evaluate.HELD_OUT), indent=1))
        return 0
    if a.cmd == "hard":
        print(hard_cases.render())
        return 0
    if a.cmd == "simulate":
        o = simulate.make(a.seed, a.attack)
        os.makedirs(a.folder, exist_ok=True)
        readers.write_signins_csv(o.events, os.path.join(a.folder, "signins.csv"))
        readers.write_accounts_csv(o.accounts, os.path.join(a.folder, "accounts.csv"))
        with open(os.path.join(a.folder, "known-ips.txt"), "w") as fh:
            fh.write("# company VPN exit\n" + "\n".join(o.known_ips) + "\n")
        print(f"wrote {len(o.events)} sign-ins and {len(o.accounts)} accounts to {a.folder}"
              + (f" with a planted '{a.attack}'" if a.attack else " (a normal fortnight)") + ". Everything is made up.")
        return 0

    if not a.signins and not a.accounts:
        ap.error("give --signins, --accounts or both")
    events, skipped = readers.read_signins(a.signins) if a.signins else ([], 0)
    accounts = readers.read_accounts(a.accounts) if a.accounts else []
    known = []
    if a.known_ips:
        with open(a.known_ips) as fh:
            known = [line.split("#")[0].strip() for line in fh if line.split("#")[0].strip()]
    as_of = readers.parse_time(a.as_of) if a.as_of else None
    fs = detect.run(events, accounts, known, as_of)
    scope = ", ".join(x for x in (f"{len(events)} sign-ins" if a.signins else "", f"{len(accounts)} accounts" if a.accounts else "",
                                  f"{skipped} lines skipped" if skipped else "") if x)
    sys.stdout.write(report.as_alerts(fs) if a.format == "alerts" else report.FORMATS[a.format](fs, scope))
    if a.fail_on != "none" and any(LEVEL[f.severity] <= LEVEL[a.fail_on] for f in fs):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
