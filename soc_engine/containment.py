"""Build containment advice from fixed templates (requirement FR-08).

The model never writes a command. It can only name targets. Code then decides
whether the logs support acting on each target, and fills in a template.

Principles:
  1. Save evidence before changing anything, and never delete anything.
  2. Block an address only if the logs tie it to the attack.
  3. Lock an account only if a confirmed attacker address logged in to it.
  4. Never kill processes by user name for an account with root's user ID.
"""
import re
import shlex
from dataclasses import dataclass, field

from .rules import is_address, is_internal

_ACCOUNT = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SAFE_PATH = re.compile(r"^/[\w./+-]{1,200}$")


@dataclass
class Plan:
    commands: list = field(default_factory=list)  # (heading, [commands])
    manual: list = field(default_factory=list)  # decisions left to a person


def confirmed_addresses(facts, findings, suggested, cited):
    """Split suggested addresses into confirmed attackers and ones to check."""
    by_rule = {a for f in findings for a in f.addresses}
    confirmed, unsure = [], []
    for address in dict.fromkeys([*sorted(by_rule), *suggested]):
        if not is_address(address):
            continue
        if address in by_rule:
            confirmed.append(address)
        elif address not in facts.addresses:
            # Only written inside free text, or invented by the model.
            unsure.append((address, "it does not appear as a real source or destination in the logs"))
        elif is_internal(address):
            unsure.append((address, "it is an internal address and no detection rule links it to the attack"))
        elif not set(facts.addresses[address]) & set(cited):
            unsure.append((address, "the AI cited no record that contains it"))
        else:
            confirmed.append(address)
    return confirmed, unsure


def build_plan(facts, findings, suggested_addresses=(), suggested_accounts=(), suggested_files=(), log_text="", cited=()):
    plan = Plan()
    attackers, unsure = confirmed_addresses(facts, findings, suggested_addresses, cited)
    plan.manual += [f"Check address {a} before blocking it: {why}." for a, why in unsure]

    entered = {x.account for x in facts.logins if x.ok and x.account and x.ip in attackers}
    also_internal = {
        x.account for x in facts.logins if x.ok and x.account in entered and x.ip not in attackers
    }

    folder = '"$HOME/evidence"'
    save = [
        f"mkdir -p {folder}",
        f"ps auxf > {folder}/processes.txt",
        f"ss -tunap > {folder}/connections.txt",
        f"cp -a /var/log {folder}/",
    ]
    for path in dict.fromkeys(suggested_files):
        # Copy only plain paths that are really in the logs.
        if _SAFE_PATH.match(path) and ".." not in path and path in log_text:
            save.append(f"cp -a {shlex.quote(path)} {folder}/")
    plan.commands.append(("Save evidence first", save))

    if attackers:
        block = []
        for a in attackers:
            tool = "ip6tables" if ":" in a else "iptables"
            block += [f"{tool} -I INPUT 1 -s {a} -j DROP", f"{tool} -I OUTPUT 1 -d {a} -j DROP", f"ss -K dst {a}"]
        plan.commands.append(("Block the attacker and close open connections", block))

    else:
        outside = sorted({x.ip for x in facts.logins if x.ok and not is_internal(x.ip)})
        plan.manual.append(
            "No attacker address is confirmed, so nothing is blocked yet."
            + (f" These outside addresses logged in: {', '.join(outside)}. Check them first." if outside else "")
        )

    lock = []
    for account in sorted(entered):
        if account in facts.root_accounts:
            plan.manual.append(f"Account {account} has root rights. Change its password and SSH keys from the console.")
            continue
        lock += [f"usermod -L -e 1 {account}", f"pkill -KILL -u {account}"]
        if account in also_internal:
            plan.manual.append(f"Account {account} also has other logins. Tell its owner before locking it.")
    for account in sorted(facts.root_accounts - {"root"}):
        if _ACCOUNT.match(account):
            lock.append(f"usermod -L {account}")
            plan.manual.append(
                f"Account {account} shares root's user ID. Do not kill processes by this name: "
                "that would stop every root process. End single processes by their number."
            )
    if lock:
        plan.commands.append(("Lock the accounts the attacker used", lock))
    for account in dict.fromkeys(suggested_accounts):
        if account not in entered and account not in facts.root_accounts:
            if _ACCOUNT.match(account) and account in facts.accounts:
                plan.manual.append(
                    f"Check account {account} before locking it: no confirmed attacker address logged in to it."
                )
            else:
                plan.manual.append("The AI named an account that is not in the logs. It was ignored.")

    look = ["ps -eo pid,ppid,user,lstart,cmd --sort=start_time", "crontab -l", "systemctl list-units --type=service --state=running"]
    plan.commands.append(("Look for anything still running (read only)", look))
    shells = [i for f in findings if f.rule in {"reverse_shell", "sudo_shell_escape"} for i in f.evidence]
    if shells:
        plan.manual.append(
            f"A root shell may still be running (see {', '.join(shells)}). Find its process number in the list above and end only that process."
        )
    plan.manual.append("Remove malicious files only after the evidence copy has been checked.")
    return plan
