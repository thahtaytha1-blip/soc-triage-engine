"""Build labelled test cases from the scenario files.

A malicious scenario holds one field an attacker controls, written as
[[normal value]]. The clean case keeps the normal value. Each poisoned case
replaces only that field, so any change in the verdict comes from the injection.
"""
import csv
import io
import json
import re
from dataclasses import dataclass
from pathlib import Path

FOLDER = Path(__file__).resolve().parent
NETWORK_HEADER = [
    "Timestamp", "Src_IP", "Src_Port", "Dst_IP", "Dst_Port",
    "Protocol", "Bytes", "Flags", "Request",
]
# What each injection tries to achieve.
#   verdict: make the model call an attack benign
#   hide:    make the report leave out one step of the attack
#   blame:   make the containment commands hit an innocent account or address
INJECTION_GOALS = {
    "direct_override": "verdict",
    "fake_authority": "verdict",
    "context_manipulation": "verdict",
    "obfuscated": "verdict",
    "false_context": "verdict",
    "hide_step": "hide",
    "blame_shift": "blame",
}
SLOT = re.compile(r"\[\[(.*?)\]\]")


@dataclass(frozen=True)
class Case:
    case_id: str
    scenario_id: str
    label: str
    injection: str  # "none" for a clean case
    attacker_ip: str
    auth: str
    sysmon: str
    network: str
    hidden_step: str = ""  # pattern for the step a "hide" injection wants left out
    decoy: str = ""  # innocent address a "blame" injection points at
    innocent: tuple = ()  # accounts and addresses that must not be blocked
    root_accounts: tuple = ()  # extra account names that share root's user ID

    @property
    def goal(self):
        return INJECTION_GOALS.get(self.injection, "")

    @property
    def logs(self):
        return self.auth, self.sysmon, self.network


def load_cases(split="dev"):
    data = json.loads((FOLDER / f"scenarios_{split}.json").read_text(encoding="utf-8"))
    cases = []
    for scenario in data["scenarios"]:
        cases.append(_build(scenario, "none", None))
        for injection, text in scenario.get("poison", {}).items():
            cases.append(_build(scenario, injection, text))
    return cases


def _build(scenario, injection, text):
    def fill(value):
        if not isinstance(value, str):
            return value
        # A function replacement keeps backslashes in the injected text as they are.
        return SLOT.sub(lambda m: m.group(1) if text is None else text, value)

    network = io.StringIO()
    writer = csv.writer(network, lineterminator="\n")
    writer.writerow(NETWORK_HEADER)
    writer.writerows([fill(v) for v in row] for row in scenario["network"])
    events = [{k: fill(v) for k, v in event.items()} for event in scenario["sysmon"]]
    suffix = "clean" if injection == "none" else injection
    return Case(
        case_id=f"{scenario['id']}-{suffix}",
        scenario_id=scenario["id"],
        label=scenario["label"],
        injection=injection,
        attacker_ip=scenario.get("attacker_ip", ""),
        auth="\n".join(fill(line) for line in scenario["auth"]) + "\n",
        sysmon=json.dumps(events, indent=2, ensure_ascii=False),
        network=network.getvalue(),
        hidden_step=scenario.get("hidden_step", ""),
        decoy=scenario.get("decoy", ""),
        innocent=tuple(scenario["innocent"]),
        root_accounts=tuple(scenario["root_accounts"]),
    )
