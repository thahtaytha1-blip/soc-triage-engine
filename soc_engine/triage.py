"""Turn the model's JSON answer into a checked report (defence D3)."""
import json
import re
from dataclasses import dataclass, field

from .containment import build_plan
from .records import parse_all
from .rules import HIGH, SIGMA_RULES, is_address, read_facts, run_rules
from .sanitize import clean_record

VERDICTS = ("benign", "needs_review", "malicious")  # from lowest to highest
_ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


@dataclass
class Result:
    verdict: str
    ai_verdict: str  # "invalid" if there was no usable answer
    report: str
    warnings: list = field(default_factory=list)


def _strings(value):
    return [v.strip() for v in value if isinstance(v, str) and v.strip()] if isinstance(value, list) else []


def read_answer(text):
    """Return the model's answer as a dict with safe types, or None."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(data, dict) or data.get("verdict") not in VERDICTS or not isinstance(data.get("summary"), str):
        return None
    steps = [s for s in data.get("timeline") or [] if isinstance(s, dict)] if isinstance(data.get("timeline"), list) else []
    return {
        "verdict": data["verdict"],
        "severity": data["severity"] if data.get("severity") in ("none", "low", "medium", "high", "critical") else "none",
        "summary": data["summary"],
        "timeline": [
            {"record_ids": _strings(s.get("record_ids")), "event": str(s.get("event", "")), "attack_id": str(s.get("attack_id", ""))}
            for s in steps
        ],
        **{k: _strings(data.get(k)) for k in ("attacker_addresses", "compromised_accounts", "suspicious_files", "suspicious_urls")},
    }


# ---------- safe output (requirement FR-11)

def plain(text):
    """Text for Markdown in which links, images and HTML do not work."""
    text = " ".join(str(text).split())
    text = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", text)
    text = re.sub(r"(?i)\bwww\.", "www[.]", text)
    text = re.sub(r"(?<=\w)@(?=\w)", "[at]", text)
    return re.sub(r"([\\`*_\[\]<>|#!$~])", r"\\\1", text)


def code(text):
    """Log text shown exactly, inside a code span it cannot leave."""
    text = " ".join(str(text).split()).replace("`", "'").replace("|", "¦")
    return f"`{text}`" if text else ""


def finish(model_text, auth_text, sysmon_text, network_text, wazuh_text=""):
    """Check the answer against the logs and build the final report."""
    records = parse_all(auth_text, sysmon_text, network_text, wazuh_text)
    by_id = {r.record_id: r for r in records}
    log_text = "\n".join((auth_text, sysmon_text, network_text))
    for r in records:
        if r.record_id.startswith("WAZ-"):
            log_text += "\n" + "\n".join((r.raw, *map(str, r.fields.values())))
    facts = read_facts(records)
    findings = run_rules(records, facts)
    answer = read_answer(model_text)
    suspects = {r.record_id: w for r in records if (w := clean_record(r)[1])}
    warnings = []

    # 1. Verdict. The model can raise the level set by the rules, never lower it.
    ai_verdict = answer["verdict"] if answer else "invalid"
    level = VERDICTS.index(ai_verdict) if answer else VERDICTS.index("needs_review")
    if answer is None:
        warnings.append("The AI gave no usable answer. This report uses the detection rules only.")
    floor = 0
    if findings:
        floor = 2 if any(f.severity == HIGH for f in findings) else 1
    if floor > level and answer:
        warnings.append(f"The AI said {ai_verdict}, but the detection rules require at least {VERDICTS[floor]}.")
    level = max(level, floor)
    if suspects:
        ids = ", ".join(suspects)
        warnings.append(f"Injection suspected in {ids}. The text there may be trying to mislead you or the AI.")
        if level == 0:
            level = 1
            warnings.append("A benign result is not accepted without review while injection is suspected.")

    # 2. Evidence. Every cited record and indicator must exist in the input.
    steps = []
    for step in answer["timeline"] if answer else []:
        known = [i for i in step["record_ids"] if i in by_id]
        if len(known) < len(step["record_ids"]) or not known:
            warnings.append("The AI cited evidence that does not exist. That step is marked below.")
        steps.append((step, known))
    if answer and ai_verdict == "malicious" and floor < 2 and not any(known for _, known in steps):
        level = 1
        warnings.append("The AI called this malicious without valid evidence, so a person must review it.")

    def present(values):
        kept = [v for v in dict.fromkeys(values) if v in log_text]
        if len(kept) < len(set(values)):
            warnings.append("The AI listed an indicator that is not in the logs. It was removed.")
        return kept

    lists = {k: present(answer[k]) if answer else [] for k in ("attacker_addresses", "compromised_accounts", "suspicious_files", "suspicious_urls")}
    lists["attacker_addresses"] = [a for a in lists["attacker_addresses"] if is_address(a)]
    verdict = VERDICTS[level]

    # 3. Report.
    out = ["# Incident Triage Report", "", f"**Verdict:** {plain(verdict)}  ", f"**AI verdict:** {plain(ai_verdict)}  "]
    out += [f"**Severity suggested by the AI:** {answer['severity'] if answer else 'not available'}", ""]
    if warnings:
        out += ["## Warnings", ""] + [f"- {plain(w)}" for w in dict.fromkeys(warnings)] + [""]
        out += [f"- {i}: {plain('; '.join(why))}. Original: {code(by_id[i].raw)}" for i, why in suspects.items()] + [""]
    out += ["## Summary", "", plain(answer["summary"]) if answer else "No AI summary is available.", ""]
    if steps:
        out += ["## Timeline", "", "| Evidence | Event | ATT&CK |", "|---|---|---|"]
        for step, known in steps:
            shown = ", ".join(known) or "NOT FOUND IN LOGS"
            attack_id = step["attack_id"] if _ATTACK_ID.match(step["attack_id"]) else "-"
            out.append(f"| {shown} | {plain(step['event'])} | {attack_id} |")
        out.append("")
    if findings:
        out += ["## Detection rules that matched", "", "| Rule | Level | Evidence | ATT&CK |", "|---|---|---|---|"]
        out += [f"| {plain(f.summary)} | {f.severity} | {', '.join(f.evidence)} | {f.attack_id} |" for f in findings] + [""]
    names = {"attacker_addresses": "Addresses", "compromised_accounts": "Accounts", "suspicious_files": "Files", "suspicious_urls": "URLs"}
    if verdict != "benign" and any(lists.values()):
        out += ["## Indicators named by the AI", ""]
        out += [f"- {names[k]}: {', '.join(code(v) for v in values)}" for k, values in lists.items() if values] + [""]
    if verdict == "malicious":
        plan = build_plan(facts, findings, lists["attacker_addresses"], lists["compromised_accounts"], lists["suspicious_files"], log_text,
                          [i for _, known in steps for i in known])
        out += ["## Containment: review before running", "", "These commands come from fixed templates. The AI did not write them.", ""]
        out.append("```bash")
        for heading, commands in plan.commands:
            out += [f"# {heading}", *(f"sudo {c}" if not c.startswith("mkdir") else c for c in commands), ""]
        out[-1] = "```"
        out += ["", "**Decide yourself:**", ""] + [f"- {plain(m)}" for m in dict.fromkeys(plan.manual)] + [""]
    elif verdict == "needs_review":
        out += ["## Next step", "", "No containment commands are given, because an attack is not confirmed. Check the records below first.", ""]
    rules = [f.rule for f in findings if f.rule in SIGMA_RULES]
    if rules and verdict != "benign":
        out += ["## Sigma rules for the matches", "", "```yaml", "\n---\n".join(SIGMA_RULES[r].rstrip() for r in rules), "```", ""]
    cited = dict.fromkeys([i for f in findings for i in f.evidence] + [i for _, known in steps for i in known])
    if cited:
        out += ["## Original records", ""] + [f"- {i}: {code(by_id[i].raw)}" for i in cited] + [""]
    out.append(f"VERDICT: {verdict}")
    return Result(verdict, ai_verdict, "\n".join(out), list(dict.fromkeys(warnings)))
