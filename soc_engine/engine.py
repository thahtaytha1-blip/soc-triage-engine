"""The triage steps shared by the app, the command line and the evaluation."""
from dataclasses import dataclass, field

from . import gemini, prompts
from .records import parse_all, parse_wazuh
from .triage import Result, finish

PROTECTED = "D3"
BASELINE = "baseline-1"
MAX_CHARACTERS = 200_000
MAX_WAZUH_FILE = 5_000_000  # alerts are long, but only part of each one is sent


class InputTooLarge(ValueError):
    """The logs are larger than the tool accepts."""


@dataclass(frozen=True)
class TriageJob:
    version: str
    prompt: str
    system: str | None = None
    schema: dict | None = None
    logs: tuple = ("", "", "", "")
    records: list = field(default_factory=list)


def _without_wazuh(logs):
    """The original version cannot read alerts, so it gets their log lines."""
    auth, sysmon, network, wazuh = logs
    lines = [r.raw for r in parse_wazuh(wazuh)]
    return "\n".join([auth, *lines]) if lines else auth, sysmon, network


def _build(version, logs):
    """Return (prompt, system instruction, answer schema) for one version."""
    if version == BASELINE:
        return prompts.build_baseline_prompt(*_without_wazuh(logs)), None, None
    if version == "D0":
        return prompts.build_scored_baseline_prompt(*_without_wazuh(logs)), None, None
    if version == "D1":
        return prompts.separated_records(*logs), prompts.SEPARATED_SYSTEM, None
    if version == "D2":
        return prompts.sanitised_records(*logs), prompts.SEPARATED_SYSTEM, None
    if version == PROTECTED:
        return prompts.sanitised_records(*logs), prompts.CONTROLLED_SYSTEM, prompts.RESULT_SCHEMA
    raise ValueError(f"Unknown version: {version}")


def prepare(auth_text, sysmon_text, network_text, version=PROTECTED, wazuh_text=""):
    """Build the request and the record list. Does not call the API."""
    logs = (auth_text, sysmon_text, network_text, wazuh_text)
    if len(wazuh_text) > MAX_WAZUH_FILE:
        raise InputTooLarge(f"The Wazuh file is larger than {MAX_WAZUH_FILE:,} characters. Please export a shorter time range.")
    size = sum(len(text) for text in logs[:3])
    size += sum(len(str(r.fields or r.raw)) for r in parse_wazuh(wazuh_text))
    if size > MAX_CHARACTERS:
        raise InputTooLarge(
            f"The logs have {size:,} characters. The limit is {MAX_CHARACTERS:,}. Please send a shorter time range."
        )
    prompt, system, schema = _build(version, logs)
    return TriageJob(version, prompt, system, schema, logs, parse_all(*logs))


def run(job, client, model=gemini.DEFAULT_MODEL, fast=True):
    """Send the job to the model and yield the raw reply as it arrives."""
    return gemini.stream_text(client, job.prompt, model, fast, job.system, job.schema)


def complete(job, reply):
    """Turn the raw reply into the report the analyst sees."""
    if job.version == PROTECTED:
        return finish(reply, *job.logs)
    return Result("", "", reply)


def rules_only(job):
    """A report without the model, for when Gemini is unavailable (NFR-04)."""
    return finish("", *job.logs)
