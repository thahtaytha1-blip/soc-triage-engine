"""The triage steps shared by the app and the command line."""
from dataclasses import dataclass, field

from . import gemini
from .prompts import BASELINE_VERSION, build_baseline_prompt
from .records import parse_all


@dataclass(frozen=True)
class TriageJob:
    prompt: str
    prompt_version: str
    records: list = field(default_factory=list)


def prepare(auth_text, sysmon_text, network_text):
    """Build the prompt and the record list. Does not call the API."""
    return TriageJob(
        prompt=build_baseline_prompt(auth_text, sysmon_text, network_text),
        prompt_version=BASELINE_VERSION,
        records=parse_all(auth_text, sysmon_text, network_text),
    )


def run(job, client, model=gemini.DEFAULT_MODEL, fast=True):
    """Send the job to the model and yield the report as it arrives."""
    return gemini.stream_text(client, job.prompt, model, fast)
