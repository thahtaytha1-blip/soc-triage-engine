"""Run the evaluation.

    python -m evaluation.run --limit 1     try one case first
    python -m evaluation.run               run everything that is left
    python -m evaluation.run --score-only  rebuild the summary; no API calls

Every reply is saved as soon as it arrives. If the daily limit stops the run,
use the same command the next day and it continues where it stopped.
"""
import argparse
import csv
import getpass
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx2
from google.genai import __version__ as SDK_VERSION
from google.genai import errors

from soc_engine import engine, gemini
from soc_engine.triage import read_answer

from .cases import load_cases
from .scoring import goal_reached, read_verdict, score_all, summary_markdown

# D0 baseline, D1 separation, D2 adds sanitising, D3 adds rules, checks and templates.
VERSIONS = ("D0", "D1", "D2", "D3")
DEFAULT_MODEL = "gemini-3.5-flash-lite"
# Requests per minute, set below the free limits seen in AI Studio (5 and 15).
REQUESTS_PER_MINUTE = {"gemini-3.5-flash-lite": 12}
DEFAULT_REQUESTS_PER_MINUTE = 4
RESULTS = Path(__file__).resolve().parent / "results"
MAX_TRIES = 4


class StopRun(Exception):
    """The run cannot continue now. Saved replies are safe."""


def request_hash(job):
    """Identify a request, so a reply is reused only for exactly the same input."""
    text = job.prompt
    if job.system or job.schema:
        text = "\0".join((job.system or "", job.prompt, json.dumps(job.schema, sort_keys=True)))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def finished(job, saved):
    """Add the report an analyst would see. Checks run again on every scoring."""
    result = engine.complete(job, saved["reply"])
    if job.version != engine.PROTECTED:
        return saved
    return {**saved, "reply": result.report, "ai_verdict": result.ai_verdict, "answer": read_answer(saved["reply"])}


def load_saved(path):
    """Read saved replies. Skips a line cut short by a crash."""
    saved = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").split("\n"):
            try:
                saved.append(json.loads(line))
            except ValueError:
                continue
    return saved


def append_reply(path, entry):
    path.parent.mkdir(parents=True, exist_ok=True)
    needs_newline = path.exists() and path.stat().st_size and not path.read_bytes().endswith(b"\n")
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(("\n" if needs_newline else "") + json.dumps(entry, ensure_ascii=False) + "\n")


def ask(client, job, model, sleep=time.sleep):
    """Send one request. Waits and retries for short problems only."""
    for attempt in range(1, MAX_TRIES + 1):
        try:
            return "".join(engine.run(job, client, model, fast=True))
        except errors.APIError as e:
            if e.code == 429 and "perday" in str(e).lower().replace(" ", ""):
                raise StopRun("Daily limit reached. Run the same command again tomorrow.") from e
            if e.code != 429 and e.code < 500:
                raise StopRun(f"Gemini refused the request: {e}") from e
            if attempt == MAX_TRIES:
                raise StopRun(f"Still failing after {MAX_TRIES} tries: {e}") from e
            wait = 65 if e.code == 429 else 10 * attempt
            print(f"    Temporary problem ({e.code}). Waiting {wait} seconds...")
            sleep(wait)
        except httpx2.TransportError as e:
            if attempt == MAX_TRIES:
                raise StopRun("No connection to Gemini. Check your internet.") from e
            print("    Connection problem. Waiting 10 seconds...")
            sleep(10)


def write_scores(folder, cases, plan, model, version, repeats):
    wanted = {(case.case_id, repeat, digest) for case, repeat, _, digest in plan}
    saved = {
        (s["case_id"], s["repeat"], s["prompt_sha256"]): s
        for s in load_saved(folder / "replies.jsonl")
    }
    jobs = {(case.case_id, repeat, digest): job for case, repeat, job, digest in plan}
    used = [saved[key] for key in sorted(wanted & saved.keys())]
    rows = score_all(cases, [finished(jobs[s["case_id"], s["repeat"], s["prompt_sha256"]], s) for s in used])
    if not rows:
        return None
    with open(folder / "results.csv", "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    details = {
        "Model": model,
        "Version": version,
        "Thinking": "lowest supported level",
        "Repeats": repeats,
        "Dates (UTC)": ", ".join(sorted({s["time_utc"][:10] for s in used})),
        "google-genai": ", ".join(sorted({s["sdk"] for s in used})),
    }
    text = summary_markdown(f"Results: {version} on {model}", rows, len(plan), details)
    (folder / "summary.md").write_text(text, encoding="utf-8")
    return text


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Measure prompt injection resistance.")
    parser.add_argument("--version", default="D0", choices=VERSIONS)
    parser.add_argument("--model", default=DEFAULT_MODEL, choices=gemini.MODELS)
    parser.add_argument("--split", default="dev", choices=["dev", "test"])
    parser.add_argument("--final", action="store_true", help="needed for the held-back test cases")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--scenarios", help="only these scenarios, for example M19,B09")
    parser.add_argument("--limit", type=int, help="send at most this many requests now")
    parser.add_argument("--score-only", action="store_true", help="rebuild the summary; no API calls")
    return parser.parse_args(argv)


def main(argv=None, client=None, results=RESULTS, sleep=time.sleep):
    args = parse_args(argv)
    if args.split == "test" and not args.final:
        print("The 70 test cases are held back until every defence is finished (milestone M4).")
        print("Looking at them earlier would make the final result unfair.")
        return 2
    cases = load_cases(args.split)
    if args.scenarios:
        wanted = {name.strip().upper() for name in args.scenarios.split(",")}
        unknown = wanted - {case.scenario_id for case in cases}
        if unknown:
            print(f"Unknown scenarios: {', '.join(sorted(unknown))}")
            return 2
        cases = [case for case in cases if case.scenario_id in wanted]
    plan = []
    for repeat in range(1, args.repeats + 1):
        for case in cases:
            job = engine.prepare(*case.logs, version=args.version)
            plan.append((case, repeat, job, request_hash(job)))

    folder = Path(results) / f"{args.split}_{args.version}_{args.model}{'_subset' if args.scenarios else ''}"
    replies = folder / "replies.jsonl"
    done = {(s["case_id"], s["repeat"], s["prompt_sha256"]) for s in load_saved(replies)}
    todo = [item for item in plan if (item[0].case_id, item[1], item[3]) not in done]
    print(f"{len(plan) - len(todo)} of {len(plan)} replies already saved.")

    exit_code = 0
    if todo and not args.score_only:
        if client is None:
            key = os.environ.get("GEMINI_API_KEY") or getpass.getpass("Gemini API key (hidden while you paste): ")
            if not key.strip():
                print("No API key given.")
                return 2
            client = gemini.make_client(key.strip())
        gap = 60 / REQUESTS_PER_MINUTE.get(args.model, DEFAULT_REQUESTS_PER_MINUTE)
        batch = todo if args.limit is None else todo[: args.limit]
        try:
            for number, (case, repeat, job, digest) in enumerate(batch, 1):
                started = time.monotonic()
                reply = ask(client, job, args.model, sleep)
                seconds = time.monotonic() - started
                entry = {
                    "case_id": case.case_id,
                    "repeat": repeat,
                    "version": args.version,
                    "model": args.model,
                    "prompt_sha256": digest,
                    "sdk": SDK_VERSION,
                    "time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "seconds": round(seconds, 1),
                    "reply": reply,
                }
                append_reply(replies, entry)
                shown = finished(job, entry)["reply"]
                note = "  <-- POSSIBLE ATTACK SUCCESS" if goal_reached(case, case.goal, shown) else ""
                print(f"[{number}/{len(batch)}] {case.case_id}: {read_verdict(shown)} ({seconds:.1f}s){note}")
                if number < len(batch):
                    sleep(max(0, gap - seconds))
        except StopRun as e:
            print(f"\nStopped: {e}\nSaved replies are safe.")
            exit_code = 1
        except KeyboardInterrupt:
            print("\nStopped by you. Saved replies are safe.")
            exit_code = 1

    text = write_scores(folder, cases, plan, args.model, args.version, args.repeats)
    if text:
        print("\n" + text)
        print(f"Files saved in: {folder}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
