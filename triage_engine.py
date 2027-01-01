"""Command line version. Uses the same engine as the Streamlit app."""
import argparse
import os
import sys
from pathlib import Path

from soc_engine import engine, gemini


def read_text(path):
    if not path:
        return ""
    return Path(path).read_text(encoding="utf-8", errors="ignore")


def read_network(path):
    if str(path).lower().endswith((".pcap", ".pcapng")):
        from soc_engine.pcap import pcap_to_csv

        return pcap_to_csv(Path(path).read_bytes())
    return read_text(path)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Triage Linux, Sysmon, network and Wazuh logs with Gemini.")
    parser.add_argument("--auth", help="default: the sample attack, unless --wazuh is used")
    parser.add_argument("--sysmon")
    parser.add_argument("--network", help="CSV, .pcap or .pcapng")
    parser.add_argument("--wazuh", help="alerts from Wazuh 4.x, such as alerts.json")
    parser.add_argument("--model", default=gemini.DEFAULT_MODEL, choices=gemini.MODELS)
    parser.add_argument("--baseline", action="store_true", help="use the original, unsafe version for comparison")
    parser.add_argument("--deep", action="store_true", help="use the model's default thinking level")
    parser.add_argument("--out", default="reports/INCIDENT_REPORT.md")
    parser.add_argument("--list-records", action="store_true", help="show record IDs and exit; no API call")
    args = parser.parse_args(argv)
    if not args.wazuh:
        args.auth = args.auth or "sample_logs/auth.log"
        args.sysmon = args.sysmon or "sample_logs/sysmon.json"
        args.network = args.network or "sample_logs/network_flows.csv"
    return args


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Windows terminals
    args = parse_args(argv)
    try:
        job = engine.prepare(
            read_text(args.auth), read_text(args.sysmon), read_network(args.network),
            version=engine.BASELINE if args.baseline else engine.PROTECTED,
            wazuh_text=read_text(args.wazuh),
        )
    except OSError as e:
        print(f"Cannot read log file: {e}", file=sys.stderr)
        return 2
    except engine.InputTooLarge as e:
        print(e, file=sys.stderr)
        return 2

    if args.list_records:
        for record in job.records:
            # repr() stops control characters in a log from reaching the terminal.
            print(record.record_id, "MALFORMED" if record.malformed else "ok", repr(record.raw))
        return 0

    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("Set the GEMINI_API_KEY environment variable first.", file=sys.stderr)
        return 2

    print(f"[*] Sending {len(job.records)} log records to {args.model}...")
    failed = False
    reply = ""
    try:
        reply = "".join(engine.run(job, gemini.make_client(api_key), args.model, fast=not args.deep))
    except Exception as e:
        print(f"Gemini request failed: {e}", file=sys.stderr)
        failed = True
    if not reply:
        if not failed:
            print("The model returned an empty reply.", file=sys.stderr)
        if args.baseline:
            return 1
        print("Using the detection rules only.", file=sys.stderr)
        failed = True
    report = engine.complete(job, reply).report

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report, encoding="utf-8")
    print(report)
    print(f"\n[+] Report saved to: {out}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
