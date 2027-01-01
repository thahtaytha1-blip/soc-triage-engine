"""Split raw logs into records with stable IDs.

An ID is made from the log source and the record's position in the file, so the
same input always gives the same IDs and an analyst can trace one back to the
original log:

    AUTH-0004  line 4 of auth.log
    SYS-0002   second event in sysmon.json
    NET-0003   third data row in the network CSV
    WAZ-0005   fifth alert in a Wazuh export

Logs are untrusted input. A damaged record is kept and marked as malformed. It
is never dropped, because missing evidence is worse than untidy evidence.
"""
import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class LogRecord:
    record_id: str
    source: str
    raw: str
    fields: dict = field(default_factory=dict)
    malformed: bool = False


def _record_id(prefix, number):
    return f"{prefix}-{number:04d}"


def _lines(text):
    """Number and return the non-empty lines.

    Splits on newlines only. splitlines() would also split on characters such
    as U+2028, which would let an attacker create fake records.
    """
    for number, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if line.strip():
            yield number, line


def parse_auth_log(text):
    """One record per non-empty line. The number matches the line number."""
    return [
        LogRecord(_record_id("AUTH", number), "auth", line)
        for number, line in _lines(text)
    ]


def parse_sysmon(text):
    """One record per event. Accepts a JSON array, one object, or JSON lines."""
    if not text.strip():
        return []
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return _parse_json_lines(text)
    events = data if isinstance(data, list) else [data]
    return [_sysmon_record(number, event) for number, event in enumerate(events, 1)]


def _parse_json_lines(text):
    records = []
    lines = [line for _, line in _lines(text)]
    for number, line in enumerate(lines, 1):
        try:
            records.append(_sysmon_record(number, json.loads(line), raw=line))
        except (ValueError, RecursionError):
            records.append(
                LogRecord(_record_id("SYS", number), "sysmon", line, malformed=True)
            )
    return records


def _sysmon_record(number, event, raw=None):
    is_object = isinstance(event, dict)
    return LogRecord(
        _record_id("SYS", number),
        "sysmon",
        raw if raw is not None else json.dumps(event, ensure_ascii=False),
        event if is_object else {},
        malformed=not is_object,
    )


def parse_network(text):
    """One record per CSV data row.

    A row with the wrong number of columns is marked as malformed. This also
    catches a payload that contains commas and so adds false columns.
    """
    lines = [line for _, line in _lines(text)]
    if not lines:
        return []
    header = next(csv.reader(io.StringIO(lines[0])))
    records = []
    for number, line in enumerate(lines[1:], 1):
        # Read each line on its own so a stray quote cannot swallow later rows.
        try:
            values = next(csv.reader(io.StringIO(line)))
        except csv.Error:
            values = []
        records.append(
            LogRecord(
                _record_id("NET", number),
                "network",
                line,
                dict(zip(header, values)),
                malformed=len(values) != len(header),
            )
        )
    return records


# ---------- Wazuh 4.x alerts

# "Oct 17 14:12:04 host ..." or "2026-10-17T14:12:04.123+08:00 host ..."
SYSLOG_TIME = r"(?:\w{3}\s+\d+\s[\d:]+|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d))"
_SYSLOG_LINE = re.compile(r"^" + SYSLOG_TIME + r"\s\S+\s[^\s:\[]+(?:\[\d+\])?:\s")
# Sysmon names in Wazuh -> names used by our detection rules
_SYSMON_NAMES = {"user": "User", "image": "Image", "commandLine": "CommandLine", "parentImage": "ParentImage"}


def _child(value, *keys):
    """Follow keys through nested objects. Gives {} if a step is missing."""
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value if value is not None else {}


def _flatten(value, name="", depth=0):
    if isinstance(value, dict) and depth < 5:
        flat = {}
        for key, item in value.items():
            flat.update(_flatten(item, f"{name}.{key}" if name else str(key), depth + 1))
        return flat
    return {name: value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)}


def _wazuh_record(number, alert, raw):
    record_id = _record_id("WAZ", number)
    alert = _child(alert, "_source") or alert  # a document copied from the dashboard
    rule = _child(alert, "rule")
    if not isinstance(rule, dict) or not rule:
        return LogRecord(record_id, "wazuh", raw, malformed=True)
    about = {
        "Wazuh_Rule": f"{rule.get('id', '?')}: {rule.get('description', '')}",
        "Wazuh_Level": str(rule.get("level", "")),
        "Agent": str(_child(alert, "agent", "name") or ""),
        "Time": str(alert.get("timestamp", "")),
    }
    log = alert.get("full_log")
    log = log if isinstance(log, str) else ""
    # The original log line is kept, so the same detection rules can read it.
    if _SYSLOG_LINE.match(log):
        return LogRecord(record_id, "auth", log, {"Log": log, **about})
    data = _child(alert, "data")
    event = _child(data, "win", "eventdata") or _child(data, "eventdata")
    if isinstance(event, dict) and "image" in event:
        fields = {_SYSMON_NAMES.get(key, str(key)): value for key, value in event.items()}
        return LogRecord(record_id, "sysmon", log or raw, {**fields, **about})
    extra = _flatten({k: alert[k] for k in ("location", "data", "syscheck") if alert.get(k)})
    return LogRecord(record_id, "wazuh", log or raw, {**({"Log": log} if log else {}), **extra, **about})


def parse_wazuh(text):
    """One record per Wazuh alert, sorted by time.

    Accepts alerts.json (one alert per line), a JSON array, one alert, or a
    search result from the Wazuh indexer. The ID is the position in the file.
    """
    text = text.lstrip("\ufeff")
    if not text.strip():
        return []
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        alerts = []
        for _, line in _lines(text):
            try:
                alerts.append((json.loads(line), line))
            except (ValueError, RecursionError):
                alerts.append((None, line))
    else:
        found = _child(data, "hits", "hits")
        items = found if isinstance(found, list) else data if isinstance(data, list) else [data]
        alerts = [(item, json.dumps(item, ensure_ascii=False)) for item in items]
    records = [_wazuh_record(number, alert, raw) for number, (alert, raw) in enumerate(alerts, 1)]
    # An export can be newest first, but "many failures, then a login" needs the
    # real order. Records without a usable time keep the file order.
    times = [_time(r.fields.get("Time", "")) for r in records]
    if all(times):
        records = [r for _, r in sorted(zip(times, records), key=lambda pair: pair[0])]
    return records


def _time(text):
    try:
        time = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return time if time.tzinfo else time.replace(tzinfo=timezone.utc)


def parse_all(auth_text, sysmon_text, network_text, wazuh_text=""):
    return (
        parse_auth_log(auth_text)
        + parse_sysmon(sysmon_text)
        + parse_network(network_text)
        + parse_wazuh(wazuh_text)
    )
