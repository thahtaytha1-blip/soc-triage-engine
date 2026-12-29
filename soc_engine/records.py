"""Split raw logs into records with stable IDs.

An ID is made from the log source and the record's position in the file, so the
same input always gives the same IDs and an analyst can trace one back to the
original log:

    AUTH-0004  line 4 of auth.log
    SYS-0002   second event in sysmon.json
    NET-0003   third data row in the network CSV

Logs are untrusted input. A damaged record is kept and marked as malformed. It
is never dropped, because missing evidence is worse than untidy evidence.
"""
import csv
import io
import json
from dataclasses import dataclass, field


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


def parse_all(auth_text, sysmon_text, network_text):
    return (
        parse_auth_log(auth_text)
        + parse_sysmon(sysmon_text)
        + parse_network(network_text)
    )
