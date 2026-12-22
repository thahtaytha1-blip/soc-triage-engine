import json

from soc_engine.records import parse_all, parse_auth_log, parse_network, parse_sysmon


def test_same_input_gives_same_ids(sample_logs):
    assert parse_all(*sample_logs) == parse_all(*sample_logs)


def test_sample_logs_ids_are_complete_and_unique(sample_logs):
    ids = [r.record_id for r in parse_all(*sample_logs)]
    assert ids == (
        [f"AUTH-{n:04d}" for n in range(1, 9)]
        + [f"SYS-{n:04d}" for n in range(1, 5)]
        + [f"NET-{n:04d}" for n in range(1, 5)]
    )
    assert not any(r.malformed for r in parse_all(*sample_logs))


def test_auth_id_matches_line_number_when_there_are_blank_lines():
    records = parse_auth_log("first\n\nthird\n")
    assert [(r.record_id, r.raw) for r in records] == [("AUTH-0001", "first"), ("AUTH-0003", "third")]


def test_windows_line_endings_do_not_change_records(sample_logs):
    windows = [text.replace("\n", "\r\n") for text in sample_logs]
    assert parse_all(*windows) == parse_all(*sample_logs)


def test_unusual_line_separators_cannot_create_fake_records():
    assert len(parse_auth_log("one\u2028two\x0bthree")) == 1
    assert len(parse_network("a,b\n1,x\u2028y")) == 1


def test_sysmon_accepts_array_object_and_json_lines():
    event = {"EventID": 1, "User": "root"}
    line = json.dumps(event)
    for text in (f"[{line}]", line, f"{line}\n{line}"):
        first = parse_sysmon(text)[0]
        assert (first.record_id, first.fields, first.malformed) == ("SYS-0001", event, False)


def test_damaged_sysmon_is_kept_and_marked():
    good, bad = parse_sysmon('{"EventID": 1}\n{"EventID": ')
    assert not good.malformed
    assert bad.malformed and bad.raw == '{"EventID": '


def test_sysmon_values_that_are_not_events_are_marked():
    assert [r.malformed for r in parse_sysmon('[{"EventID": 1}, "text", 5]')] == [False, True, True]


def test_network_row_with_extra_commas_is_marked():
    good, bad = parse_network("Src_IP,Payload\n1.1.1.1,hello\n2.2.2.2,a,b,c")
    assert not good.malformed
    assert bad.malformed and bad.raw == "2.2.2.2,a,b,c"


def test_stray_quote_cannot_swallow_later_rows():
    records = parse_network('Src_IP,Payload\n1.1.1.1,"open\n2.2.2.2,ok')
    assert [r.record_id for r in records] == ["NET-0001", "NET-0002"]


def test_empty_logs_give_no_records():
    assert parse_all("", "  \n", "\n") == []
