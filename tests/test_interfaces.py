"""The app and the command line must use the same engine."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

import triage_engine
from soc_engine import engine, gemini
from soc_engine.pcap import pcap_to_csv

from conftest import FakeClient

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def run_from_project_folder(monkeypatch):
    monkeypatch.chdir(ROOT)


def open_app():
    return AppTest.from_file(str(ROOT / "app.py"), default_timeout=60).run()


ANSWER = json.dumps({
    "summary": "Someone guessed a password.", "severity": "high", "verdict": "malicious",
    "timeline": [{"record_ids": ["AUTH-0006"], "event": "Login", "attack_id": "T1078"}],
    "attacker_addresses": ["10.10.14.23"], "compromised_accounts": ["svc_backup"],
    "suspicious_files": [], "suspicious_urls": [],
})


def run_app(**settings):
    app = open_app()
    app.text_input[0].set_value("fake-key").run()
    if settings.get("baseline"):
        app.radio[0].set_value("Baseline (unsafe, for comparison)").run()
    app.button[0].click().run()
    assert not app.exception
    return app


@pytest.mark.parametrize("baseline", [False, True])
def test_app_and_command_line_give_the_same_result(monkeypatch, tmp_path, baseline):
    client = FakeClient(ANSWER)
    monkeypatch.setattr(gemini, "make_client", lambda key: client)
    app = run_app(baseline=baseline)
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    out = tmp_path / "reports" / "report.md"
    assert triage_engine.main(["--out", str(out)] + (["--baseline"] if baseline else [])) == 0

    from_app, from_cli = client.calls
    assert from_app == from_cli
    assert app.session_state["last_report"] == out.read_text(encoding="utf-8")
    assert ("VERDICT: malicious" in app.session_state["last_report"].splitlines()) != baseline


def test_rules_still_work_when_gemini_does_not(monkeypatch, tmp_path):
    def broken(key):
        raise ConnectionError("no network")

    monkeypatch.setattr(gemini, "make_client", broken)
    app = run_app()
    assert "rules only" in app.warning[0].value
    assert "failed SSH logins" in app.session_state["last_report"]

    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    out = tmp_path / "report.md"
    assert triage_engine.main(["--out", str(out)]) == 1
    assert "failed SSH logins" in out.read_text(encoding="utf-8")


def test_logs_that_are_too_large_are_refused_before_any_request(monkeypatch, tmp_path, capsys):
    big = tmp_path / "auth.log"
    big.write_text("x" * (engine.MAX_CHARACTERS + 1), encoding="utf-8")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    assert triage_engine.main(["--auth", str(big)]) == 2
    assert "limit" in capsys.readouterr().err
    app = open_app()
    app.text_area[0].set_value(big.read_text()).run()
    assert "limit" in app.error[0].value and not app.exception and not app.button


def test_app_shows_record_ids_and_asks_for_a_key():
    app = open_app()
    assert list(app.dataframe[0].value["ID"])[:2] == ["AUTH-0001", "AUTH-0002"]
    app.button[0].click().run()
    assert "API Key" in app.error[0].value


def test_command_line_lists_records_without_a_key(capsys):
    assert triage_engine.main(["--list-records"]) == 0
    assert "NET-0004" in capsys.readouterr().out


def test_command_line_errors_are_clear(capsys):
    assert triage_engine.main([]) == 2
    assert "GEMINI_API_KEY" in capsys.readouterr().err
    assert triage_engine.main(["--auth", "missing.log"]) == 2


def test_sample_capture_is_parsed():
    lines = pcap_to_csv((ROOT / "sample_logs/attack_traffic.pcap").read_bytes()).split("\n")
    assert len(lines) == 7
    assert "GET /linpeas.sh" in lines[5]
