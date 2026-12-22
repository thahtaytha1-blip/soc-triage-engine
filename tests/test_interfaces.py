"""The app and the command line must use the same engine."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

import triage_engine
from soc_engine import engine, gemini
from soc_engine.pcap import pcap_to_csv

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def run_from_project_folder(monkeypatch):
    monkeypatch.chdir(ROOT)


def open_app():
    return AppTest.from_file(str(ROOT / "app.py"), default_timeout=60).run()


def test_app_and_command_line_send_the_same_prompt(monkeypatch, tmp_path, fake_client, sample_logs):
    monkeypatch.setattr(gemini, "make_client", lambda key: fake_client)

    app = open_app()
    app.text_input[0].set_value("fake-key").run()
    app.button[0].click().run()
    assert not app.exception and not app.error
    assert app.session_state["last_report"] == "# Report done"

    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    out = tmp_path / "reports" / "report.md"
    assert triage_engine.main(["--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == "# Report done"

    from_app, from_cli = fake_client.calls
    assert from_app == from_cli
    assert from_app["contents"] == engine.prepare(*sample_logs).prompt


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
