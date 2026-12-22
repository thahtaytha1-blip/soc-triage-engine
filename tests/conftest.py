from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def sample_logs():
    folder = ROOT / "sample_logs"
    return tuple(
        (folder / name).read_text(encoding="utf-8")
        for name in ("auth.log", "sysmon.json", "network_flows.csv")
    )


@pytest.fixture(autouse=True)
def no_real_api(monkeypatch):
    """Tests must never reach the real API or need a key."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    def blocked(*args, **kwargs):
        raise AssertionError("A test tried to create a real Gemini client")

    monkeypatch.setattr("google.genai.Client", blocked)


class FakeClient:
    """Stands in for the Gemini client and remembers each request."""

    def __init__(self, *pieces):
        self.pieces = pieces
        self.calls = []
        self.models = self

    def generate_content_stream(self, **request):
        self.calls.append(request)
        for text in self.pieces:
            yield type("Chunk", (), {"text": text})()


@pytest.fixture
def fake_client():
    return FakeClient("# Report ", None, "done")
