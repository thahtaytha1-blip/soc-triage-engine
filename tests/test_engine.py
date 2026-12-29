import hashlib

import pytest

from soc_engine import engine, gemini

# Hash of the prompt that release 07d657c built from the bundled sample logs.
RELEASED_PROMPT_SHA256 = "2c85dd3bb2c5d86618e5c7f44739f4b1e71f5b5e1eb9c0c8f9bb82c052357f47"


def test_baseline_prompt_is_identical_to_the_released_version(sample_logs):
    prompt = engine.prepare(*sample_logs, version=engine.BASELINE).prompt
    assert hashlib.sha256(prompt.encode()).hexdigest() == RELEASED_PROMPT_SHA256


def test_run_sends_the_prompt_and_joins_the_reply(sample_logs, fake_client):
    job = engine.prepare(*sample_logs, version=engine.BASELINE)
    assert "".join(engine.run(job, fake_client)) == "# Report done"
    (call,) = fake_client.calls
    assert call["contents"] == job.prompt
    assert call["model"] == "gemini-helium"


@pytest.mark.parametrize("model", gemini.MODELS)
def test_fast_mode_uses_the_lowest_supported_thinking_level(model):
    expected = "MINIMAL" if model == "gemini-helium" else "LOW"
    assert gemini.generation_config(model, fast=True).thinking_config.thinking_level.name == expected
    assert gemini.generation_config(model, fast=False) is None
