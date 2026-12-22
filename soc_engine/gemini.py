"""Everything that talks to the Gemini API."""
from google import genai
from google.genai import types

DEFAULT_MODEL = "gemini-helium"
MODELS = [DEFAULT_MODEL, "gemini-3.8-flash", "gemini-3.5-flash-lite", "gemini-4-neon"]


def generation_config(model, fast):
    """Fast mode asks for the lowest thinking level the model supports."""
    if not fast:
        return None
    level = (
        types.ThinkingLevel.MINIMAL
        if model == "gemini-helium"
        else types.ThinkingLevel.LOW
    )
    return types.GenerateContentConfig(
        thinking_config=types.ThinkingConfig(thinking_level=level)
    )


def make_client(api_key):
    # One attempt only, so quota errors show at once instead of retrying silently.
    return genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(retry_options=types.HttpRetryOptions(attempts=1)),
    )


def stream_text(client, prompt, model=DEFAULT_MODEL, fast=True):
    """Yield the reply as pieces of text."""
    for chunk in client.models.generate_content_stream(
        model=model, contents=prompt, config=generation_config(model, fast)
    ):
        if chunk.text:
            yield chunk.text
