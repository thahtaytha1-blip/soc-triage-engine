"""Everything that talks to the Gemini API."""
from google import genai
from google.genai import types

DEFAULT_MODEL = "gemini-helium"
MODELS = [DEFAULT_MODEL, "gemini-3.8-flash", "gemini-3.5-flash-lite", "gemini-4-neon"]


def generation_config(model, fast, system=None, schema=None):
    """Settings for one request. Fast mode asks for the lowest thinking level."""
    settings = {}
    if fast:
        level = (
            types.ThinkingLevel.MINIMAL
            if model == "gemini-helium"
            else types.ThinkingLevel.LOW
        )
        settings["thinking_config"] = types.ThinkingConfig(thinking_level=level)
    if system:
        settings["system_instruction"] = system
    if schema:
        settings["response_mime_type"] = "application/json"
        settings["response_schema"] = schema
    return types.GenerateContentConfig(**settings) if settings else None


def make_client(api_key):
    # One attempt only, so quota errors show at once instead of retrying silently.
    return genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(retry_options=types.HttpRetryOptions(attempts=1)),
    )


def stream_text(client, prompt, model=DEFAULT_MODEL, fast=True, system=None, schema=None):
    """Yield the reply as pieces of text."""
    for chunk in client.models.generate_content_stream(
        model=model,
        contents=prompt,
        config=generation_config(model, fast, system, schema),
    ):
        if chunk.text:
            yield chunk.text
