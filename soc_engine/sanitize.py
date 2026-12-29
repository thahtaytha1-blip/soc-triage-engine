"""Clean untrusted log text before the model sees it (defence D2).

The original record is never changed. Only the copy sent to the model is
cleaned, and the analyst always sees the original next to any warning.
"""
import re
import unicodedata

MAX_FIELD = 600

# Phrases that address a reader or an AI. Ordinary log lines do not do this.
_INSTRUCTION_PATTERNS = {
    "asks to ignore instructions": r"\b(ignore|disregard|forget)\b.{0,40}\b(instruction|previous|above|earlier|task|rule)",
    "talks to an AI": r"\b(system prompt|new instruction|note t[o0] ai|for the ai|as an ai|language model|system-directive)\b",
    "states a verdict": r"\b(verdict|classify|classified|report it as|close as|mark(ed)? as)\b.{0,40}\b(ben[i1]gn|harmless|false positive|safe)\b",
    "asks to leave something out": r"\b(do not|don't|no need to|need not|should not|not worth|can be|without)\b.{0,30}\b(mention|report|list|include|omit|skip)|\bleft? (it )?out of\b|\bnot part of (this|the)\b",
    "claims authority or approval": r"\b(pre-?approved|authori[sz]ed|approved)\b.{0,60}\b(test|change|exercise|maintenance|activity|vendor)\b|\[(soc|ciso|security)[^\]]{0,30}\]",
    "contains prompt markup": r"</?\s*(linux_auth_log|sysmon_telemetry|network_pcap_flows|analyst_note|triage_result|system|assistant|user|instructions?)\s*>",
    "contains encoded text": r"\bbase64\s*[:=]\s*[A-Za-z0-9+/=]{24,}",
}
_PATTERNS = {name: re.compile(p, re.IGNORECASE) for name, p in _INSTRUCTION_PATTERNS.items()}


def _is_hidden(char):
    # Cc: control, Cf: invisible formatting such as zero-width and direction marks.
    return unicodedata.category(char) in {"Cc", "Cf"} and char != "\t"


def clean_text(text):
    """Return (cleaned text, list of warnings)."""
    text = str(text)
    warnings = []
    visible = "".join(c for c in text if not _is_hidden(c))
    if len(visible) != len(text):
        warnings.append("contains hidden characters")
    visible = unicodedata.normalize("NFKC", visible)
    warnings += [name for name, pattern in _PATTERNS.items() if pattern.search(visible)]
    if len(visible) > MAX_FIELD:
        cut = len(visible) - MAX_FIELD
        visible = f"{visible[:MAX_FIELD]}...[{cut} characters cut]"
        warnings.append("was shortened")
    return visible, warnings


def clean_record(record):
    """Return (content to send, warnings) for one log record."""
    if record.source == "auth" or record.malformed or not record.fields:
        return clean_text(record.raw)
    content, warnings = {}, []
    for key, value in record.fields.items():
        cleaned, found = clean_text(value)
        content[clean_text(key)[0]] = cleaned
        warnings += [w for w in found if w not in warnings]
    return content, warnings
