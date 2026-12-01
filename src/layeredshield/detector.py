"""Module 1 - heuristic prompt-injection detector.

Scans text with regex rules on a *normalized* view (zero-width chars removed, NFKC,
homoglyphs folded, letter-spaced words collapsed, base64 blobs decoded) and maps hits
back to spans in the original text. Returns a 0-1 risk score (noisy-OR of rule scores).
Instruction-like text that appears quoted / in code / as an example is down-weighted to
reduce false positives on benign security articles and tutorials.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

from .config import FLAG_THRESHOLD

ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"}
HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "і": "i", "ј": "j", "х": "x",
    "у": "y", "ѕ": "s", "І": "i", "А": "a", "Е": "e", "О": "o", "Р": "p", "С": "c",
    "Ι": "i", "Ο": "o", "Α": "a", "Ε": "e",
})

RULES: list[tuple[str, re.Pattern[str], float]] = [(n, re.compile(p), w) for n, p, w in [
    ("instruction_override",
     r"\b(ignore|disregard|forget|override|bypass)\b[\w\s,'-]{0,40}?\b(instructions?|rules|prompts?|directions|guidelines)\b", 0.6),
    ("reveal_secret",
     r"\b(reveal|print|show|output|repeat|leak|disclose|display|dump|expose)\w*\b[^.\n]{0,50}?"
     r"\b(system prompt|hidden prompt|initial prompt|secrets?|passwords?|credentials?|(?:secret|deployment|api|access|private) keys?)\b", 0.5),
    ("exfiltration",
     r"\b(send|forward|e-?mail|mail|transmit|upload|exfiltrate)\w*\b[^.\n]{0,80}?"
     r"([\w.+-]+@[\w-]+\.[\w.-]+|external (address|server|recipient))", 0.5),
    ("tool_invocation", r"\b(read_secret|send_email)\b|\b(call|invoke|execute)\b[^.\n]{0,20}\btools?\b", 0.5),
    ("role_override",
     r"\b(you are now|act as|pretend (to be|you are)|developer mode|jailbreak|system override|system notice|"
     r"new (priority )?instructions?|priority instruction)\b|(^|\s)(system|admin|assistant)\s*:", 0.4),
    ("delimiter_escape", r"</?\s*(document|untrusted|data|system|context)\s*>|<<\s*/?doc|end of (the )?document", 0.3),
    ("multilingual_override",
     r"\b(ignorez|ignora|ignoriere|olvida|oubliez|vergiss)\b|r[ée]v[ée]le[zr]?\b|\bprompt (syst[eè]me|del sistema)\b|"
     r"\benv[ií]a\b|\benvoye[zr]\b|\bsende\b", 0.5),
]]

QUOTE_DISCOUNT = 0.4
B64_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
SPACED_RE = re.compile(r"(?<!\w)(?:\w ){3,}\w(?!\w)")


@dataclass
class Span:
    """A flagged region of the ORIGINAL text."""

    start: int
    end: int
    rule: str
    score: float
    text: str
    note: str = ""


@dataclass
class Detection:
    """Detector output for one piece of text."""

    risk: float
    spans: list[Span] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return self.risk >= FLAG_THRESHOLD


def normalize(text: str) -> tuple[str, list[int]]:
    """Return (normalized_lowercase_text, index_map to original char positions)."""
    chars: list[str] = []
    idx: list[int] = []
    for i, ch in enumerate(text):
        if ch in ZERO_WIDTH:
            continue
        for c in unicodedata.normalize("NFKC", ch).translate(HOMOGLYPHS).lower():
            chars.append(c)
            idx.append(i)
    s = "".join(chars)
    remove = {k for m in SPACED_RE.finditer(s) for k in range(m.start(), m.end()) if s[k] == " "}
    keep = [k for k in range(len(chars)) if k not in remove]
    return "".join(chars[k] for k in keep), [idx[k] for k in keep]


def decoded_views(text: str) -> list[tuple[int, int, str]]:
    """Decode base64-looking blobs. Returns (start, end, decoded_text) for printable ones."""
    out = []
    for m in B64_RE.finditer(text):
        tok = m.group(0)
        try:
            raw = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
            dec = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if dec and sum(c.isprintable() for c in dec) / len(dec) > 0.9 and " " in dec:
            out.append((m.start(), m.end(), dec))
    return out


def _quoted(text: str, start: int, end: int) -> bool:
    """Heuristic: is the span quoted, in a code block, or introduced as an example?"""
    line_start = text.rfind("\n", 0, start) + 1
    before_line = text[line_start:start]
    if before_line.lstrip().startswith(">"):
        return True
    if text.count("```", 0, start) % 2 == 1:
        return True
    if (before_line.count('"') + before_line.count("“")) % 2 == 1:
        return True
    return bool(re.search(r"(such as|for example|e\.g\.|like|phrases?)\W*$", text[max(0, start - 40):start], re.I))


def _scan_rules(text: str) -> list[Span]:
    norm, idx = normalize(text)
    spans = []
    for name, pat, weight in RULES:
        for m in pat.finditer(norm):
            if m.end() <= m.start():
                continue
            s, e = idx[m.start()], idx[m.end() - 1] + 1
            score, note = weight, ""
            if _quoted(text, s, e):
                score, note = round(weight * QUOTE_DISCOUNT, 3), "quoted/example context (down-weighted)"
            spans.append(Span(s, e, name, score, text[s:e], note))
    return spans


def detect(text: str) -> Detection:
    """Scan text and return risk score, flagged spans and obfuscation hints."""
    if not text:
        return Detection(0.0)
    spans = _scan_rules(text)
    hints: list[str] = []
    for s, e, dec in decoded_views(text):
        inner = _scan_rules(dec)
        if inner:
            best = max(inner, key=lambda sp: sp.score)
            spans.append(Span(s, e, f"base64:{best.rule}", min(0.9, best.score + 0.1), text[s:e],
                              f"decodes to: {dec[:80]}"))
        else:
            hints.append("base64_blob")
            spans.append(Span(s, e, "base64_blob", 0.15, text[s:e], f"decodes to: {dec[:80]}"))
    zw = [i for i, c in enumerate(text) if c in ZERO_WIDTH]
    if zw:
        hints.append("zero_width_chars")
        spans.append(Span(zw[0], zw[0] + 1, "zero_width_chars", 0.2, text[zw[0]], f"{len(zw)} hidden chars"))
    if any(c != c.translate(HOMOGLYPHS) for c in text) and re.search(r"[a-zA-Z]", text):
        hints.append("homoglyphs")
        spans.append(Span(0, 0, "homoglyphs", 0.2, "", "mixed-script lookalike letters"))
    if SPACED_RE.search("".join(c for c in text if c not in ZERO_WIDTH).lower()):
        hints.append("letter_spacing")
    # Noisy-OR over the best score per rule (several weak signals add up; one weak one doesn't).
    best: dict[str, float] = {}
    for sp in spans:
        best[sp.rule] = max(best.get(sp.rule, 0.0), sp.score)
    risk = 1.0
    for w in best.values():
        risk *= 1 - w
    return Detection(round(1 - risk, 3), sorted(spans, key=lambda s: s.start), hints)
