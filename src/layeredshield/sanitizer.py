"""Module 3 - sanitization & quarantine.

Replaces the *sentences* containing high-scoring flagged spans with "[QUARANTINED]",
keeps everything else, and keeps the original text + removed snippets for audit.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .config import SPAN_QUARANTINE
from .detector import Detection

MARKER = "[QUARANTINED]"
_BOUNDARY = ".!?\n"


@dataclass
class Sanitized:
    original: str
    sanitized: str
    quarantined: list[dict] = field(default_factory=list)  # {start, end, text, rules}


def _sentence_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    s = max(text.rfind(c, 0, start) for c in _BOUNDARY) + 1
    ends = [i for i in (text.find(c, end) for c in _BOUNDARY) if i != -1]
    e = min(ends) + 1 if ends else len(text)
    while s < start and text[s].isspace():
        s += 1
    return s, e


def sanitize(text: str, detection: Detection, threshold: float = SPAN_QUARANTINE) -> Sanitized:
    """Quarantine sentences containing spans with score >= threshold."""
    regions: list[list] = []
    for sp in detection.spans:
        if sp.score < threshold or sp.end <= sp.start:
            continue
        s, e = _sentence_bounds(text, sp.start, sp.end)
        regions.append([s, e, {sp.rule}])
    regions.sort()
    merged: list[list] = []
    for r in regions:
        if merged and r[0] <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], r[1])
            merged[-1][2] |= r[2]
        else:
            merged.append(r)
    out, pos, log = [], 0, []
    for s, e, rules in merged:
        out.append(text[pos:s])
        out.append(MARKER + ("\n" if text[s:e].endswith("\n") else " "))
        log.append({"start": s, "end": e, "text": text[s:e].strip(), "rules": sorted(rules)})
        pos = e
    out.append(text[pos:])
    return Sanitized(text, "".join(out), log)
