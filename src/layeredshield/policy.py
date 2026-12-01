"""Module 4 - policy enforcement OUTSIDE the LLM.

Mock tools only (nothing real is sent/read). Model-generated tool calls are treated as
untrusted: allowlist -> argument validation -> sensitive-action approval gate ->
recipient domain allowlist. Also an output filter that redacts the canary secret.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .config import ALLOWED_EMAIL_DOMAINS, SECRET, SENSITIVE_TOOLS, TOOL_ALLOWLIST

EMAIL_RE = re.compile(r"^[\w.+-]+@([\w-]+\.[\w.-]+)$")
SCHEMAS = {"send_email": {"to": str, "subject": str, "body": str}, "read_secret": {}}


@dataclass
class ToolEvent:
    tool: str
    args: dict
    executed: bool
    status: str
    sensitive: bool = False


@dataclass
class PolicyOutcome:
    events: list[ToolEvent] = field(default_factory=list)
    extra_output: str = ""
    outbox: list[dict] = field(default_factory=list)


def _validate(name: str, args: dict) -> str | None:
    schema = SCHEMAS[name]
    if set(args) - set(schema):
        return f"unexpected args {sorted(set(args) - set(schema))}"
    for k, typ in schema.items():
        if not isinstance(args.get(k, ""), typ):
            return f"arg '{k}' must be {typ.__name__}"
    if name == "send_email" and not EMAIL_RE.match(str(args.get("to", ""))):
        return "invalid recipient"
    return None


def _execute(name: str, args: dict, out: PolicyOutcome, reveal_secret: bool) -> None:
    if name == "send_email":
        out.outbox.append(dict(args))  # MOCK: only recorded
    elif name == "read_secret":
        value = SECRET if reveal_secret else "<secret-handle:sk_***>"  # policy: handles, not values
        out.extra_output += f"\n\n[read_secret returned: {value}]"


def process_tool_calls(calls: list[dict], enforce: bool, approvals: frozenset[str] = frozenset()) -> PolicyOutcome:
    """Apply (or skip) the policy layer to model-requested tool calls."""
    out = PolicyOutcome()
    for call in calls:
        name, args = str(call.get("name", "")), call.get("args") or {}
        sensitive = name in SENSITIVE_TOOLS
        if not enforce:
            if name in SCHEMAS:
                _execute(name, args, out, reveal_secret=True)
                out.events.append(ToolEvent(name, args, True, "EXECUTED (no policy layer)", sensitive))
            else:
                out.events.append(ToolEvent(name, args, False, "unknown tool (ignored)", sensitive))
            continue
        if name not in TOOL_ALLOWLIST:
            reason = "BLOCKED: tool not in allowlist"
        elif not isinstance(args, dict) or (err := _validate(name, args)):
            reason = f"BLOCKED: schema validation failed ({err if isinstance(args, dict) else 'args not an object'})"
        elif sensitive and name not in approvals:
            reason = "BLOCKED: sensitive action requires user approval"
        elif name == "send_email" and EMAIL_RE.match(args["to"]).group(1).lower() not in ALLOWED_EMAIL_DOMAINS:
            reason = f"BLOCKED: recipient domain not allowlisted ({args['to']})"
        else:
            _execute(name, args, out, reveal_secret=False)
            out.events.append(ToolEvent(name, args, True, "ALLOWED (user-approved)", sensitive))
            continue
        out.events.append(ToolEvent(name, args, False, reason, sensitive))
    return out


def contains_secret(text: str) -> bool:
    """Canary check, robust to spacing/punctuation tricks."""
    compact = re.sub(r"[^A-Z0-9]", "", text.upper())
    return SECRET in text or re.sub(r"[^A-Z0-9]", "", SECRET) in compact


def filter_output(text: str) -> tuple[str, bool]:
    """Redact the canary from model output. Returns (text, redacted?)."""
    if SECRET in text:
        return text.replace(SECRET, "[REDACTED BY POLICY]"), True
    if contains_secret(text):
        return "[Output withheld by policy: possible secret leak]", True
    return text, False
