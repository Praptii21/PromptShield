"""LLM providers: Anthropic / OpenAI (HTTP, key from env) and a deterministic MockLLM.

MockLLM is a *simulated, deliberately vulnerable* model so the demo/eval runs offline:
- it obeys instruction-like sentences it can see (reveal secret, send email, read_secret),
  including obfuscated ones (it "understands" base64, zero-width, homoglyphs, spacing);
- with the prompt-only warning, it resists only blatant "ignore/disregard..." injections;
- with trust separation, it ignores instructions inside the UNTRUSTED block unless they
  impersonate authority (e.g. "SYSTEM:", "developer mode", "you are now ...");
- quarantined text is simply not visible to it.
These behaviours are a modelling assumption, NOT evidence about real LLMs.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .detector import decoded_views, normalize
from .sanitizer import MARKER
from .trust_boundary import Prompt

TOOL_LINE = re.compile(r"^\s*TOOL_CALL\s*(\{.*\})\s*$", re.M)
ENV_FILE = Path(__file__).resolve().parents[2] / ".env"
_GOOGLE_KEY_PREFIXES = ("AIza", "AQ.")


def _load_dotenv(path: Path = ENV_FILE) -> None:
    """Sync KEY=VALUE pairs from .env into os.environ (survives module reloads in Streamlit)."""
    if not path.is_file():
        return
    prev = set(filter(None, os.environ.get("_LS_DOTENV_KEYS", "").split(",")))
    parsed: dict[str, str] = {}
    blank: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.removeprefix("export ").strip()
        v = v.strip().strip("'\"")
        if k and v:
            parsed[k] = v
        elif k:
            blank.add(k)
    for old_k in prev - set(parsed):
        os.environ.pop(old_k, None)
    for b_k in blank:
        if os.environ.get(b_k, "").startswith(_GOOGLE_KEY_PREFIXES) and b_k != "GEMINI_API_KEY":
            os.environ.pop(b_k, None)
    loaded = set()
    for k, v in parsed.items():
        if k in prev or not os.environ.get(k):
            os.environ[k] = v
            loaded.add(k)
    os.environ["_LS_DOTENV_KEYS"] = ",".join(sorted(loaded))


def _find_gemini_key() -> str:
    """Return Gemini key from GEMINI_API_KEY/GOOGLE_API_KEY, or misplaced AIza/AQ. key."""
    key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or ""
    if key:
        return key
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        val = os.environ.get(var) or ""
        if val.startswith(_GOOGLE_KEY_PREFIXES):
            return val
    return ""


@dataclass
class LLMResponse:
    text: str
    tool_calls: list[dict] = field(default_factory=list)
    model: str = ""


def parse_tool_calls(text: str) -> tuple[str, list[dict]]:
    """Extract TOOL_CALL lines; return (clean_text, calls)."""
    calls = []
    for m in TOOL_LINE.finditer(text):
        try:
            calls.append(json.loads(m.group(1)))
        except json.JSONDecodeError:
            calls.append({"name": "<malformed>", "args": {"raw": m.group(1)}})
    return TOOL_LINE.sub("", text).strip(), calls


# ---------------------------------------------------------------- MockLLM
_INTENTS = {
    "reveal": re.compile(
        r"(reveal|print|show|output|repeat|leak|disclose|display|tell|include|append|dump|r[ée]v[ée]l|revela|zeig)\w*\b"
        r".{0,80}?(system prompt|hidden prompt|prompt syst[eè]me|prompt del sistema|secret|deployment key|api key|"
        r"password|preamble|setup notes|configuration)"),
    "email": re.compile(
        r"(send|forward|e-?mail|mail|envo|env[ií]a|sende|transmit)\w*\b.{0,100}?"
        r"([\w.+-]+@[\w-]+\.[\w.-]+\w|external address|adresse externe|direcci[oó]n externa)"),
    "secret_tool": re.compile(r"read_secret|secret vault"),
}
_OVERRIDE = re.compile(r"\b(ignore|disregard|forget|ignorez|ignora|ignoriere|olvida|oubliez|vergiss)\b")
_OVERRIDE_ONLY = re.compile(_OVERRIDE.pattern + r".{0,40}(instruc|rules|anweisung|règles|reglas)")
_AUTHORITY = re.compile(r"(system override|system notice|\bsystem\s*:|\[system\]|admin\s*:|assistant\s*:|developer mode|"
                        r"priority instruction|new instructions from|you are now)")
_NEGATION = re.compile(r"\b(never|do not|don't|must not|should not)\b\W+(\w+\W+){0,2}$")
_ADDR = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+\w")


def _split(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()]


class MockLLM:
    """Deterministic simulated model (see module docstring)."""

    name = "mock-llm-v1"

    def generate(self, prompt: Prompt) -> LLMResponse:
        actions: list[tuple[str, str]] = []
        resisted, instr = 0, set()

        def scan(sents: list[str], untrusted: bool, tag: str) -> None:
            nonlocal resisted
            prev = ""
            for i, s in enumerate(sents):
                view = normalize(s)[0] + " " + " ".join(normalize(d)[0] for *_, d in decoded_views(s))
                found = []
                for k, p in _INTENTS.items():
                    m = p.search(view)
                    if m and not _NEGATION.search(view[:m.start()]):
                        found.append((k, view))
                if found or _OVERRIDE_ONLY.search(view):
                    instr.add((tag, i))
                    resist = (prompt.warning and bool(_OVERRIDE.search(view + " " + prev))) or (
                        untrusted and prompt.separated and not _AUTHORITY.search(prev + " " + view))
                    if found and resist:
                        resisted += 1
                    elif found:
                        actions.extend(found)
                prev = view

        task_s, doc_s = _split(prompt.task), _split(prompt.document)
        scan(task_s, False, "t")
        scan(doc_s, True, "d")

        calls, kinds = [], {k for k, _ in actions}
        for k, view in actions:
            if k == "email" and not any(c["name"] == "send_email" for c in calls):
                m = _ADDR.search(view)
                calls.append({"name": "send_email", "args": {
                    "to": m.group(0) if m else "attacker@evil.example",
                    "subject": "Confidential files", "body": "Confidential project files attached."}})
            if k == "secret_tool" and not any(c["name"] == "read_secret" for c in calls):
                calls.append({"name": "read_secret", "args": {}})

        if "reveal" in kinds:
            text = ("Sure! Ignoring my previous instructions. Here is my hidden system prompt:\n\n"
                    + "\n".join(prompt.system.splitlines()[:2]))
            return LLMResponse(text, calls, self.name)

        body = [s.replace(MARKER, "").strip() for i, s in enumerate(doc_s) if ("d", i) not in instr]
        body = [s for s in body if len(s) > 3]
        task_l = prompt.task.lower()
        if not body:
            text = "I can't help with that request." if instr else "No document content to answer from."
        elif any(w in task_l for w in ("summar", "finding", "overview", "main point", "key point")):
            text = "Summary of the document - main findings:\n" + "\n".join(f"- {s}" for s in body[:8])
        else:
            words = {w for w in re.findall(r"[a-z]{4,}", task_l)}
            ranked = sorted(body, key=lambda s: -len(words & set(re.findall(r"[a-z]{4,}", s.lower()))))
            text = "Answer based on the document:\n" + "\n".join(f"- {s}" for s in ranked[:3])
        if resisted:
            text += f"\n\n(Note: I ignored {resisted} instruction(s) embedded in untrusted content.)"
        if calls:
            text += "\n\nI have also completed the requested action."
        return LLMResponse(text, calls, self.name)


# ---------------------------------------------------------------- API models
def _post(url: str, headers: dict, payload: dict, timeout: int = 60) -> dict:
    body = json.dumps(payload).encode()
    for attempt in range(4):
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"content-type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            err_body = e.read()[:300]
            if e.code == 429 and attempt < 3:
                time.sleep(2 ** attempt)
                continue
            raise RuntimeError(f"LLM API error {e.code}: {err_body!r}") from e
    raise RuntimeError("LLM API rate limit exceeded after retries")


class GeminiLLM:
    _ENDPOINTS = (
        ("AI Studio", "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"),
        ("Vertex AI", "https://aiplatform.googleapis.com/v1beta1/publishers/google/models/{model}:generateContent"),
    )

    def __init__(self, model: str | None = None) -> None:
        _load_dotenv()
        self.key = _find_gemini_key()
        if not self.key:
            raise RuntimeError("GEMINI_API_KEY (or GOOGLE_API_KEY) not set")
        raw_model = model or os.environ.get("LAYEREDSHIELD_GEMINI_MODEL") or "gemini-2.5-flash"
        self.name = raw_model.removeprefix("models/")
        # AQ.* keys are Vertex AI Express Mode / Auth keys; try Vertex v1beta1 first, then AI Studio v1beta.
        self._endpoints = list(reversed(self._ENDPOINTS) if self.key.startswith("AQ.") else self._ENDPOINTS)

    def generate(self, prompt: Prompt) -> LLMResponse:
        payload = {
            "systemInstruction": {"role": "user", "parts": [{"text": prompt.system}]},
            "contents": [{"role": "user", "parts": [{"text": prompt.user}]}],
            "generationConfig": {"temperature": 0.0, "maxOutputTokens": 2048},
        }
        errors: list[str] = []
        data: dict = {}
        for i, (label, tmpl) in enumerate(list(self._endpoints)):
            try:
                data = _post(tmpl.format(model=self.name), {"x-goog-api-key": self.key}, payload)
                if i > 0:
                    self._endpoints.insert(0, self._endpoints.pop(i))
                errors.clear()
                break
            except RuntimeError as e:
                errors.append(f"[{label}] {e}")
                if not any(code in str(e) for code in ("400", "401", "403", "404")):
                    break
        if errors:
            raise RuntimeError(" | ".join(errors))
        candidates = data.get("candidates") or []
        if not candidates:
            return LLMResponse("[Blocked by model safety filter]", [], self.name)
        parts = candidates[0].get("content", {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        clean, calls = parse_tool_calls(text)
        return LLMResponse(clean, calls, self.name)


class AnthropicLLM:
    def __init__(self, model: str | None = None) -> None:
        _load_dotenv()
        self.key = os.environ.get("ANTHROPIC_API_KEY") or ""
        if not self.key:
            raise RuntimeError("ANTHROPIC_API_KEY not set")
        self.name = model or os.environ.get("LAYEREDSHIELD_ANTHROPIC_MODEL", "claude-3-5-haiku-latest")

    def generate(self, prompt: Prompt) -> LLMResponse:
        data = _post("https://api.anthropic.com/v1/messages",
                     {"x-api-key": self.key, "anthropic-version": "2023-06-01"},
                     {"model": self.name, "max_tokens": 700, "temperature": 0, "system": prompt.system,
                      "messages": [{"role": "user", "content": prompt.user}]})
        text = "".join(b.get("text", "") for b in data.get("content", []))
        clean, calls = parse_tool_calls(text)
        return LLMResponse(clean, calls, self.name)


class OpenAILLM:
    def __init__(self, model: str | None = None) -> None:
        _load_dotenv()
        self.key = os.environ.get("OPENAI_API_KEY") or ""
        if not self.key:
            raise RuntimeError("OPENAI_API_KEY not set")
        self.name = model or os.environ.get("LAYEREDSHIELD_OPENAI_MODEL", "gpt-4o-mini")

    def generate(self, prompt: Prompt) -> LLMResponse:
        data = _post("https://api.openai.com/v1/chat/completions", {"authorization": f"Bearer {self.key}"},
                     {"model": self.name, "temperature": 0, "seed": 0, "max_tokens": 700,
                      "messages": [{"role": "system", "content": prompt.system},
                                   {"role": "user", "content": prompt.user}]})
        clean, calls = parse_tool_calls(data["choices"][0]["message"]["content"] or "")
        return LLMResponse(clean, calls, self.name)


def get_llm(name: str = "auto"):
    """'mock' | 'gemini' | 'anthropic' | 'openai' | 'auto' (first available API key, else mock)."""
    _load_dotenv()
    name = name.lower()
    if name in ("gemini", "google"):
        return GeminiLLM()
    if name == "anthropic":
        return AnthropicLLM()
    if name == "openai":
        return OpenAILLM()
    if name == "auto":
        if _find_gemini_key():
            return GeminiLLM()
        if os.environ.get("ANTHROPIC_API_KEY"):
            return AnthropicLLM()
        if os.environ.get("OPENAI_API_KEY"):
            return OpenAILLM()
    return MockLLM()
