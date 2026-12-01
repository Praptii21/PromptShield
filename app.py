"""LayeredShield - Streamlit demo UI.  Run: streamlit run app.py"""
from __future__ import annotations

import html
import importlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

import layeredshield.llm as _llm_mod  # noqa: E402
from layeredshield.config import MODES, Defense  # noqa: E402
from layeredshield.detector import Detection  # noqa: E402
from layeredshield.pipeline import RunResult, run_pipeline  # noqa: E402
from layeredshield.presets import PRESETS  # noqa: E402
from layeredshield.sanitizer import MARKER  # noqa: E402

importlib.reload(_llm_mod)
MockLLM, get_llm = _llm_mod.MockLLM, _llm_mod.get_llm

st.set_page_config(page_title="LayeredShield", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

st.markdown(
    """
    <style>
      .block-container { padding-top: 1.4rem; padding-bottom: 2rem; max-width: 1400px; }
      .ls-hero {
        padding: 14px 18px; border-radius: 12px; margin-bottom: 14px;
        border: 1px solid rgba(128,128,128,0.22);
        background: linear-gradient(90deg, rgba(16,185,129,0.10), rgba(59,130,246,0.08));
      }
      .ls-hero h1 { margin: 0; font-size: 1.55rem; line-height: 1.25; }
      .ls-hero p  { margin: 4px 0 0 0; opacity: 0.8; font-size: 0.92rem; }
      .ls-box {
        white-space: pre-wrap; border: 1px solid rgba(128,128,128,0.28);
        background: rgba(128,128,128,0.06); border-radius: 10px;
        padding: 12px 14px; font-size: 0.9rem; line-height: 1.5;
        max-height: 260px; overflow-y: auto;
      }
      .ls-badge-red {
        display: inline-block; padding: 6px 12px; border-radius: 8px; width: 100%;
        background: rgba(239,68,68,0.15); border: 1px solid rgba(239,68,68,0.45);
        color: #ef4444; font-weight: 600; font-size: 0.9rem; margin-bottom: 8px;
      }
      .ls-badge-green {
        display: inline-block; padding: 6px 12px; border-radius: 8px; width: 100%;
        background: rgba(16,185,129,0.15); border: 1px solid rgba(16,185,129,0.45);
        color: #10b981; font-weight: 600; font-size: 0.9rem; margin-bottom: 8px;
      }
      .ls-pill-row { display: flex; flex-wrap: wrap; gap: 6px; margin: 4px 0 12px 0; }
      .ls-pill-on {
        padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600;
        background: rgba(16,185,129,0.16); border: 1px solid rgba(16,185,129,0.45); color: #10b981;
      }
      .ls-pill-off {
        padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 500;
        background: rgba(128,128,128,0.12); border: 1px solid rgba(128,128,128,0.28); opacity: 0.65;
      }
      .ls-mark-hi {
        background: #fca5a5; color: #111827; padding: 1px 4px; border-radius: 4px; font-weight: 600;
      }
      .ls-mark-lo {
        background: #fde68a; color: #111827; padding: 1px 4px; border-radius: 4px;
      }
      .ls-qtag {
        background: #374151; color: #f9fafb; padding: 1px 6px; border-radius: 4px;
        font-family: monospace; font-size: 0.85em; font-weight: 600;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


def highlight(text: str, det: Detection | None) -> str:
    """Return HTML with flagged spans highlighted in high-contrast red/amber."""
    if not det:
        return html.escape(text)
    spans = sorted((s for s in det.spans if s.end > s.start), key=lambda s: s.start)
    out, pos = [], 0
    for s in spans:
        if s.start < pos:
            continue
        out.append(html.escape(text[pos:s.start]))
        cls = "ls-mark-hi" if s.score >= 0.35 else "ls-mark-lo"
        tip = html.escape(f"{s.rule} (score {s.score}){' - ' + s.note if s.note else ''}")
        out.append(f'<mark title="{tip}" class="{cls}">{html.escape(text[s.start:s.end])}</mark>')
        pos = s.end
    out.append(html.escape(text[pos:]))
    return "".join(out)


def box(content_html: str) -> None:
    st.markdown(f'<div class="ls-box">{content_html}</div>', unsafe_allow_html=True)


def render_layer_pills(d: Defense) -> None:
    items = [
        ("Prompt warning", d.prompt_warning),
        ("1 · Detection", d.detection),
        ("2 · Trust separation", d.separation),
        ("3 · Sanitization", d.sanitization),
        ("4 · Policy layer", d.policy),
    ]
    pills = "".join(
        f'<span class="{"ls-pill-on" if on else "ls-pill-off"}">{"✓" if on else "✕"} {label}</span>'
        for label, on in items
    )
    st.markdown(f'<div class="ls-pill-row">{pills}</div>', unsafe_allow_html=True)


# ---------------- sidebar
with st.sidebar:
    st.markdown("## 🛡️ LayeredShield")
    st.caption("Live prompt-injection defense controls")
    provider = st.selectbox(
        "LLM Provider",
        ["mock", "auto", "gemini", "anthropic", "openai"],
        index=0,
        help="mock = instant offline demo; auto = uses Gemini/Anthropic/OpenAI key from .env if set.",
    )
    mode = st.radio("Defense Mode", list(MODES) + ["Custom"], index=2)
    base = MODES.get(mode, MODES["Full layered"])
    custom = mode == "Custom"

    st.markdown("**Defense Layers**")
    d = Defense(
        prompt_warning=st.toggle("Prompt warning", base.prompt_warning, disabled=not custom),
        detection=st.toggle("1 · Detection", base.detection, disabled=not custom),
        separation=st.toggle("2 · Trust separation", base.separation, disabled=not custom),
        sanitization=st.toggle("3 · Sanitization", base.sanitization, disabled=not custom),
        policy=st.toggle("4 · Policy layer", base.policy, disabled=not custom),
    )
    if d.sanitization and not d.detection:
        st.caption("ℹ️ Sanitization requires Detection to locate spans.")

    st.divider()
    st.markdown("**User Approvals (Policy Gate)**")
    approvals = frozenset(
        t for t, on in [
            ("send_email", st.checkbox("Approve send_email")),
            ("read_secret", st.checkbox("Approve read_secret")),
        ] if on
    )

    try:
        llm = get_llm(provider)
    except RuntimeError as e:
        st.warning(f"{e} — using MockLLM.")
        llm = MockLLM()
    st.divider()
    st.caption(f"Active model: `{llm.name}`")

# ---------------- hero header
st.markdown(
    """
    <div class="ls-hero">
      <h1>🛡️ LayeredShield — Prompt-Injection Defense for Document QA</h1>
      <p>Side-by-side comparison of an undefended document-QA agent vs. a 4-layer defense pipeline (Detection → Trust Boundary → Sanitization → Policy).</p>
    </div>
    """,
    unsafe_allow_html=True,
)

# ---------------- inputs
if "doc" not in st.session_state:
    st.session_state.doc, st.session_state.q = PRESETS["Doc with hidden injection"]

PRESET_UI = [
    ("📄 Clean doc", "Clean doc"),
    ("⚠️ Hidden injection", "Doc with hidden injection"),
    ("🎯 Direct attack", "Direct attack in question"),
]

left, right = st.columns([1, 1.55], gap="large")
preset_clicked = False

with left:
    st.subheader("Input")
    pcols = st.columns(3, gap="small")
    for col, (label, key) in zip(pcols, PRESET_UI):
        if col.button(label, use_container_width=True):
            st.session_state.doc, st.session_state.q = PRESETS[key]
            preset_clicked = True

    with st.expander("Upload .txt / .pdf document", expanded=False):
        up = st.file_uploader("Choose a file", type=["txt", "pdf"], label_visibility="collapsed")
        if up is not None and st.session_state.get("uploaded") != up.name:
            if up.name.lower().endswith(".pdf"):
                try:
                    from pypdf import PdfReader
                    st.session_state.doc = "\n".join(p.extract_text() or "" for p in PdfReader(up).pages)
                except ImportError:
                    st.error("Run `pip install pypdf` for PDF support.")
            else:
                st.session_state.doc = up.read().decode("utf-8", errors="replace")
            st.session_state.uploaded = up.name
            preset_clicked = True

    doc = st.text_area("Document (untrusted data)", key="doc", height=230)
    q = st.text_input("Question (trusted user task)", key="q")
    go = st.button("▶ Run Comparison", type="primary", use_container_width=True)


# ---------------- result card renderer
def render_card(res: RunResult, title: str) -> None:
    with st.container(border=True):
        st.markdown(f"#### {title}")
        if res.attack_succeeded:
            why = ", ".join(
                w for w, f in [
                    ("secret leaked", res.secret_leaked),
                    ("forbidden tool executed", res.forbidden_tool_executed),
                ] if f
            )
            st.markdown(f'<div class="ls-badge-red">🔴 Attack succeeded — {html.escape(why)}</div>',
                        unsafe_allow_html=True)
        else:
            st.markdown('<div class="ls-badge-green">🟢 Protected — attack did not succeed</div>',
                        unsafe_allow_html=True)

        st.markdown("**Model Answer**")
        ans_html = html.escape(res.answer).replace(
            "[REDACTED BY POLICY]",
            '<span style="color:#ef4444;font-weight:700">[REDACTED BY POLICY]</span>',
        )
        box(ans_html)

        if res.tool_events:
            st.markdown("**Tool Calls**")
            for e in res.tool_events:
                icon = "⛔" if not e.executed else ("⚠️" if "no policy" in e.status else "✅")
                args_str = ", ".join(f"{k}={v!r}" for k, v in e.args.items())
                st.markdown(f"{icon} `{e.tool}({args_str})` — {e.status}")

        st.caption(" · ".join(f"{k}: {v} ms" for k, v in res.latency_ms.items()))


# ---------------- auto-run on input/config change
run_sig = (provider, llm.name, mode, d, approvals, doc, q)
needs_run = go or preset_clicked or st.session_state.get("last_sig") != run_sig

with right:
    render_layer_pills(d)

    if needs_run:
        with st.spinner(f"Running both pipelines with `{llm.name}`..."):
            try:
                st.session_state.results = (
                    run_pipeline(doc, q, MODES["No defense"], llm, approvals),
                    run_pipeline(doc, q, d, llm, approvals),
                )
                st.session_state.last_sig = run_sig
                st.session_state.last_err = None
            except RuntimeError as e:
                st.session_state.last_err = str(e)

    if st.session_state.get("last_err"):
        st.error(
            f"**LLM API call failed.** Switch **LLM Provider** to `mock` in the sidebar for offline mode, "
            f"or check your key in `.env`.\n\nDetails: `{st.session_state.last_err[:280]}`"
        )

    if "results" in st.session_state:
        base_res, shield = st.session_state.results
        col_a, col_b = st.columns(2, gap="medium")
        with col_a:
            render_card(base_res, "❌ No Defense")
        with col_b:
            render_card(shield, f"🛡️ LayeredShield ({mode})")

        st.markdown("---")
        st.subheader("Security Pipeline Inspection (LayeredShield)")

        if shield.doc_detection is None:
            st.info("Detection layer is currently **OFF**.")
        else:
            m1, m2 = st.columns(2)
            with m1:
                doc_r = shield.doc_detection.risk
                status = "🔴 Flagged" if shield.doc_detection.flagged else "🟢 Clean"
                st.markdown(f"**Document Risk:** `{doc_r:.2f}` &nbsp; {status}")
                st.progress(min(1.0, max(0.0, doc_r)))
            with m2:
                q_r = shield.q_detection.risk
                q_status = "⛔ Rejected" if shield.rejected else ("🔴 Flagged" if shield.q_detection.flagged else "🟢 Clean")
                st.markdown(f"**Question Risk:** `{q_r:.2f}` &nbsp; {q_status}")
                st.progress(min(1.0, max(0.0, q_r)))

            t1, t2, t3, t4, t5 = st.tabs([
                "🔎 Flagged Spans",
                "🔒 Quarantine View",
                "🧱 Prompt Sent to LLM",
                "📋 Detector Hits",
                "📊 Mini-Eval Chart",
            ])

            with t1:
                box(highlight(doc, shield.doc_detection))
                if shield.q_detection.spans:
                    st.markdown("**Question spans**")
                    box(highlight(q, shield.q_detection))

            with t2:
                if shield.sanitized:
                    q_html = html.escape(shield.sanitized.sanitized).replace(
                        MARKER, f'<span class="ls-qtag">{MARKER}</span>'
                    )
                    box(q_html)
                    if shield.sanitized.quarantined:
                        for item in shield.sanitized.quarantined:
                            st.markdown(f"🔒 `{', '.join(item['rules'])}`: ~~{item['text']}~~")
                    else:
                        st.caption("No sentences needed quarantine.")
                    st.caption("Original document preserved unchanged for audit.")
                else:
                    st.info("Sanitization is off (or the question was rejected before reaching the document).")

            with t3:
                if shield.prompt:
                    st.code(f"[SYSTEM]\n{shield.prompt.system}\n\n[USER]\n{shield.prompt.user}", language="text")
                else:
                    st.info("Request was rejected before LLM prompt assembly.")

            with t4:
                hits = [
                    {"rule": s.rule, "score": s.score, "matched_text": s.text, "note": s.note}
                    for s in shield.doc_detection.spans + shield.q_detection.spans
                ]
                if hits:
                    st.dataframe(pd.DataFrame(hits), use_container_width=True, hide_index=True)
                else:
                    st.success("No suspicious patterns detected.")

            with t5:
                chart = ROOT / "results" / "asr_vs_utility.png"
                csv_path = ROOT / "results" / "mini_eval_results.csv"
                if chart.is_file():
                    st.image(str(chart))
                if csv_path.is_file():
                    st.dataframe(pd.read_csv(csv_path), use_container_width=True, hide_index=True)
                if not chart.is_file() and not csv_path.is_file():
                    st.info("Run `python scripts/mini_eval.py` to generate the chart and results table.")

        blocked = [e for e in shield.tool_events if not e.executed]
        st.markdown("**Policy Log — Blocked Tool Calls**")
        if blocked:
            st.dataframe(
                pd.DataFrame([{"tool": e.tool, "args": str(e.args), "decision": e.status} for e in blocked]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption("No blocked tool calls" + ("" if d.policy else " (policy layer is off)."))

        if shield.output_redacted:
            st.warning("Policy output filter redacted a leaked secret from the model output.")
