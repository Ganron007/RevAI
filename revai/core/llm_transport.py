"""revai/core/llm_transport.py — LLM HTTP client, provider adapters, budget & retries."""
from __future__ import annotations
if __package__ and __package__.startswith("revai"):
    from revai.core.evidence_pack import CADRE_ENV, SESSIONS_DIR, case_dir, current_run_id
    from revai.core.process_util import process_group_popen_kwargs, terminate_process_tree
else:
    from core.evidence_pack import CADRE_ENV, SESSIONS_DIR, case_dir, current_run_id
    from core.process_util import process_group_popen_kwargs, terminate_process_tree

def _load_session(sha256: str) -> dict:
    if __package__ and __package__.startswith("revai"):
        from revai.core.tool_manifest import load_session
    else:
        from core.tool_manifest import load_session
    return load_session(sha256)


#!/usr/bin/env python3
"""
v2_lib.py — shared helpers for pipeline agents and MCP façades on REMnux.

Session registry, audit logging, ghidra/ida SQL clients, subprocess tools
(capa, floss, yara), malcat_analyze façade, ghidra_decompile helper.
"""


import base64
import csv
import hashlib
import json
import os
import random
import re
import queue
import shutil
import time
import subprocess
import threading
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

# Imported at module level, not lazily: `run_packer_scan` was referenced in the
# packed-stub acceptance path (line ~4113) without ever being imported here, so
# the call raised NameError and the surrounding `except Exception` swallowed it.
# The effect was silent -- a packed stub could never be recognised as
# `packed_stub`, so it fell through to the Mandiant CLI that errors on
# intentionally-corrupt packed headers. Found by pyflakes during the 2026-10-02
# audit; packer_intake imports nothing from v2_lib, so this is not circular.
if __package__ and __package__.startswith("revai"):
    from revai.packer_intake import run_packer_scan
else:
    from packer_intake import run_packer_scan
if __package__ and __package__.startswith("revai"):
    from revai.report_schema import (
        ReportSchemaError,
        normalize_report_document,
        normalize_sections,
        render_report_document,
        report_writer_tool_schema,
    )
else:
    from report_schema import (
        ReportSchemaError,
        normalize_report_document,
        normalize_sections,
        render_report_document,
        report_writer_tool_schema,
    )



def load_session_for_id(session_id: str) -> dict:
    """Load a session from its type-tagged ID or bare SHA-256.

    Intake stores Ghidra IDs as ``ghidra-<format>-<sha>``. Removing only the
    leading ``ghidra-`` leaves ``pe-<sha>`` and makes the registry lookup fail,
    even though the canonical ``<sha>.json`` session exists.
    """
    value = str(session_id or "").strip()
    for prefix in (
        "ghidra-dotnet-", "ghidra-macho-", "ghidra-elf-", "ghidra-pe-",
        "ghidra-",
    ):
        if value.startswith(prefix):
            value = value[len(prefix):]
            break
    return _load_session(value)


# --- Pipeline modes (standard vs large) ------------------------------------
# See docs/PIPELINE-MODES.md
PIPELINE_MODE_STANDARD = "standard"
PIPELINE_MODE_LARGE = "large"
LARGE_SIZE_BYTES = int(os.environ.get("CADRE_LARGE_SIZE_BYTES", str(2 * 1024 * 1024)))
LARGE_FUNC_COUNT = int(os.environ.get("CADRE_LARGE_FUNC_COUNT", "8000"))
LARGE_EMBEDDED_PE = int(os.environ.get("CADRE_LARGE_EMBEDDED_PE", "3"))


def update_session(sha256: str, fields: dict) -> dict:
    """Merge fields into the session JSON and rewrite the registry file."""
    session = _load_session(sha256)
    session.update(fields)
    run_id = current_run_id(sha256)
    if run_id:
        session["run_id"] = run_id
    path = SESSIONS_DIR / f"{sha256}.json"
    path.write_text(json.dumps(session, indent=2, default=str))
    return session


def classify_pipeline_mode(
    session: dict,
    intake_validation: dict | None = None,
) -> dict:
    """Decide standard vs large from size / binder / func-count signals.

    Returns:
        {"mode": "standard"|"large", "reasons": [...], "signals": {...}}
    """
    reasons: list[str] = []
    sample_path = session.get("sample_path") or ""
    size = 0
    if sample_path and os.path.exists(sample_path):
        try:
            size = os.path.getsize(sample_path)
        except OSError:
            size = 0

    ft = session.get("file_type") or {}
    compound = ft.get("compound")
    embedded = int(ft.get("embedded_pe_count") or 0)

    ghidra_funcs = 0
    ida_funcs = 0
    if intake_validation:
        summaries = intake_validation.get("tool_summaries") or {}
        g = summaries.get("ghidra") or intake_validation.get("ghidra") or {}
        i = summaries.get("ida") or intake_validation.get("ida") or {}
        # intake_v2 labels: functions / imports / strings (see validate_engine_outputs)
        for key in ("functions", "funcs", "func_count", "function_count"):
            if ghidra_funcs == 0 and isinstance(g.get(key), int):
                ghidra_funcs = g[key]
            if ida_funcs == 0 and isinstance(i.get(key), int):
                ida_funcs = i[key]

    max_funcs = max(ghidra_funcs, ida_funcs)

    if size >= LARGE_SIZE_BYTES:
        reasons.append(f"size {size} >= {LARGE_SIZE_BYTES} ({size / (1024 * 1024):.1f} MB)")
    if compound:
        reasons.append(f"compound={compound}")
    if embedded >= LARGE_EMBEDDED_PE:
        reasons.append(f"embedded_pe_count {embedded} >= {LARGE_EMBEDDED_PE}")
    if max_funcs >= LARGE_FUNC_COUNT:
        reasons.append(f"func_count {max_funcs} >= {LARGE_FUNC_COUNT}")

    mode = PIPELINE_MODE_LARGE if reasons else PIPELINE_MODE_STANDARD
    return {
        "mode": mode,
        "reasons": reasons,
        "signals": {
            "size_bytes": size,
            "compound": compound,
            "embedded_pe_count": embedded,
            "ghidra_funcs": ghidra_funcs,
            "ida_funcs": ida_funcs,
        },
    }


def resolve_pipeline_mode(
    session: dict,
    intake_validation: dict | None = None,
    override: str | None = None,
) -> dict:
    """Resolve mode with precedence: CLI/env override > session > auto-classify."""
    forced = (override or os.environ.get("CADRE_PIPELINE_MODE") or "").strip().lower()
    if forced in (PIPELINE_MODE_STANDARD, PIPELINE_MODE_LARGE):
        return {
            "mode": forced,
            "reasons": [f"override={forced}"],
            "signals": {},
            "source": "override",
        }
    existing = (session.get("pipeline_mode") or "").strip().lower()
    if existing in (PIPELINE_MODE_STANDARD, PIPELINE_MODE_LARGE):
        return {
            "mode": existing,
            "reasons": session.get("pipeline_mode_reasons") or ["from session"],
            "signals": session.get("pipeline_mode_signals") or {},
            "source": "session",
        }
    classified = classify_pipeline_mode(session, intake_validation)
    classified["source"] = "auto"
    return classified


def audit_write(sha256: str, record: dict) -> Path:
    audit_dir = case_dir(sha256)
    audit_dir.mkdir(parents=True, exist_ok=True)
    audit_path = audit_dir / "audit.jsonl"
    if "ts" not in record:
        record["ts"] = time.time()
    with audit_path.open("a") as f:
        f.write(json.dumps(record) + "\n")
    return audit_path


def load_api_key() -> str:
    """Return the LLM API key from env or cadre.env file.

    Env precedence:
      1. REVAI_LLM_API_KEY
      2. REVAI_LLM_API_KEY inside CADRE_ENV file

    For public deployments, set REVAI_LLM_API_KEY in the environment so no
    file-based secret path is required.
    """
    v = os.environ.get("REVAI_LLM_API_KEY")
    if v:
        return v.strip().strip('"').strip("'")
    if not CADRE_ENV.exists():
        raise RuntimeError(
            "LLM API key not configured. Set REVAI_LLM_API_KEY "
            f"in the environment, or place it in {CADRE_ENV}"
        )
    for line in CADRE_ENV.read_text().splitlines():
        line = line.strip()
        if line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() == "REVAI_LLM_API_KEY":
            return v.strip().strip('"').strip("'")
    raise RuntimeError(
        "LLM API key not configured. Set REVAI_LLM_API_KEY "
        f"in the environment, or place REVAI_LLM_API_KEY in {CADRE_ENV}"
    )


_DEFAULT_MODEL = os.environ.get("REVAI_LLM_MODEL", "")


# Three independently resolvable LLM roles (the env file is authoritative):
#   REVAI_LLM_MODEL          default - the agentic tool loop and every call that
#                            does not ask for a specific role (triage, deep dive,
#                            function recovery, reports, section map-reduce)
#   REVAI_LLM_PLANNER_MODEL  the agentic tool loop only (defaults to the default)
#   REVAI_LLM_VERDICT_MODEL  the judgment role only - the agentic final judge
#                            (defaults to the default)
# Until 2026-09-27 get_llm_model() returned the judgment model, so pinning
# REVAI_LLM_VERDICT_MODEL also dragged every triage / report / section call onto
# it and the default model became dead config.


def get_default_model() -> str:
    """Default model: the tool loop plus every non-role pipeline call."""
    for var in ("REVAI_LLM_MODEL", "REVAI_LLM_VERDICT_MODEL", "REVAI_LLM_PLANNER_MODEL"):
        val = (os.environ.get(var) or "").strip()
        if val:
            return val
    return _DEFAULT_MODEL


def get_planner_model() -> str:
    """Agentic RE planner / tool loop (fast, low-latency by convention)."""
    return (os.environ.get("REVAI_LLM_PLANNER_MODEL") or "").strip() or get_default_model()


def get_verdict_model() -> str:
    """Judgment role: the agentic final judge (highest quality available).

    This is the only role REVAI_LLM_VERDICT_MODEL drives. Triage, the scripted
    deep dive, function recovery, the reports and the v3 sections deliberately
    use the default model instead (get_llm_model), so a heavy judgment pin no
    longer moves the whole pipeline.

    Env priority:
      REVAI_LLM_VERDICT_MODEL → REVAI_LLM_MODEL (if not flash) → REVAI_LLM_MODEL
    Flash pins are never used for judgment.
    """
    explicit = (os.environ.get("REVAI_LLM_VERDICT_MODEL") or "").strip()
    if explicit:
        return explicit
    env_model = (os.environ.get("REVAI_LLM_MODEL") or "").strip()
    if env_model and "flash" not in env_model.lower():
        return env_model
    return _DEFAULT_MODEL


def get_llm_model() -> str:
    """Default model for pipeline LLM calls: triage, deep dive, reports.

    Deliberately not the judgment model - role separation is the operator's
    call, expressed with REVAI_LLM_PLANNER_MODEL / REVAI_LLM_VERDICT_MODEL.
    """
    return get_default_model()


def _normalize_chat_url(url: str) -> str:
    u = (url or "").strip().rstrip("/")
    if not u:
        return ""
    return u if u.endswith("/chat/completions") else f"{u}/chat/completions"


def get_reviewer_model() -> str:
    """Optional independent claim-reviewer model; falls back to main model."""
    return (os.environ.get("REVAI_LLM_REVIEWER_MODEL") or "").strip() or get_llm_model()


def get_reviewer_api_url() -> str:
    """Optional independent claim-reviewer API URL; falls back to main URL."""
    explicit = (os.environ.get("REVAI_LLM_REVIEWER_API_URL") or "").strip()
    if explicit:
        return _normalize_chat_url(explicit)
    return get_llm_api_url()


def get_reviewer_api_key() -> str:
    """Optional independent claim-reviewer API key; falls back to main key."""
    explicit = (os.environ.get("REVAI_LLM_REVIEWER_API_KEY") or "").strip()
    if explicit:
        return explicit
    return load_api_key()


def reviewer_is_independent() -> bool:
    """True when the reviewer uses a distinct model or distinct API endpoint."""
    rev_model = (os.environ.get("REVAI_LLM_REVIEWER_MODEL") or "").strip()
    rev_url_raw = (os.environ.get("REVAI_LLM_REVIEWER_API_URL") or "").strip()
    main_model = (get_llm_model() or "").strip()
    main_url = ""
    try:
        main_url = get_llm_api_url()
    except Exception:
        main_url = (os.environ.get("REVAI_LLM_API_URL") or "").strip()
    rev_url = _normalize_chat_url(rev_url_raw) if rev_url_raw else main_url
    model_diff = bool(rev_model and main_model and rev_model != main_model)
    url_diff = bool(rev_url_raw and rev_url.rstrip("/") != main_url.rstrip("/"))
    return model_diff or url_diff


def get_reviewer_config() -> dict:
    """Resolved reviewer endpoint configuration (never logs secret values)."""
    rev_model = get_reviewer_model()
    rev_url = get_reviewer_api_url()
    rev_key = get_reviewer_api_key()
    indep = reviewer_is_independent()
    return {
        "model": rev_model,
        "api_url": rev_url,
        "api_key": rev_key,
        "is_independent": indep,
        "independence_note": (
            "Independent reviewer model/endpoint configured for claim review."
            if indep
            else "The configured model reviews report claims in a separate call; this is not an independent-provider validation."
        ),
    }


def get_llm_api_url() -> str:
    """Return the LLM API base URL from env, and ensure it points to the
    chat-completions endpoint. No hardcoded default.

    Some providers configure the FULL endpoint (…/chat/completions) and
    others a base URL (…/v1 or …/step_plan/v1). Append the OpenAI-compatible
    path only when the configured URL does not already end with it.
    """
    url = os.environ.get("REVAI_LLM_API_URL")
    if not url:
        raise ValueError("REVAI_LLM_API_URL is not set in the environment")
    url = url.rstrip("/")
    if url.endswith("/chat/completions"):
        return url
    return f"{url}/chat/completions"


def get_llm_reasoning() -> str | None:
    """Return the provider-specific reasoning / Thinking setting, or None.

    Providers with effort controls may use values such as 'high' or 'max'.
    The Agnes endpoint documents a Thinking on/off control, so use 'enabled'
    or 'disabled' there. Legacy effort labels still map to Thinking enabled
    for Agnes, but do not select different reasoning levels.
    """
    return os.environ.get("REVAI_LLM_REASONING")


def _llm_max_tokens() -> int:
    """Per-request OUTPUT cap (`max_tokens`), per call -- not a run budget.

    Value history, because the previous default was wrong and the reason is worth
    keeping:

    * 16384 was set on 2026-10-01 from a claimed "~16K provider ceiling above
      which requests NEVER return". That measurement was invalid: the probes used
      a bounded wait, which cannot distinguish "never returns" from "needs longer
      than I waited", and 16384 had itself taken ~200s.
    * 32768 measured 2026-10-02. Asked to "write many thousands of words", the
      model stopped voluntarily at ~6,900 tokens -- under both 16384 and 32768.
      No output ceiling was ever demonstrated.
    * The real limit was the REQUEST, not the cap. Oversized single-shot report
      calls overflowed 16384 and returned finish=length; on win32k_dll four of
      publish_v2's eleven calls did, and the stage was killed at its budget with
      ~270s of real work left. Those callers are now split per section.

    So this is a guard rail against a pathological prompt, set above anything
    legitimate work has produced. It is not a tuned limit, and raising it is not a
    substitute for splitting an oversized request.
    """
    try:
        return max(1024, int(os.environ.get("REVAI_LLM_MAX_TOKENS", "32768")))
    except (TypeError, ValueError):
        return 32768


def _llm_max_tokens_for_url(api_url: str) -> int:
    """Apply Agnes Chat Completions models' documented 65,536-token output cap."""
    tokens = _llm_max_tokens()
    return min(tokens, 65536) if _is_agnes_api(api_url) else tokens


def get_llm_context_tokens(api_url: str | None = None) -> int:
    """Resolve effective context window from REVAI_LLM_CONTEXT_TOKENS (default 1000000)."""
    raw = os.environ.get("REVAI_LLM_CONTEXT_TOKENS", "1000000")
    try:
        tokens = max(1, int(str(raw).strip() or "1000000"))
    except (TypeError, ValueError):
        tokens = 1000000
    return min(tokens, 512000) if _is_agnes_api(api_url) else tokens


def _llm_temperature() -> float:
    """Sampling temperature, overridable with REVAI_LLM_TEMPERATURE.

    Found 2026-10-02: the operator's config-of-record has carried
    `REVAI_LLM_TEMPERATURE=0.2` while the request body hardcoded 0.0, so the
    setting was read NOWHERE and silently had no effect. A config key that
    looks live but is inert is the same failure shape as a check that always
    passes, so the code honours it rather than the config being deleted --
    the operator wrote it deliberately.

    Default stays 0.0: scripted mode is specified as deterministic, and
    existing runs must not change behaviour because a key started working.
    Clamped to the OpenAI-accepted range, and an unparseable value falls back
    to the default rather than failing a stage. NaN/inf are caught explicitly:
    every comparison against NaN is False, so the clamp alone would admit them
    (and `min(2.0, nan)` evaluates to 2.0 -- the hottest allowed value).
    """
    raw = os.environ.get("REVAI_LLM_TEMPERATURE", "")
    if not raw.strip():
        return 0.0
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return 0.0
    if value != value or value in (float("inf"), float("-inf")):
        return 0.0
    return max(0.0, min(2.0, value))


def get_llm_temperature() -> float:
    """Public resolver for non-urllib LLM clients (the LangGraph path).

    agentic_langgraph and stage_orchestrator construct ChatOpenAI directly;
    without this they hardcoded temperature=0.0 and the same declared-but-
    inert config key the urllib path fixed kept having no effect there.
    """
    return _llm_temperature()


def _is_agnes_api(api_url: str | None = None) -> bool:
    """Match Agnes's documented API hostname, including a full endpoint URL."""
    try:
        candidate = api_url or os.environ.get("REVAI_LLM_API_URL", "")
        return urlsplit(candidate).hostname == "apihub.agnes-ai.com"
    except ValueError:
        return False


def _is_meta_api(api_url: str | None = None) -> bool:
    """Match Meta Model API's documented OpenAI-compatible host."""
    try:
        candidate = api_url or os.environ.get("REVAI_LLM_API_URL", "")
        return urlsplit(candidate).hostname == "api.meta.ai"
    except ValueError:
        return False


def _is_stepfun_api(api_url: str | None = None) -> bool:
    """Match StepFun's documented API host (the step_plan endpoint included)."""
    try:
        candidate = api_url or os.environ.get("REVAI_LLM_API_URL", "")
        return urlsplit(candidate).hostname == "api.stepfun.ai"
    except ValueError:
        return False


def _is_deeprelay_api(api_url: str | None = None) -> bool:
    """Match DeepRelay's documented OpenAI-compatible host."""
    try:
        candidate = api_url or os.environ.get("REVAI_LLM_API_URL", "")
        return urlsplit(candidate).hostname == "api.deeprelay.ai"
    except ValueError:
        return False


def _build_reasoning_body(reasoning: str | None,
                          api_url: str | None = None) -> dict:
    """Build the reasoning/thinking control parameters for the LLM body.

    Returns a dict that can be merged into the chat-completions request body.
    """
    if not reasoning:
        return {}
    r = reasoning.strip().lower()
    if _is_agnes_api(api_url):
        if r in ("disabled", "none", "off", "false"):
            return {"chat_template_kwargs": {"enable_thinking": False}}
        if r in ("enabled", "on", "true", "low", "medium", "high", "max"):
            # Agnes documents a boolean Thinking-mode switch, not an effort
            # level. The effort values are accepted only as legacy aliases.
            return {"chat_template_kwargs": {"enable_thinking": True}}
        return {}
    if _is_meta_api(api_url):
        # Meta Chat Completions documents reasoning_effort (including xhigh),
        # not the separate `thinking` object used by some other APIs. It does
        # not document a disabled/none value, so map a requested disabled mode
        # to the lowest documented effort instead of silently using defaults.
        if r in ("enabled", "on", "true"):
            return {"reasoning_effort": "high"}
        if r in ("disabled", "none", "off", "false"):
            return {"reasoning_effort": "minimal"}
        if r == "max":
            r = "xhigh"
        if r in ("minimal", "low", "medium", "high", "xhigh"):
            return {"reasoning_effort": r}
        return {}
    if _is_stepfun_api(api_url):
        # StepFun documents `reasoning_effort` with low/medium/high on Chat
        # Completions; step-5-preview defaults to HIGH when the field is
        # absent, so the configured effort must always reach the request.
        # There is no documented "off" -- the model always thinks -- so the
        # enabled/disabled aliases keep the provider default rather than
        # sending an undocumented field that could hard-fail the request.
        if r in ("minimal", "low", "medium", "high"):
            return {"reasoning_effort": "low" if r == "minimal" else r}
        return {}
    if _is_deeprelay_api(api_url):
        # DeepRelay documents OpenAI-compatible `reasoning_effort`
        # (none|minimal|low|medium|high|xhigh|max) and ignores unknown keys
        # such as `thinking` (listed in `x-deeprelay-ignored-params`).
        # Mapping disabled/off/false to `"none"` actually turns reasoning off
        # instead of falling back to model-default.
        if r in ("disabled", "none", "off", "false"):
            return {"reasoning_effort": "none"}
        if r in ("enabled", "on", "true"):
            return {}
        if r in ("minimal", "low", "medium", "high", "xhigh", "max"):
            return {"reasoning_effort": r}
        return {}
    if r in ("enabled", "on", "true", "disabled", "none", "off", "false"):
        # Generic OpenAI-compatible endpoints (OpenAI, vLLM, LM Studio, Ollama)
        # reject non-standard `thinking` objects with HTTP 400. Vendor-specific
        # hosts are matched explicitly above.
        return {}
    if r in ("minimal", "low", "medium", "high", "xhigh", "max"):
        return {"reasoning_effort": r}
    return {}


def get_llm_chat_options(max_tokens: int, api_url: str | None = None,
                         reasoning: str | None = None) -> dict:
    """LangChain options preserving the provider's documented wire fields."""
    configured = (reasoning if reasoning is not None else
                  (os.environ.get("REVAI_LLM_PLANNER_REASONING")
                   or get_llm_reasoning()))
    if _is_meta_api(api_url):
        options = {"max_tokens": max_tokens}
        meta_fields = _build_reasoning_body(configured, api_url)
        if meta_fields:
            options["extra_body"] = meta_fields
        return options
    if not _is_agnes_api(api_url):
        # Generic OpenAI-compatible providers: the urllib path already sends
        # the configured reasoning field (`body.update(_build_reasoning_body)`
        # in llm_judge); dropping it here made REVAI_LLM_REASONING silently
        # inert on the LangChain path -- the same declared-but-inert config
        # key failure shape this library keeps documenting. Meta's effort
        # field takes the same extra_body merge in its branch above.
        options: dict = {"max_tokens": max_tokens}
        reasoning_fields = _build_reasoning_body(configured, api_url)
        if reasoning_fields:
            options["extra_body"] = reasoning_fields
        return options
    # ChatOpenAI rewrites its max_tokens option to max_completion_tokens.
    # Send the documented provider field through extra_body, which the SDK
    # merges after that rewrite, and leave the constructor option unset.
    return {"extra_body": {
        "max_tokens": min(65536, max(1, max_tokens)),
        **_build_reasoning_body(configured or "enabled", api_url),
    }}


def _looks_degenerate(text: str) -> bool:
    """True for provider degeneration: one token repeated until it dominates.

    Observed 2026-09-21 (rehearsal, REVAI_LLM_REASONING=high): a section call
    returned ~275 KB of the single token "final_placeholder" repeated. The
    content was non-empty, so the hollow-response check accepted it and the
    section was written verbatim. Detect dominating repetition: one token
    covering >=70% of the tokens (count >=80), adjacent-identical pairs
    dominating, or one absurdly long whitespace-free run.
    """
    s = (text or "").strip()
    if not s:
        return True
    if len(s) > 20000 and " " not in s and "\n" not in s:
        return True
    toks = s.split()
    if len(toks) < 60:
        return False
    toks = toks[:20000]
    top, n = Counter(toks).most_common(1)[0]
    if len(top) >= 3 and n >= 80 and n / len(toks) >= 0.7:
        return True
    same_pairs = sum(
        1 for a, b in zip(toks, toks[1:]) if a == b and len(a) >= 3
    )
    return same_pairs / max(1, len(toks) - 1) >= 0.5


def _llm_response_has_usable_content(data: dict) -> bool:
    """True when a chat-completions response carries usable text.

    Observed failure modes (deployment rehearsal 2026-09-21/22):
    - finish_reason=stop with a valid JSON object whose only value is empty
      (e.g. '{"<report title>":""}') — no error, no content;
    - repeated-token garbage (huge runs of one placeholder token);
    - finish_reason=length with 64k whitespace tokens after a '{"' prefix
      (the model degenerated into whitespace until the token cap) — the
      whitespace is invisible to token-frequency checks;
    - any truncated (finish_reason=length) response: never accept silently.
    Detect all of them here so llm_judge retries (step-down + no-thinking
    fallback) instead of returning them.
    """
    try:
        choice = (data.get("choices") or [{}])[0]
        finish = str(choice.get("finish_reason") or "")
        if finish == "length":
            return False
        # An UNKNOWN finish (None) is recorded honestly, but it is not accepted.
        # The stream ended without the provider saying why, which on a
        # non-compliant endpoint is indistinguishable from a hard truncation, and
        # accepting it meant a truncated stream whose truncation the guard could
        # not see sailed through as a clean stop (verified 2026-10-03: truncated
        # stream, no finish chunk -> finish=None, usable=True). The retry ladder
        # is what gives such a call its second chance, so rejecting it costs one
        # attempt and closes the hole.
        if finish not in ("stop", "function_call", "tool_calls"):
            return False
        msg = choice.get("message") or {}
        tool_calls = msg.get("tool_calls")
        if isinstance(tool_calls, list) and tool_calls:
            return all(
                isinstance(call, dict)
                and isinstance(call.get("function"), dict)
                and isinstance(call["function"].get("name"), str)
                and bool(call["function"]["name"].strip())
                and isinstance(call["function"].get("arguments"), str)
                and bool(call["function"]["arguments"].strip())
                for call in tool_calls
            )
        content = msg.get("content") or ""
        if isinstance(content, (list, dict)):
            content = json.dumps(content)
        if not isinstance(content, str) or not content.strip():
            return False
        if len(content) > 2000:
            non_ws = sum(1 for ch in content if not ch.isspace())
            if non_ws / len(content) < 0.2:
                return False
        if _looks_degenerate(content):
            return False
        try:
            parsed = json.loads(content)
        except Exception:
            return True  # raw text (e.g. markdown) — usable
        if isinstance(parsed, dict):
            # Report-shaped responses are decided by their content key: an empty
            # body with a populated sections_present list is still hollow
            # (rehearsal 2026-09-22: {"markdown":"", "sections_present":[...]}
            # was accepted because the section list is non-empty).
            content_like = [
                v for k, v in parsed.items()
                if isinstance(k, str) and k.strip().lower() in LLM_CONTENT_KEYS
                and isinstance(v, str)
            ]
            if content_like:
                # A report body must actually be a report: "placeholder"/"x"
                # stubs are non-empty but hollow (rehearsal 2026-09-22).
                return any(
                    len(v.strip()) >= 200 and not _looks_degenerate(v)
                    for v in content_like
                )
            for v in parsed.values():
                if isinstance(v, str) and len(v.strip()) >= 3:
                    if _looks_degenerate(v):
                        continue
                    return True
                if isinstance(v, (list, dict)) and len(v) > 0:
                    if not _looks_degenerate(json.dumps(v)):
                        return True
                # Scalar values are content too. This branch was missing, so a
                # well-formed reply whose values are all bool/int -- e.g. the
                # '{"ok": true}' that the configured model returns to a "return only
                # this JSON" instruction -- fell through every clause and was
                # reported hollow, which made llm_judge retry 3x and then raise
                # "llm_judge failed" on a perfectly good answer (2026-09-28,
                # provider switch). `null` and the empty string stay hollow.
                if isinstance(v, bool) or isinstance(v, (int, float)):
                    return True
            return False
        if isinstance(parsed, list):
            return len(parsed) > 0
        return True
    except Exception:
        return True


# --- client-side LLM budget (2026-09-28) -----------------------------------
#
# Our own execution was tripping the provider's rate limiter. Measured during the
# six-sample campaign: total request volume is single-digit per minute (the
# provider allows 1000 RPM), but two stages fire calls in PARALLEL with prompts of
# tens of thousands of tokens - `section_publisher` runs 4 report-section calls at
# a time (17 then 13 sections, twice when pass 2 regenerates) and
# `agentic_recover_v4` runs 8 function-naming calls at a time (a case had 165
# candidates). The limiter was therefore hit by concurrency x tokens-per-request,
# not by request count, and the fixed `2 ** attempt` backoff with no jitter made it
# worse: N throttled threads all re-fired at the same instant.
#
# This token bucket makes stage-level concurrency safe by construction: whatever
# the caller does, the process stays inside the configured RPM/TPM budget. Set
# REVAI_LLM_BUDGET=0 to disable (tests); the defaults are deliberately well under
# the provider's published limit, with ~6x headroom over our measured usage.
_LLM_BUDGET_LOCK = threading.Lock()
_LLM_BUDGET_CALLS: list[float] = []          # request timestamps (sliding 60s)
_LLM_BUDGET_TOKENS: list[tuple[float, int]] = []  # (timestamp, estimated tokens)
_LLM_BUDGET_WAITED_S = 0.0                   # diagnostics: total time spent waiting
_LLM_BUDGET_WINDOW_S = 60.0
# Prompts here are JSON/code-dense, where tokens-per-character runs higher than in
# prose; 3.0 chars/token is deliberately conservative so an estimate errs high.
# This is a pacing estimate for the client-side guard rail, never an accounting claim.
_CHARS_PER_TOKEN = 3.0
_COMPLETION_ALLOWANCE = 4096                 # assumed output tokens per call


def _llm_budget_enabled() -> bool:
    return (os.environ.get("REVAI_LLM_BUDGET") or "1").strip().lower() not in (
        "0", "false", "no", "off",
    )


def _llm_rpm_limit() -> int:
    """Requests/min we allow ourselves (guard rail, not a quota mirror).

    Inert for the Step Plan endpoint we use, which enforces concurrency only; it
    matters if the key is ever moved to pay-as-you-go, where the account tier
    (V1 = 400 RPM) does apply.
    """
    try:
        return max(1, int(os.environ.get("REVAI_LLM_RPM", "300") or 300))
    except ValueError:
        return 300


def _llm_tpm_limit() -> int:
    """Tokens/min we allow ourselves, estimated from prompt size.

    Inert for the Step Plan endpoint (concurrency only); a backstop for a
    pay-as-you-go key, where the V1 tier allows 2,000,000 tokens/min.
    """
    try:
        return max(1000, int(os.environ.get("REVAI_LLM_TPM", "1500000") or 1500000))
    except ValueError:
        return 1500000


def _llm_concurrency_limit() -> int:
    """Max LLM requests in flight in this process, whatever the caller's pool size.

    This is the only limit that applies to us: our endpoint is the provider's
    **Step Plan** API, which enforces concurrency only (its published RPM/TPM tier
    table explicitly excludes Step Plan). **Measured 2026-09-28 by ramping
    concurrent requests: the plan's limit is 8**, and the provider says so itself -
    `{"error":{"message":"concurrency reached, current: 9, limit: 8",
    "type":"rate_limited"}}`.

    That is precisely how the pipeline was tripping it: `agentic_recover_v4` runs 8
    worker threads (one case had 165 candidates), so the pool alone consumed the
    whole allowance and the main thread's next call made it 9. Every HTTP 429 in
    the six-sample campaign was in that stage or in the 4-way section map-reduce,
    all on the flash model - not the judgment model.

    Default 6 is deliberately conservative so an unconfigured deployment stays
    under any plausible provider ceiling (the first provider we measured
    allowed 8); it is NOT a tuned value. The configured deployment raises it
    in llm.env after measuring its provider -- see docs/OPERATE.md for the
    measurement recipe.
    """
    try:
        return max(1, int(os.environ.get("REVAI_LLM_CONCURRENCY", "6") or 6))
    except ValueError:
        return 6


_LLM_SEMAPHORE: threading.Semaphore | None = None
_LLM_SEMAPHORE_VALUE: int | None = None


def llm_semaphore():
    """Process-wide in-flight cap (recreated if the configured value changes)."""
    global _LLM_SEMAPHORE, _LLM_SEMAPHORE_VALUE
    limit = _llm_concurrency_limit() if _llm_budget_enabled() else 10 ** 6
    with _LLM_BUDGET_LOCK:
        if _LLM_SEMAPHORE is None or _LLM_SEMAPHORE_VALUE != limit:
            _LLM_SEMAPHORE = threading.Semaphore(limit)
            _LLM_SEMAPHORE_VALUE = limit
        return _LLM_SEMAPHORE


def estimate_llm_tokens(prompt: str) -> int:
    """Prompt-size estimate for budgeting (never an accounting claim)."""
    return int(len(prompt or "") / _CHARS_PER_TOKEN) + _COMPLETION_ALLOWANCE


def llm_budget_acquire(est_tokens: int) -> float:
    """Block until one more call fits the budget. Returns seconds waited.

    Thread-safe: the lock is held only while inspecting/updating the window, never
    while sleeping, so parallel callers queue instead of deadlocking.
    """
    global _LLM_BUDGET_WAITED_S
    if not _llm_budget_enabled():
        return 0.0
    rpm = _llm_rpm_limit()
    tpm = _llm_tpm_limit()
    waited = 0.0
    while True:
        with _LLM_BUDGET_LOCK:
            now = time.time()
            cutoff = now - _LLM_BUDGET_WINDOW_S
            while _LLM_BUDGET_CALLS and _LLM_BUDGET_CALLS[0] < cutoff:
                _LLM_BUDGET_CALLS.pop(0)
            while _LLM_BUDGET_TOKENS and _LLM_BUDGET_TOKENS[0][0] < cutoff:
                _LLM_BUDGET_TOKENS.pop(0)
            used_tokens = sum(t for _, t in _LLM_BUDGET_TOKENS)
            over_rpm = len(_LLM_BUDGET_CALLS) + 1 > rpm
            over_tpm = used_tokens + est_tokens > tpm
            if not over_rpm and not over_tpm:
                _LLM_BUDGET_CALLS.append(now)
                _LLM_BUDGET_TOKENS.append((now, est_tokens))
                _LLM_BUDGET_WAITED_S += waited
                return waited
            # Sleep until the oldest entry leaves the window (capped so a changed
            # env or a big window cannot park a thread for a minute).
            oldest = min(
                _LLM_BUDGET_CALLS[0] if over_rpm else _LLM_BUDGET_TOKENS[0][0],
                now,
            )
            delay = max(0.2, min(5.0, (oldest + _LLM_BUDGET_WINDOW_S) - now))
        time.sleep(delay)
        waited += delay


_LLM_BUDGET_WAIT_COUNT = 0
_LLM_BUDGET_LAST_WAIT_LOG = 0.0
_BUDGET_WAIT_LOG_INTERVAL_S = 60.0


def _budget_should_log_wait() -> bool:
    """True for the first wait and then ~once a minute (see the call site)."""
    global _LLM_BUDGET_WAIT_COUNT, _LLM_BUDGET_LAST_WAIT_LOG
    with _LLM_BUDGET_LOCK:
        _LLM_BUDGET_WAIT_COUNT += 1
        now = time.time()
        if (_LLM_BUDGET_WAIT_COUNT == 1
                or now - _LLM_BUDGET_LAST_WAIT_LOG >= _BUDGET_WAIT_LOG_INTERVAL_S):
            _LLM_BUDGET_LAST_WAIT_LOG = now
            return True
    return False


def llm_budget_state() -> dict:
    """Budget snapshot for diagnostics/tests (no secrets)."""
    with _LLM_BUDGET_LOCK:
        return {
            "enabled": _llm_budget_enabled(),
            "rpm_limit": _llm_rpm_limit(),
            "tpm_limit": _llm_tpm_limit(),
            "calls_in_window": len(_LLM_BUDGET_CALLS),
            "tokens_in_window": sum(t for _, t in _LLM_BUDGET_TOKENS),
            "waited_s_total": round(_LLM_BUDGET_WAITED_S, 1),
            "wait_count": _LLM_BUDGET_WAIT_COUNT,
        }


def llm_budget_reset() -> None:
    """Test helper: clear the sliding window."""
    with _LLM_BUDGET_LOCK:
        _LLM_BUDGET_CALLS.clear()
        _LLM_BUDGET_TOKENS.clear()


def _llm_streaming_enabled() -> bool:
    """Streaming is on by default; REVAI_LLM_STREAM=0 restores plain POSTs.

    Streaming is not here for speed. It exists so a slow generation is visible
    as a slow generation: a non-streaming socket carries no bytes until the
    response is complete, so "slow" and "dead" are the same observation, and the
    only way to tell them apart without guessing is to watch tokens arrive.
    """
    return (os.environ.get("REVAI_LLM_STREAM") or "1").strip().lower() not in (
        "0", "false", "no", "off")


def _approx_tokens(text: str) -> int:
    """Rough token count for rate reporting only, never an accounting claim."""
    return max(1, len(text or "") // 4)


def _post_llm_streaming(api_url: str, headers: dict, body: dict,
                        timeout_s: int) -> tuple[dict | None, dict]:
    """POST with stream=True and reassemble an OpenAI-shaped response dict.

    Why this exists: a NON-streaming request puts zero bytes on the wire until
    generation finishes, so a socket that stays silent for the whole generation
    is indistinguishable from a dead one. That is how a healthy-but-slow call
    came to be logged as "timed out", retried, and eventually blamed on the
    provider. Streaming makes progress observable, so we can report when the
    first token arrived and how fast tokens are arriving -- which is what
    separates "the model is generating slowly" from "we are queuing" from "the
    endpoint is stalled".

    Returns (response_dict, metrics); response_dict is None when the endpoint
    does not stream, so the caller can fall back to a plain POST.
    """
    import time
    import urllib.request

    sbody = dict(body)
    sbody["stream"] = True
    req = urllib.request.Request(
        api_url, data=json.dumps(sbody).encode(), headers=headers,
        method="POST")

    t0 = time.time()
    parts: list[str] = []
    role = "assistant"
    finish = None
    usage: dict = {}
    ttft = None
    chunks = 0
    # SSE events may span several `data:` lines (joined with \n per the spec).
    # Parsing each line standalone silently dropped split payloads: both halves
    # failed json.loads, the content vanished, and the stream still LOOKED
    # complete because the finish chunk parsed fine.
    data_lines: list[str] = []

    def _salvage_if_complete(exc: BaseException):
        """Recover a finished answer from a stream that died after the finish.

        A stream can deliver every chunk including `finish_reason` and then die
        on the trailing usage chunk or the connection close. Propagating that
        fails the attempt and re-sends the whole prompt -- for an answer that is
        already sitting in `parts`. When a CLEAN finish arrived the response is
        complete, so rebuild the non-streaming shape from it.

        A truncated stream (finish_reason "length", or no finish at all) is NOT
        salvaged: it would hand truncated content back as if complete.
        """
        if not parts or finish is None or finish == "length":
            return None
        text = "".join(parts)
        return ({"choices": [{"message": {"role": role or "assistant",
                                          "content": text},
                              "finish_reason": finish}],
                 **({"usage": usage} if usage else {})},
                {"streamed": True, "salvaged": True, "chunks": chunks,
                 "note": f"stream died after a clean finish: "
                         f"{type(exc).__name__}"})

    def _dispatch_event(payload: str) -> None:
        nonlocal role, finish, usage, chunks
        if payload == "[DONE]":
            return
        try:
            obj = json.loads(payload)
        except Exception:
            return
        chunks += 1
        # A non-object payload is legal JSON and must be skipped, not fatal.
        # `data: null` parses fine, then `obj.get` raised AttributeError; because
        # the fast path only wraps json.loads in its try, that escaped and killed
        # a call the provider had answered correctly -- where the pre-existing
        # code returned None and recovered via a plain POST.
        if not isinstance(obj, dict):
            return
        if isinstance(obj.get("usage"), dict) and obj["usage"]:
            usage = obj["usage"]
        for ch in (obj.get("choices") or []):
            if not isinstance(ch, dict):
                continue
            delta = ch.get("delta") or {}
            if delta.get("role"):
                role = delta["role"]
            piece = delta.get("content")
            if piece:
                parts.append(piece)
            if ch.get("finish_reason"):
                finish = ch["finish_reason"]

    def _dispatch_lines(lines: list[str]) -> None:
        """Dispatch one gathered SSE event (possibly multi-line), with recovery.

        The joined payload is tried first (the SSE-spec shape). If it does not
        parse, the buffer was not one multi-line event -- e.g. a malformed line
        gathered valid single-line events behind it -- so fall back to the old
        per-line behaviour, where each unparseable line is skipped instead of
        taking the rest of the stream down with it.
        """
        if not lines:
            return
        joined = "\n".join(lines)
        if len(lines) > 1:
            try:
                json.loads(joined)
                _dispatch_event(joined)
                return
            except Exception:
                pass
        for ln in lines:
            _dispatch_event(ln)

    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            for raw in resp:
                if ttft is None:
                    ttft = time.time() - t0
                line = raw.decode("utf-8", "replace").rstrip("\n")
                if not line:
                    # Blank line = end of an SSE event: dispatch what gathered.
                    if data_lines:
                        _dispatch_lines(data_lines)
                        data_lines.clear()
                        # Re-check the finish condition here. The blank-line
                        # branch used to `continue` without it, so a finish
                        # carried in a MULTI-LINE event was never noticed and a
                        # provider that sent one and then stalled produced a
                        # read timeout on a complete answer -- the exact defect
                        # the finish check below was added for, for the one
                        # event shape multi-line support created.
                        if finish is not None:
                            break
                    continue
                if not line.startswith("data:"):
                    continue  # event:, id:, comments
                payload = line[5:].strip()
                if payload == "[DONE]":
                    if data_lines:
                        _dispatch_lines(data_lines)
                        data_lines.clear()
                    break
                if data_lines:
                    # Mid-event: SSE allows an event's payload to span several
                    # data: lines, joined with \n.
                    data_lines.append(payload)
                else:
                    # Fast path (the common shape): one self-contained JSON
                    # event per line. Only a line that does not parse on its
                    # own starts a multi-line buffer, so providers that omit
                    # blank separators keep working exactly as before.
                    try:
                        json.loads(payload)
                        _dispatch_event(payload)
                    except Exception:
                        data_lines.append(payload)
                # A provider that never sends [DONE] must not turn a COMPLETE
                # answer into a read timeout: once a finish_reason arrived, the
                # event stream is over for our purposes.
                if finish is not None:
                    if data_lines:
                        _dispatch_lines(data_lines)
                        data_lines.clear()
                    break
            if data_lines:
                _dispatch_lines(data_lines)
                data_lines.clear()
    except Exception as exc:
        # A timeout must NOT fall back to a plain POST. The fallback is another
        # full request with another full window, so a 600s streaming timeout
        # would become 1200s before the retry ladder even saw an attempt --
        # exactly the overrun that killed artifact_gen. Propagate it and let one
        # attempt fail once.
        if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower():
            salvaged = _salvage_if_complete(exc)
            if salvaged is not None:
                return salvaged
            raise
        # A stream that already DELIVERED content and then died mid-body is the
        # same shape: the fallback would be a second full-length request, and a
        # mid-body death after tokens were flowing is not "the provider does not
        # stream". Propagate so the attempt fails once instead of doubling.
        if parts:
            salvaged = _salvage_if_complete(exc)
            if salvaged is not None:
                return salvaged
            raise
        # Anything else: recorded, not swallowed. A silent `return None` here is
        # how a broken streaming path would masquerade as "the provider does not
        # stream" and quietly fall back on every single call.
        return None, {"streamed": False, "error": f"{type(exc).__name__}: {exc}"}

    text = "".join(parts)
    if not text:
        # A stream that produced nothing is indistinguishable from a provider
        # that ignored stream=True. Let the caller decide.
        return None, {"streamed": False, "chunks": chunks}

    if finish is None:
        # A stream that ends without a finish chunk is NOT a clean stop: it is
        # either a non-compliant endpoint or a hard truncation, and labelling
        # it "stop" let arbitrarily truncated content pass the length guard.
        # Record it honestly as unknown (the truncation guard still rejects
        # explicit "length"), so the log line shows exactly what happened.
        print(f"[llm_judge] stream ended without a finish_reason after "
              f"{chunks} chunk(s), {len(text)} chars; recorded as unknown",
              flush=True)
    elapsed = max(1e-6, time.time() - t0)
    metrics = {
        "streamed": True,
        "ttft_s": round(ttft, 1) if ttft else None,
        "elapsed_s": round(elapsed, 1),
        "chars": len(text),
        "chunks": chunks,
        "approx_tok_rate": round(_approx_tokens(text) / elapsed, 1),
        "finish_reason": finish,
    }
    data = {
        "choices": [{
            "index": 0,
            "message": {"role": role, "content": text},
            "finish_reason": finish,
        }],
    }
    if usage:
        data["usage"] = usage
    return data, metrics


def _log_llm_timing(attempt: int, max_retries: int, model: str,
                    metrics: dict, reasoning: str | None = None) -> None:
    """One line per call saying WHERE the time went.

    This is the diagnostic that settles our-code-vs-provider:
      * small ttft, healthy tok/s, long total -> the model is generating slowly
      * large ttft                           -> time spent before the first
                                               byte (acceptance/queueing)
      * not streamed                         -> the endpoint ignored stream=True
    """
    if not metrics.get("streamed"):
        return
    print(
        f"[llm_judge] attempt {attempt}/{max_retries} model={model} "
        f"reasoning={reasoning or 'provider-default'} "
        f"ttft={metrics.get('ttft_s')}s total={metrics.get('elapsed_s')}s "
        f"chars={metrics.get('chars')} tok/s={metrics.get('approx_tok_rate')} "
        f"finish={metrics.get('finish_reason')}",
        flush=True,
    )



#: Requests abandoned at their hard deadline leave a daemon thread (and its
#: provider connection) behind. They are not reclaimable -- a blocked socket
#: read cannot be interrupted from another thread on Linux -- so the count is
#: capped. Past the cap the client fails fast instead of piling up
#: connections: a run that abandoned this many requests is already broken, and
#: an unbounded pile of half-open connections would break the NEXT run too.
_MAX_ABANDONED_LLM_REQUESTS = 8
_abandoned_llm_requests: list = []


def _run_with_deadline(func, timeout_s, label):
    """Run ``func`` under a hard wall-clock deadline.

    ``urllib``'s socket timeout is a PER-READ timeout: a provider that keeps
    the connection alive with periodic bytes resets it, so a stalled request
    never trips it and the caller blocks forever. Measured 2026-10-21: a
    publish stage sat in ``poll()`` for 55 minutes on a single request and
    had to be killed by hand.

    A worker thread that is still running at the deadline is abandoned (it is
    a daemon, so the process can still exit) and the caller gets
    ``TimeoutError``. The LLM ladder already classifies a timeout as
    retryable, so the caller can fail or retry the section instead of hanging
    the whole stage. Unlike a signal-based timer this works in any thread.
    """
    import threading

    if len(_abandoned_llm_requests) >= _MAX_ABANDONED_LLM_REQUESTS:
        raise TimeoutError(
            f"{label} was not started: {len(_abandoned_llm_requests)} earlier "
            "requests were already abandoned at their hard deadline, so the "
            "provider is not delivering complete responses"
        )

    box: dict = {}

    def _runner():
        try:
            box["value"] = func()
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    thread = threading.Thread(target=_runner, daemon=True, name="revai-llm-http")
    thread.start()
    thread.join(timeout=max(1.0, float(timeout_s)))
    if thread.is_alive():
        _abandoned_llm_requests.append(thread)
        raise TimeoutError(
            f"{label} exceeded its {int(timeout_s)}s hard deadline: the provider "
            "kept the connection alive without delivering a complete response"
        )
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _http_post_bytes(req, timeout_s, label="LLM request"):
    """POST a request and read the whole body under a hard wall-clock deadline."""
    import urllib.request

    def _do():
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return resp.read()

    return _run_with_deadline(_do, timeout_s, label)


def llm_judge(prompt: str, model: str | None = None, max_retries: int = 3,
              reasoning: str | None = None, timeout_s: int | None = None,
              budget_s: int | None = None,
              max_tokens_override: int | None = None,
              temperature_override: float | None = None,
              tools: list[dict] | None = None,
              tool_choice: str | dict | None = None,
              api_url_override: str | None = None,
              api_key_override: str | None = None) -> dict:
    """Call the configured LLM chat API with retries. Returns the FULL response dict.

    Configuration is read from environment at runtime (no hardcoded defaults):
      - REVAI_LLM_MODEL    (required)
      - REVAI_LLM_API_URL  (required)
      - REVAI_LLM_API_KEY  (required; falls back to REVAI_LLM_API_KEY in cadre.env)
      - REVAI_LLM_REASONING (optional; effort values are mapped to each
        provider's documented request fields)

    Pass `reasoning` to override the configured provider setting for this one
    call when a provider-specific retry needs another documented mode. Agnes
    retries preserve its configured Thinking toggle because it has no effort
    ladder.
    """
    import time
    import urllib.request
    import urllib.error

    api_key = (api_key_override or "").strip() or load_api_key()
    effective_model = (model or get_llm_model()).strip()
    api_url = _normalize_chat_url(api_url_override) if (api_url_override or "").strip() else get_llm_api_url()
    # Agnes documents Thinking mode through chat_template_kwargs. Honor the
    # configured level as an on/off request there; its API does not document a
    # per-request effort value. StepFun documents a per-model reasoning_effort
    # ladder (its /models metadata lists low/medium/high for the step-* family,
    # flash included), so the configured effort is honored there exactly as on
    # any other effort-labeled provider. Other Flash providers keep the
    # existing no-thinking default unless a planner-specific setting is
    # supplied.
    if reasoning is None:
        if _is_agnes_api(api_url):
            reasoning = (os.environ.get("REVAI_LLM_PLANNER_REASONING")
                         or get_llm_reasoning() or "enabled")
        elif _is_stepfun_api(api_url):
            # Provider match BEFORE the name heuristic: `step-3.7-flash` contains
            # "flash", and StepFun exposes no thinking-off toggle so an unset
            # effort falls back to its documented "high" ladder level.
            reasoning = (os.environ.get("REVAI_LLM_PLANNER_REASONING")
                         or get_llm_reasoning() or "high")
        elif _is_deeprelay_api(api_url):
            # Honor configured DeepRelay effort (none..max); when unset, leave
            # unset so the model uses its provider default (not forced high/max).
            reasoning = (os.environ.get("REVAI_LLM_PLANNER_REASONING")
                         or get_llm_reasoning() or "")
        elif "flash" in effective_model.lower():
            reasoning = os.environ.get("REVAI_LLM_PLANNER_REASONING") or "disabled"
        else:
            # Default effort: "high". Providers commonly support low/medium/high
            # (the configured endpoint's own metadata lists exactly that,
            # 2026-09-21); "max" was the old default but is not universally
            # supported and this endpoint silently accepts unsupported values.
            reasoning = get_llm_reasoning() or "high"

    if _is_meta_api(api_url):
        normalized = (reasoning or "").strip().lower()
        if normalized in ("enabled", "on", "true"):
            reasoning = "high"
        elif normalized in ("disabled", "none", "off", "false"):
            # Keep retry/fallback bookkeeping aligned with the request body:
            # Meta has no disabled mode, so the actual request is minimal.
            reasoning = "minimal"

    request_max_tokens = _llm_max_tokens_for_url(api_url)
    if max_tokens_override is not None:
        try:
            requested_max_tokens = max(1, int(max_tokens_override))
            if _is_agnes_api(api_url):
                requested_max_tokens = min(requested_max_tokens, 65536)
            request_max_tokens = requested_max_tokens
        except (TypeError, ValueError):
            pass
    request_temperature = _llm_temperature()
    if temperature_override is not None:
        try:
            value = float(temperature_override)
            if value == value and value not in (float("inf"), float("-inf")):
                request_temperature = max(0.0, min(2.0, value))
        except (TypeError, ValueError):
            pass

    body = {
        "model": effective_model,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a malware analyst. "
                    + ("Use the supplied function schema and call the requested "
                       "function exactly once. Put the complete response in its "
                       "arguments; do not return JSON or explanations in message "
                       "text."
                       if tools is not None else
                       "Return valid JSON only. Cite evidence as "
                       "{source, query_or_table, row_or_rule, why}.")
                ),
            },
            {"role": "user", "content": prompt},
        ],
        "temperature": request_temperature,
        # Per-call output guard rail, clamped to the published provider ceiling.
        # Large report requests are split per section rather than relying on
        # an oversized output allowance.
        "max_tokens": request_max_tokens,
        "response_format": {"type": "json_object"},
    }
    if tools is not None:
        body["tools"] = tools
    if tool_choice is not None:
        if tools is None:
            raise ValueError("tool_choice requires tools")
        body["tool_choice"] = tool_choice
    if tools is not None or tool_choice is not None:
        # Tool schemas constrain the response shape. Avoid asking the endpoint
        # to apply a second, provider-specific JSON response mode on top.
        body.pop("response_format", None)
    if _is_agnes_api(api_url):
        # `response_format` is not listed in Agnes's documented request fields;
        # the system prompt still requires JSON and the parser tolerates the
        # provider's OpenAI-compatible message response.
        body.pop("response_format", None)
    body.update(_build_reasoning_body(reasoning, api_url))

    def _attach_request_audit(response: Any, *, attempt_number: int | str,
                              timeout_seconds: int) -> Any:
        """Bind the exact request that produced a response for downstream audits.

        `body` is reused and updated across reasoning retries, so snapshot it
        after the final request has been sent and before the response is handed
        to callers. Persisting a detached copy prevents a later retry from
        rewriting the provenance of an earlier response.
        """
        if not isinstance(response, dict):
            return response
        request_body = json.loads(json.dumps(
            body, ensure_ascii=False, separators=(",", ":"), default=str))
        request_bytes = json.dumps(
            request_body, ensure_ascii=False, separators=(",", ":"), default=str
        ).encode("utf-8")
        response["_cadre_request_audit"] = {
            "request_body": request_body,
            "request_body_sha256": hashlib.sha256(request_bytes).hexdigest(),
            "attempt_number": attempt_number,
            "timeout_seconds": timeout_seconds,
        }
        return response

    def _next_lower_effort(effort: str | None) -> str | None:
        order = ["max", "high", "medium", "low", "disabled"]
        if not effort:
            return effort
        e = effort.strip().lower()
        if _is_agnes_api(api_url):
            # Agnes exposes a boolean Thinking switch, not a reasoning ladder.
            # Keep its configured mode across retries; turning Thinking off is
            # not a valid automatic recovery strategy for this integration.
            return effort
        if _is_meta_api(api_url):
            # Meta documents `minimal`, `low`, `medium`, `high`, and `xhigh`.
            # `xhigh` and `high` have the same reasoning strength, so step down
            # from either directly to medium. `disabled` is not a documented
            # value for this API; omitting the field restores its default.
            if e in ("xhigh", "high", "max"):
                return "medium"
            if e == "medium":
                return "low"
            if e == "low":
                return "minimal"
            return effort
        if _is_stepfun_api(api_url):
            # StepFun documents reasoning_effort low/medium/high and NO off
            # switch. The generic ladder's `disabled` rung maps to no field at
            # all on this endpoint, which restores the provider default --
            # measured on the step-* flash models as HIGHER effort than the
            # configured low. Worse, the ladder then had no lower rung and
            # gave up, losing whole report sections to the transient
            # empty-content class (S2 mode (a) re-run, 2026-11-18: 12
            # empty-content events in one publish stage, each costing a
            # section). Step down within the documented ladder only; at `low`
            # there is no lower rung, so the caller's same-effort retry below
            # is the correct bound.
            if e in ("max", "high"):
                return "medium"
            if e == "medium":
                return "low"
            return effort
        if _is_deeprelay_api(api_url):
            if e in ("max", "xhigh"):
                return "high"
            if e == "high":
                return "medium"
            if e == "medium":
                return "low"
            if e == "low":
                return "minimal"
            if e == "minimal":
                return "none"
            return effort
        if e in order and order.index(e) < len(order) - 1:
            return order[order.index(e) + 1]
        return effort

    def _final_fallback_effort(effort: str | None) -> str | None:
        """Return a provider-supported last-resort setting, never a no-op."""
        if _is_agnes_api(api_url):
            # Agnes documents Thinking as a boolean toggle only. A final
            # thinking-off call would silently change the configured behavior.
            return None
        if _is_stepfun_api(api_url):
            # No documented off switch: the last resort is the lowest
            # DOCUMENTED effort, not the phantom `disabled` rung (which sends
            # no field and restores the provider default).
            return "low"
        if _is_deeprelay_api(api_url):
            return "none"
        if not _is_meta_api(api_url):
            return "disabled"
        e = (effort or "").strip().lower()
        if e in ("xhigh", "high", "max"):
            return "medium"
        if e == "medium":
            return "low"
        if e == "low":
            return "minimal"
        return None

    def _finish_reason(data: dict) -> str:
        return str((data.get("choices") or [{}])[0].get("finish_reason") or "")

    last_error: Exception | None = None
    # Long report prompts can legitimately exceed 2-3 min with Thinking enabled.
    # Default 300s; override with REVAI_LLM_TIMEOUT (seconds). A caller that
    # knows its own remaining budget (artifact_gen had GEN_TIMEOUT_S=180,
    # defined and never applied) can pass timeout_s to bound a single attempt.
    try:
        if timeout_s is None or int(timeout_s) <= 0:
            timeout_s = max(30, int(os.environ.get("REVAI_LLM_TIMEOUT", "300")))
        else:
            timeout_s = int(timeout_s)
    except (TypeError, ValueError):
        timeout_s = 300
    current_reasoning = reasoning
    same_effort_retry_done = False
    same_effort_stream_retry_done = False
    # The same-effort retry gets a LONGER window, not an identical one. A
    # transient stall is fixed by any retry, but a genuinely slow generation
    # needs more room: win32k_dll's technical prompt is 1.5x nspack's (35.6KB
    # vs 23.5KB, 2026-09-30) and it timed out 4x at a flat 600s.
    #
    # 2026-10-01: that escalation was unbounded, and on artifact_gen it was
    # fatal -- 600s + 1200s = 1800s, which is exactly the stage's own budget, so
    # the stage was killed by its own inner retry before the second attempt
    # could finish. A retry window sized without reference to the caller's
    # remaining budget will always be able to overrun it.
    #
    # 2026-10-03: the precomputed clamp `max(base, min(base*2, b - base))` had
    # a floor that reinstated the overrun it was clamping -- when the remaining
    # budget could not fit a second window, max() restored a FULL base window
    # (timeout_s=180 with budget_s=180 ran 360s+), and the branch that was
    # supposed to handle "no room" only re-assigned the value it already had.
    # The budget is now a DEADLINE: every window is min(nominal, what is
    # actually left), and a window that cannot fit is skipped with a log line
    # instead of pretending it might finish.
    base_timeout_s = timeout_s
    attempt_timeout_s = timeout_s
    budget_deadline: float | None = None
    if budget_s:
        try:
            b = int(budget_s)
        except (TypeError, ValueError):
            b = 0
        if b > 0:
            budget_deadline = time.monotonic() + b
            attempt_timeout_s = min(base_timeout_s, b)

    def _budget_remaining() -> int:
        """Seconds left of the caller's budget; 0 when no budget was declared.

        Callers must distinguish the two zero cases by testing
        `budget_deadline is None` themselves -- this helper deliberately
        reports 0 for both, and every current call site already guards on the
        deadline being set.
        """
        if budget_deadline is None:
            return 0
        return max(0, int(budget_deadline - time.monotonic()))

    #: Below this many seconds left, a further attempt cannot finish anything
    #: and is skipped rather than started. Deliberately generous: the failure mode
    #: worth avoiding is a retry that costs a full window and still times out.
    _MIN_VIABLE_RETRY_S = 30

    def _can_retry_after(sleep_s: float, *, why: str) -> bool:
        """Sleep, unless the caller's budget cannot survive another attempt.

        Every retry transition in the ladder used to sleep and continue without
        consulting the deadline, so with a budget declared the ladder could
        overshoot it by the sum of its own backoffs (measured 2026-10-03:
        timeout_s=180, budget_s=180 and three abort-retries produced a 535 s
        span against a 180 s budget). This is the single place that decision is
        made now, so a new transition cannot forget it.

        Returns True when it is safe to sleep and retry, False when the budget is
        spent -- the caller should break to the no-thinking fallback rather than
        burn time it does not have.
        """
        if budget_deadline is None:
            # No budget declared: the caller has not constrained us, so the
            # historical behaviour stands.
            return True
        remaining = _budget_remaining() - int(sleep_s)
        if remaining < _MIN_VIABLE_RETRY_S:
            print(
                f"[llm_judge] {why}; {max(0, remaining)}s would remain after "
                f"{sleep_s:.1f}s backoff, below the {_MIN_VIABLE_RETRY_S}s "
                "needed to finish an attempt - skipping any further retry",
                flush=True,
            )
            return False
        return True
    last_aborted: dict | None = None
    last_empty: dict | None = None
    for attempt in range(1, max_retries + 1):
        for _rk in ("reasoning_effort", "thinking", "chat_template_kwargs"):
            body.pop(_rk, None)
        body.update(_build_reasoning_body(current_reasoning, api_url))
        # Stay inside the client-side budget before every attempt: this is what
        # keeps parallel stages (section map-reduce, function recovery) from
        # throttling each other. 2026-09-28: a 4-way x 17-section burst against
        # 30-60K-token prompts produced HTTP 429 on 4 of 5 campaign cases.
        waited = llm_budget_acquire(estimate_llm_tokens(prompt))
        if waited >= 1.0 and _budget_should_log_wait():
            # Rate-limited: a capped pool logs one line per queued call, which on a
            # 165-candidate recovery stage was 269 lines and drowned the run log
            # (observed 2026-09-28). First wait, then ~one a minute, with a count.
            print(f"[llm_budget] paced {waited:.1f}s to stay inside "
                  f"{_llm_rpm_limit()} RPM / {_llm_tpm_limit()} TPM / "
                  f"{_llm_concurrency_limit()} in-flight "
                  f"(wait {_LLM_BUDGET_WAIT_COUNT})", flush=True)
        try:
            req = urllib.request.Request(
                api_url,
                data=json.dumps(body).encode(),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {api_key}",
                },
                method="POST",
            )
            # In-flight cap: hold a slot only for the request itself, never across
            # a backoff sleep, so a throttled thread cannot starve the others.
            sem = llm_semaphore()
            sem.acquire()
            try:
                data, smetrics = (None, {})
                if _llm_streaming_enabled() and tools is None:
                    data, smetrics = _run_with_deadline(
                        lambda: _post_llm_streaming(
                            api_url,
                            {"Content-Type": "application/json",
                             "Authorization": f"Bearer {api_key}"},
                            body, attempt_timeout_s),
                        attempt_timeout_s, "LLM streaming request")
                    if data is not None:
                        _log_llm_timing(attempt, max_retries,
                                        effective_model, smetrics,
                                        current_reasoning)
                if data is None:
                    # Either streaming is off, or the endpoint ignored it.
                    # Either way a plain POST is the correct fallback -- but say
                    # which, so a persistently broken stream is visible instead
                    # of looking like normal provider behaviour.
                    if smetrics.get("error"):
                        print(f"[llm_judge] streaming failed "
                              f"({smetrics['error']}); falling back to a plain "
                              f"POST", flush=True)
                    raw_body = _http_post_bytes(
                        req, attempt_timeout_s, "LLM request")
                    data = json.loads(raw_body.decode())
                    _log_llm_timing(attempt, max_retries, effective_model,
                                    {"streamed": False}, current_reasoning)
            finally:
                sem.release()
            data = _attach_request_audit(
                data, attempt_number=attempt,
                timeout_seconds=attempt_timeout_s)
            llm_usage_journal(model=effective_model, response=data,
                              note=f"attempt={attempt}")
            if _finish_reason(data) == "abort" and attempt < max_retries:
                # Provider aborted mid-reasoning (e.g. on long prompts): downgrade
                # reasoning effort one notch and retry. Agnes has no documented
                # effort ladder; retry with its configured Thinking toggle rather
                # than treating one provider abort as a reason to disable it.
                # Never silently return truncated content.
                nxt = _next_lower_effort(current_reasoning)
                if nxt == current_reasoning:
                    last_aborted = data
                    if _is_agnes_api(api_url):
                        sleep_s = 2 ** attempt + random.uniform(0, 1.0)
                        if _can_retry_after(sleep_s,
                                            why="Agnes aborted the response"):
                            print(
                                f"[llm_judge] attempt {attempt}/{max_retries} "
                                f"finish_reason=abort; retrying once at the same "
                                f"configured Thinking setting={current_reasoning!r} "
                                f"after {sleep_s:.1f}s",
                                flush=True,
                            )
                            time.sleep(sleep_s)
                            continue
                    print(
                        f"[llm_judge] no supported reasoning step-down exists "
                        f"for {effective_model}; preserving "
                        f"reasoning={current_reasoning!r}",
                        flush=True,
                    )
                    break
                print(
                    f"[llm_judge] attempt {attempt}/{max_retries} "
                    f"finish_reason=abort (reasoning={current_reasoning}); "
                    f"retrying with reasoning={nxt}",
                    flush=True,
                )
                current_reasoning = nxt
                if not _can_retry_after(2 ** attempt + random.uniform(0, 1.0),
                                        why="provider aborted mid-reasoning"):
                    break
                time.sleep(2 ** attempt + random.uniform(0, 1.0))  # jitter
                continue
            if _finish_reason(data) == "abort":
                # Last attempt aborted — break to the no-thinking fallback.
                last_aborted = data
                break
            if not _llm_response_has_usable_content(data):
                if attempt < max_retries:
                    stream_missing_finish = (
                        bool(smetrics.get("streamed"))
                        and not _finish_reason(data)
                    )
                    if stream_missing_finish and not same_effort_stream_retry_done:
                        # An SSE stream that closes without finish_reason is
                        # incomplete. The provider may have closed a slow
                        # generation at the client's read deadline, so retry
                        # once at the same Thinking setting with a longer
                        # window before using the step-down ladder.
                        same_effort_stream_retry_done = True
                        sleep_s = 2 ** attempt + random.uniform(0, 1.0)
                        remaining = (
                            _budget_remaining() - int(sleep_s)
                            if budget_deadline is not None
                            else base_timeout_s * 2
                        )
                        window = min(base_timeout_s * 2, max(0, remaining))
                        if (budget_deadline is not None
                                and window < base_timeout_s
                                and not _is_agnes_api(api_url)):
                            print(
                                f"[llm_judge] attempt {attempt}/{max_retries} "
                                "stream ended without finish_reason; only "
                                f"{window}s remain after backoff, under the "
                                f"{base_timeout_s}s same-effort retry window — "
                                "skipping to the no-thinking fallback",
                                flush=True,
                            )
                            last_empty = data
                            break
                        attempt_timeout_s = window
                        print(
                            f"[llm_judge] attempt {attempt}/{max_retries} "
                            "stream ended without finish_reason; retrying once "
                            f"with the same reasoning={current_reasoning} and "
                            f"a {attempt_timeout_s}s window",
                            flush=True,
                        )
                        if not _can_retry_after(
                                sleep_s,
                                why="stream ended without finish_reason"):
                            last_empty = data
                            break
                        time.sleep(sleep_s)
                        continue
                    nxt = _next_lower_effort(current_reasoning)
                    if nxt == current_reasoning:
                        last_empty = data
                        # The provider documents no lower reasoning rung.
                        # Agnes keeps its configured Thinking setting; StepFun
                        # documents low/medium/high with no off switch, and its
                        # empty-content responses are a transient class (12 in
                        # one publish stage, 2026-11-18) -- a bounded
                        # same-effort retry is the correct recovery, where the
                        # phantom `disabled` rung used to give up and lose the
                        # section.
                        if (_is_agnes_api(api_url)
                                or _is_stepfun_api(api_url)
                                or _is_deeprelay_api(api_url)):
                            sleep_s = 2 ** attempt + random.uniform(0, 1.0)
                            if _can_retry_after(
                                    sleep_s,
                                    why="provider returned no usable response"):
                                print(
                                    f"[llm_judge] attempt {attempt}/{max_retries} "
                                    "returned no usable response; retrying at the "
                                    f"same configured effort="
                                    f"{current_reasoning!r} after {sleep_s:.1f}s",
                                    flush=True,
                                )
                                time.sleep(sleep_s)
                                continue
                        print(
                            f"[llm_judge] no lower supported reasoning effort "
                            f"remains after {current_reasoning!r}; not repeating "
                            "the same request",
                            flush=True,
                        )
                        break
                    print(
                        f"[llm_judge] attempt {attempt}/{max_retries} returned "
                        f"no usable content (reasoning={current_reasoning}, "
                        f"finish={_finish_reason(data)}); "
                        f"retrying with reasoning={nxt}",
                        flush=True,
                    )
                    current_reasoning = nxt
                    if not _can_retry_after(
                            2 ** attempt + random.uniform(0, 1.0),
                            why="attempt returned no usable content"):
                        break
                    time.sleep(2 ** attempt + random.uniform(0, 1.0))  # jitter
                    continue
                last_empty = data
                break
            return data
        except Exception as e:
            last_error = e
            # HTTP 429: the provider is throttling us. Log what it says (limit type,
            # Retry-After) and back off accordingly - honouring Retry-After and
            # adding jitter, so N throttled threads do not re-fire in lockstep
            # (2026-09-28: fixed 2s/4s backoff with no jitter turned one throttle
            # into a self-inflicted retry storm).
            if getattr(e, "code", None) == 429:
                retry_after = ""
                detail = ""
                try:
                    retry_after = (e.headers or {}).get("Retry-After", "")  # type: ignore[union-attr]
                    raw = e.read()  # type: ignore[union-attr]
                    detail = raw.decode("utf-8", "replace")[:200] if raw else ""
                except Exception:
                    pass
                if attempt < max_retries:
                    base = 2 ** attempt
                    if retry_after:
                        try:
                            # Cap the provider's own Retry-After at the
                            # caller's remaining budget. It was trusted
                            # unboundedly, so a provider answering
                            # "Retry-After: 120" against a 180 s budget produced
                            # two sleeps of 121 s and 120 s -- a 241 s span from
                            # backoff alone, and past the deadline before the
                            # next request was even sent.
                            asked = float(retry_after)
                        except ValueError:
                            asked = 0.0
                        if budget_deadline is not None:
                            room = max(0, _budget_remaining()
                                       - _MIN_VIABLE_RETRY_S)
                            asked = min(asked, max(0, room))
                        base = max(base, asked)
                    sleep_s = base + random.uniform(0, 1.5)
                    if not _can_retry_after(sleep_s,
                                            why="provider throttled us"):
                        break
                    print(
                        f"[llm_judge] attempt {attempt}/{max_retries} HTTP 429 "
                        f"model={effective_model} "
                        f"(retry_after={retry_after or 'n/a'}"
                        f"{', body=' + detail if detail else ''}); "
                        f"retrying in {sleep_s:.1f}s",
                        flush=True,
                    )
                    time.sleep(sleep_s)
                    continue
            http_status = getattr(e, "code", None)
            if (isinstance(http_status, int)
                    and 400 <= http_status < 500
                    and http_status not in {408, 425, 429}):
                # Authentication, billing, and model errors are not transient.
                # HTTP 400 specifically is the exception: measured live on the
                # WinRE-boosted S1 run (RC-72, 2026-11-11), this provider
                # returns 400 as a CAPACITY error under load — the exact same
                # payload succeeded on replay twice. A permanent request-shape
                # error also fails the retry, so retrying 400 once costs one
                # extra call on real shape errors and recovers whole report
                # sections on the capacity ones. 401/403/404/422 stay
                # non-retryable (shape/auth/class problems never heal).
                _body = ""
                try:
                    _raw = e.read()  # type: ignore[union-attr]
                    _body = _raw.decode("utf-8", "replace")[:300] if _raw else ""
                except Exception:  # noqa: BLE001
                    _body = ""
                if http_status == 400 and not same_effort_retry_done:
                    same_effort_retry_done = True
                    print(
                        f"[llm_judge] attempt {attempt}/{max_retries} HTTP 400 "
                        f"(body={_body[:200] or 'n/a'}); retrying once — this "
                        "provider returns 400 as a capacity error under load",
                        flush=True,
                    )
                    time.sleep(20)
                    continue
                print(
                    f"[llm_judge] attempt {attempt}/{max_retries} HTTP "
                    f"{http_status} is non-retryable; stopping this request"
                    + (f" (body={_body[:200]})" if _body else ""),
                    flush=True,
                )
                break
            _timeout_err = (
                isinstance(e, TimeoutError)
                or "timed out" in str(e).lower()
                or "timeout" in str(e).lower()
            )
            if _timeout_err:
                if not same_effort_retry_done:
                    # Retry ONCE at the same effort before giving up on
                    # thinking. A provider stall and a genuinely slow job are
                    # indistinguishable from inside the client, so going
                    # straight to no-thinking turned one transient stall into a
                    # stub report: on 2026-09-30 nspack and win32k_dll both went
                    # red on tech2_no_stubs / no_tech2_fallback after a single
                    # 600 s timeout. Exactly one retry keeps the "don't walk the
                    # whole ladder" property (2 thinking windows, not 5) while
                    # giving a stall a genuine second chance.
                    same_effort_retry_done = True
                    # Budget is a deadline: grant only what actually fits.
                    #
                    # This used to compare the remaining budget against the
                    # NOMINAL window and break when it did not fit, which meant
                    # the natural `budget = 2 x timeout` configuration disabled
                    # the same-effort retry entirely: after attempt 1 burns its
                    # full 600 s window, 598 s remain, a 598 s window would have
                    # fit perfectly, and the ladder skipped straight to the
                    # no-thinking fallback -- while logging "no budget left" and
                    # printing the 598 s it was throwing away. Compare against
                    # the window that would actually be granted instead.
                    sleep_s = 2 ** attempt + random.uniform(0, 1.0)
                    used_window = attempt_timeout_s
                    remaining = (_budget_remaining() - int(sleep_s)
                                 if budget_deadline is not None else base_timeout_s * 2)
                    window = min(base_timeout_s * 2, max(0, remaining))
                    if (budget_deadline is not None
                            and window < base_timeout_s
                            and not _is_agnes_api(api_url)):
                        print(
                            f"[llm_judge] attempt {attempt}/{max_retries} timed "
                            f"out after {used_window}s (reasoning="
                            f"{current_reasoning}); only {window}s would remain "
                            f"after a {sleep_s:.1f}s backoff, under the "
                            f"{base_timeout_s}s nominal window — skipping to "
                            "the no-thinking fallback",
                            flush=True,
                        )
                        break
                    attempt_timeout_s = (
                        window if budget_deadline is not None
                        else base_timeout_s * 2)
                    print(
                        f"[llm_judge] attempt {attempt}/{max_retries} timed "
                        f"out after {used_window}s (reasoning="
                        f"{current_reasoning}); retrying once at the same "
                        f"effort with a {attempt_timeout_s}s window in "
                        f"{sleep_s:.1f}s",
                        flush=True,
                    )
                    time.sleep(sleep_s)
                    continue
                # A hung thinking-path call burns the whole read window per
                # effort level; skip the step-down ladder and go straight to
                # the no-thinking fallback (rehearsal 2026-09-21: 600s
                # timeouts at high/medium/low burned ~27 min in one stage).
                print(
                    f"[llm_judge] attempt {attempt}/{max_retries} timed out "
                    f"after {attempt_timeout_s}s — skipping to the "
                    "no-thinking fallback",
                    flush=True,
                )
                break
            if attempt < max_retries:
                sleep_s = 2 ** attempt
                if not _can_retry_after(sleep_s, why="attempt failed"):
                    break
                print(f"[llm_judge] attempt {attempt}/{max_retries} failed ({type(e).__name__}: {e}); retrying in {sleep_s}s...", flush=True)
                time.sleep(sleep_s)
            else:
                break

    # Final fallback after a timeout, empty response, or provider abort. For
    # providers with a documented disabled-thinking switch, disable thinking.
    # Meta's API has no such switch, so use a lower documented effort instead
    # of omitting the field and silently restoring the provider default.
    err_is_timeout = last_error is not None and (
        isinstance(last_error, TimeoutError)
        or "timed out" in str(last_error).lower()
        or "timeout" in str(last_error).lower()
    )
    if last_aborted is not None or last_empty is not None or err_is_timeout:
        _why = (
            "timeout" if err_is_timeout
            else ("empty response" if last_empty is not None else "abort")
        )
        fallback_reasoning = _final_fallback_effort(current_reasoning)
        if fallback_reasoning is None or (
                fallback_reasoning == "disabled"
                and (current_reasoning or "").strip().lower() == "disabled"):
            if last_aborted is not None:
                aborted_choice = (last_aborted.get("choices") or [{}])[0]
                response_id = last_aborted.get("id")
                failure = RuntimeError(
                    "llm_judge response was aborted after bounded retries "
                    f"(finish_reason={aborted_choice.get('finish_reason')!r}, "
                    f"response_id={response_id or 'unavailable'}); the configured "
                    "provider exposes no lower reasoning-effort setting, so its "
                    "Thinking mode was kept unchanged"
                )
                failure.llm_metadata = {
                    "finish_reason": aborted_choice.get("finish_reason"),
                    "response_id": response_id,
                    "model": last_aborted.get("model"),
                    "usage": last_aborted.get("usage"),
                    "request_audit": last_aborted.get("_cadre_request_audit"),
                    "attempt_number": (last_aborted.get("_cadre_request_audit") or {}).get(
                        "attempt_number"),
                }
                raise failure
            if last_empty is not None:
                failure = RuntimeError(
                    "llm_judge provider returned no usable response after bounded "
                    f"retries (model={last_empty.get('model') or effective_model}); "
                    "the configured provider exposes no lower reasoning-effort "
                    "setting, so its Thinking mode was kept unchanged"
                )
                failure.llm_metadata = {
                    "finish_reason": _finish_reason(last_empty),
                    "response_id": last_empty.get("id"),
                    "model": last_empty.get("model"),
                    "usage": last_empty.get("usage"),
                    "request_audit": last_empty.get("_cadre_request_audit"),
                    "attempt_number": (last_empty.get("_cadre_request_audit") or {}).get(
                        "attempt_number"),
                }
                raise failure
            print(
                f"[llm_judge] retries exhausted ({_why}); no lower supported "
                f"reasoning setting remains after {current_reasoning!r}",
                flush=True,
            )
            raise last_error or RuntimeError(
                "llm_judge has no lower reasoning fallback")
        # The fallback is a real request too: it gets what is left of the
        # caller's budget, and if nothing meaningful is left it does not run --
        # a third window inside a budget that could not fit a second is the
        # same overrun in a different coat.
        fallback_window_s = timeout_s
        remaining = _budget_remaining()
        if budget_deadline is not None:
            if remaining < 30:
                print(
                    f"[llm_judge] no budget left for the reasoning fallback "
                    f"({remaining}s remaining)",
                    flush=True,
                )
                raise last_error or RuntimeError("llm_judge budget exhausted")
            fallback_window_s = min(timeout_s, remaining)
        fallback_label = (
            f"reasoning_effort={fallback_reasoning}"
            if (_is_meta_api(api_url)
                or _is_stepfun_api(api_url)
                or _is_deeprelay_api(api_url))
            else "thinking disabled"
        )
        print(
            f"[llm_judge] retries exhausted ({_why}); final attempt with "
            f"{fallback_label} (window {fallback_window_s}s)",
            flush=True,
        )
        for _rk in ("reasoning_effort", "thinking", "chat_template_kwargs"):
            body.pop(_rk, None)
        body.update(_build_reasoning_body(fallback_reasoning, api_url))
        try:
            req = urllib.request.Request(
                api_url,
                data=json.dumps(body).encode(),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {api_key}",
                },
                method="POST",
            )
            raw_fallback = _http_post_bytes(
                req, fallback_window_s, "LLM fallback request")
            data = json.loads(raw_fallback.decode())
            data = _attach_request_audit(
                data, attempt_number=f"final-reasoning-{fallback_reasoning}",
                timeout_seconds=fallback_window_s)
            llm_usage_journal(model=effective_model, response=data,
                              note=f"attempt=final-reasoning-{fallback_reasoning}")
            return data
        except Exception as e:
            last_error = e
            print(
                f"[llm_judge] final {fallback_label} attempt failed "
                f"({type(e).__name__}: {e})",
                flush=True,
            )

    raise last_error or RuntimeError("llm_judge failed")


def llm_call_metadata(response: dict) -> dict:
    """Extract auditable LLM metadata from a chat-completions response.
    Use this in every place that records `model: <name>` so we capture the
    RESPONSE-side model (verifying the request model) and reasoning tokens.
    """
    if not isinstance(response, dict):
        return {}
    usage = response.get("usage") or {}
    details = usage.get("completion_tokens_details") or {}
    return {
        "request_model": None,  # caller fills in
        "response_model": response.get("model"),
        "response_id": response.get("id"),
        "system_fingerprint": response.get("system_fingerprint"),
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "reasoning_tokens": details.get("reasoning_tokens"),
        "is_reasoning_model": bool(details.get("reasoning_tokens", 0) > 0),
    }


REPORT_WRITER_TOOL = report_writer_tool_schema()


def llm_report(prompt: str, **kwargs) -> dict:
    """Request a report through a constrained function-call response.

    JSON-in-message report envelopes were repeatedly malformed by the provider
    (including invalid Windows-path escapes), causing valid Markdown to be
    mistaken for an incomplete draft. Function arguments use the chat API's
    structured tool-call channel; callers still validate report content and
    preserve the exact raw response for the run audit.
    """
    if "tools" in kwargs or "tool_choice" in kwargs:
        raise ValueError("llm_report owns its structured report tool contract")
    return llm_judge(
        prompt,
        tools=[REPORT_WRITER_TOOL],
        tool_choice={"type": "function", "function": {"name": "submit_report"}},
        **kwargs,
    )


def extract_llm_report(
    response: dict,
    *,
    require_schema: bool = False,
    section_only: bool = True,
    heading_level: int = 2,
) -> dict:
    """Validate and extract the one structured report returned by llm_report.

    The claim-level schema is the production contract: `sections` is rendered
    deterministically and every observation/table row must carry its citation.
    `markdown` is accepted only for legacy callers and is rejected when
    `require_schema=True`, so a master/technical publisher cannot silently fall
    back to uncited free-form prose.
    """
    choices = response.get("choices") if isinstance(response, dict) else None
    choice = (choices or [{}])[0] if isinstance(choices, list) else {}
    finish_reason = choice.get("finish_reason")
    if finish_reason not in ("tool_calls", "stop"):
        raise ValueError(f"report writer returned incomplete output (finish_reason={finish_reason})")
    message = choice.get("message") or {}
    calls = message.get("tool_calls")
    if not isinstance(calls, list) or len(calls) != 1 or not isinstance(calls[0], dict):
        raise ValueError("report writer must return exactly one submit_report tool call")
    function = calls[0].get("function")
    if (not isinstance(function, dict)
            or function.get("name") != "submit_report"
            or not isinstance(function.get("arguments"), str)):
        raise ValueError("report writer returned an unexpected tool call")
    payload = json.loads(function["arguments"])
    if not isinstance(payload, dict) or set(payload) - {"title", "markdown", "sections"}:
        raise ValueError("submit_report returned unexpected arguments")
    if "sections" in payload:
        document = {
            "title": str(payload.get("title") or "RE Report"),
            "sections": normalize_sections(payload["sections"]),
        }
        document = normalize_report_document(document)
        markdown = render_report_document(
            document,
            heading_level=heading_level,
            section_only=section_only,
        )
        return {
            "title": document["title"],
            "markdown": markdown,
            "source": "llm_judge",
            "schema_used": True,
            "document": document,
        }
    if require_schema:
        raise ReportSchemaError([
            "submit_report must return the claim-level `sections` schema; "
            "Markdown-only output is not accepted for this report"
        ])
    if not isinstance(payload.get("markdown"), str) or not payload["markdown"].strip():
        raise ValueError("submit_report requires a non-empty Markdown string and optional title")
    return {
        "title": str(payload.get("title") or "RE Report"),
        "markdown": payload["markdown"],
        "source": "llm_judge",
        "schema_used": False,
    }


def llm_report_structured(
    prompt: str,
    *,
    section_only: bool = True,
    heading_level: int = 2,
    retries: int = 1,
    call: Any = None,
    **kwargs,
) -> tuple[dict, dict]:
    """Request a claim-level report, retrying once on a schema violation.

    Transport errors from `llm_report` propagate unchanged: they belong to the
    provider ladder, not to the report schema. Only extraction/validation
    failures trigger the bounded correction pass.
    """
    original = prompt
    last_error: Exception | None = None
    attempts = max(0, int(retries)) + 1
    invoke = call or llm_report
    for attempt in range(attempts):
        response = invoke(prompt, **kwargs)
        try:
            parsed = extract_llm_report(
                response,
                require_schema=True,
                section_only=section_only,
                heading_level=heading_level,
            )
            return response, parsed
        except (ReportSchemaError, ValueError, json.JSONDecodeError) as exc:
            last_error = exc
            if attempt + 1 >= attempts:
                break
            prompt = (
                f"{original}\n\n## SCHEMA CORRECTION\n"
                f"The previous response was rejected: {exc}\n"
                "Return the same content again using the claim-level `sections` "
                "schema. Every observation and every table row must carry "
                "`source`, `query_or_table` and `row_or_rule`. Put interpretation "
                "in `assessment` or `recommendation` blocks; do not return a "
                "Markdown-only report. A requested section with no supported "
                "findings must contain one `note` or `assessment` block; never "
                "return `sections: []` or omit the section. Use one exact scalar "
                "locator per observation/table row, split compound claims, and "
                "do not combine JSONPaths or sources with `and`, commas, or "
                "semicolons.\n"
                "`sections` must be a JSON ARRAY of section objects, each with "
                "`heading` and `blocks`. Do not return it as a JSON string, do "
                "not wrap it in an object, and do not add an `Evidence`/`Source` "
                "column to a table: the renderer adds that column itself from "
                "the row's citation."
            )
    if last_error is not None:
        # Preserve the rejected model output for diagnosis. The publisher writes
        # this to a failed-raw artifact; without it, a schema rejection is
        # indistinguishable from a provider failure after the fact.
        try:
            last_error.raw_response = response  # type: ignore[attr-defined]
        except Exception:
            pass
    raise last_error if last_error else RuntimeError("structured report failed")


_LLM_USAGE_LOCK = __import__("threading").Lock()


def llm_usage_journal(
    *,
    model: str,
    response: dict,
    stage: str = "",
    note: str = "",
) -> None:
    """Append one LLM call's usage (tokens + cost) to a JSONL journal.

    Env `REVAI_LLM_USAGE_JOURNAL` (path) enables it — used by the provider
    benchmark (#9) for documented per-model evidence. Records OpenRouter's
    real `usage.cost` (USD) when present, reasoning tokens, response model.
    Never raises: journaling must not break the pipeline.
    """
    try:
        journal = os.environ.get("REVAI_LLM_USAGE_JOURNAL") or ""
        if not journal:
            return
        usage = (response or {}).get("usage") or {}
        details = usage.get("completion_tokens_details") or {}
        entry = {
            "ts": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            "stage": stage or os.path.basename(sys.argv[0] or ""),
            "request_model": model,
            "response_model": (response or {}).get("model"),
            "generation_id": (response or {}).get("id"),
            "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "total_tokens": usage.get("total_tokens"),
            "reasoning_tokens": details.get("reasoning_tokens"),
            "cached_tokens": (usage.get("prompt_tokens_details") or {}).get("cached_tokens"),
            "cost_usd": usage.get("cost"),  # OpenRouter native field
            "cost_details": usage.get("cost_details"),
            "note": note,
        }
        with _LLM_USAGE_LOCK:
            with open(journal, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, default=str) + "\n")
    except Exception:
        pass


# Content keys LLMs may use for the markdown body. Providers / gateways differ:
#   openai-style: markdown · some providers: mark · generic: content/body/text
LLM_CONTENT_KEYS = ("markdown", "mark", "content", "body", "text", "report", "output")


def normalize_llm_content(data: dict | None) -> str:
    """Extract markdown body from a parsed LLM JSON dict, tolerating key variants.

    Accepts any of LLM_CONTENT_KEYS as the report body. If none present and the
    dict carries only scalar fields, returns "". Callers fall back to raw text.
    """
    if not isinstance(data, dict):
        return ""
    for k in LLM_CONTENT_KEYS:
        v = data.get(k)
        if isinstance(v, str) and v.strip():
            return v
    # Nested variants: {"report": {"markdown": ...}} or {"data": {"mark": ...}}
    for k in ("report", "data", "result", "response"):
        nested = data.get(k)
        if isinstance(nested, dict):
            for k2 in LLM_CONTENT_KEYS:
                v = nested.get(k2)
                if isinstance(v, str) and v.strip():
                    return v
    return ""


def normalize_llm_json(content: str) -> dict:
    """Parse LLM content into a dict, tolerating fences, prose wrap, and key variants.

    Guarantees the returned dict has a 'markdown' key if any content key existed.
    Falls back to {'markdown': content} for raw-markdown output.
    """
    s = (content or "").strip()
    # Strip markdown fences
    if s.startswith("```"):
        lines = s.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        s = "\n".join(lines).strip()
    data: dict | None = None
    try:
        parsed = json.loads(s)
        if isinstance(parsed, dict):
            data = parsed
    except json.JSONDecodeError:
        pass
    if data is None:
        start, end = s.find("{"), s.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(s[start : end + 1])
                if isinstance(parsed, dict):
                    data = parsed
            except json.JSONDecodeError:
                pass
    if data is None:
        # Raw markdown output
        return {"title": "RE Report", "markdown": s, "source": "llm_raw_markdown"}
    md = normalize_llm_content(data)
    if md:
        data["markdown"] = md
    data.setdefault("source", "llm_judge")
    return data



class ToolScope:
    """Per-MCP-tool call-time policy.

    MCP servers already do their own argument validation. This ToolScope is
    defense-in-depth for the v2 layer: a hard `denied_args` block, plus a
    simple `read_only` flag that detects shell-meta characters in path-like
    arguments. Not a sandbox; rely on `run_agent_sandbox.sh` for that.
    """

    __slots__ = ("name", "denied_args", "read_only", "cwd_allowlist")

    def __init__(
        self,
        name: str,
        denied_args: list[str] | None = None,
        read_only: bool = False,
        cwd_allowlist: list[str] | None = None,
    ):
        self.name = name
        self.denied_args = list(denied_args or ())
        self.read_only = read_only
        self.cwd_allowlist = list(cwd_allowlist or ())


# Default scopes shipped with v2.0 (2026-06-29):
#   - ghidra_query + ida_query: read-only SQL (no path writes)
#   - capa_analyze / floss_extract / yara_scan: read-only (path is read by tool)
#   - malcat_analyze: full (path is read, but allowlist restricts)
#   - ghidra_decompile: full
# Read-only tools: read paths under /opt/samples/ or /opt/sessions/.
# (ghidra_query / ida_query take a `sql` arg, not a path - cwd_allowlist is
# unused for those; the shell-meta check still applies to whatever they read.)
DEFAULT_MCP_SCOPES: dict[str, ToolScope] = {
    n: ToolScope(n, read_only=True, cwd_allowlist=["/opt/samples/", "/opt/sessions/"])
    for n in (
        "ghidra_query", "ida_query",
        "capa_analyze", "floss_extract", "yara_scan",
    )
}
DEFAULT_MCP_SCOPES["malcat_analyze"] = ToolScope(
    "malcat_analyze",
    read_only=True,
    cwd_allowlist=["/opt/samples/", "/home/remnux/.malcat/"],
)
# ghidra_decompile: full - decompilation writes back to the project
DEFAULT_MCP_SCOPES["ghidra_decompile"] = ToolScope("ghidra_decompile")


class McpJsonClient:
    """Minimal stdio MCP client for single-server subprocess calls.

    Process-group isolated, stderr-drained, and deadline-bounded: a hung MCP
    server (Malcat / ghidra-rpc) raises after REVAI_MCP_TIMEOUT_S (default 120)
    instead of blocking stdout.readline() forever, and close()/timeout tears
    down the whole server process tree.
    """

    proc: "subprocess.Popen[bytes]"

    def _timeout_s(self, override: float | None = None) -> float:
        raw = override
        if raw is None:
            raw = os.environ.get("REVAI_MCP_TIMEOUT_S", "120")
        try:
            val = float(raw)
        except (TypeError, ValueError):
            val = 120.0
        return max(0.05, val)

    def _stderr_text(self) -> str:
        with self._stderr_lock:
            return "".join(self._stderr_tail)

    def _w(self, payload: str) -> None:
        """One write + flush, swallowing a closed-pipe EPIPE."""
        proc = self.proc
        stdin = getattr(proc, "stdin", None)
        if stdin is None:
            return
        try:
            stdin.write(payload)
            stdin.flush()
        except (BrokenPipeError, ValueError, OSError):
            pass

    def _r(self, timeout: float | None = None) -> str:
        """Deadline-bounded readline; raises on timeout or dead server."""
        limit = self._timeout_s(timeout)
        if self._deadline is not None:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                self._timed_out = True
                terminate_process_tree(self.proc)
                raise TimeoutError(
                    f"MCP {self._name} total wall budget exceeded "
                    f"(stderr={self._stderr_text()[-300:]!r})")
            limit = min(limit, max(0.01, remaining))
        try:
            line = self._stdout_q.get(timeout=limit)
        except Exception as exc:  # queue.Empty
            self._timed_out = True
            terminate_process_tree(self.proc)
            raise TimeoutError(
                f"MCP {self._name} read timed out after {limit:g}s "
                f"(stderr={self._stderr_text()[-300:]!r})"
            ) from exc
        if line is None:
            err = self._stderr_text()
            raise RuntimeError(f"MCP {self._name} closed: {err}")
        return line

    def __init__(
        self,
        script: str,
        extra_args: list[str] | None = None,
        name: str = "v2",
        scopes: list["ToolScope"] | None = None,
        timeout: float | None = None,
        total_budget_s: float | None = None,
    ):
        """MCP JSON-RPC client with optional per-tool scope policy."""
        self._id = 0
        self._name = name
        self._scopes = {s.name: s for s in (scopes or [])}
        self._timeout_override = timeout
        self._deadline = (time.monotonic() + float(total_budget_s)
                          if total_budget_s and total_budget_s > 0 else None)
        self._timed_out = False
        self._stdout_q: "queue.Queue[str | None]" = queue.Queue()
        self._stderr_lock = threading.Lock()
        self._stderr_tail: list[str] = []
        # POSIX: start_new_session=True (process_group_popen_kwargs) puts the
        # MCP server in its own process group so timeout/close tears down the
        # whole tree (Windows: CREATE_NEW_PROCESS_GROUP + taskkill /T).
        self.proc = subprocess.Popen(  # type: ignore[assignment]
            [sys.executable, script, *(extra_args or [])],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            **process_group_popen_kwargs(),
        )
        self._stdout_thread = threading.Thread(
            target=self._drain_stdout, name=f"mcp-{name}-stdout", daemon=True)
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr, name=f"mcp-{name}-stderr", daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()
        try:
            self._call(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": name, "version": "0.2"},
                    },
                },
                timeout=timeout,
            )
            self._w(
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
            )
        except Exception:
            terminate_process_tree(self.proc)
            raise

    def _drain_stdout(self) -> None:
        stdout = getattr(self.proc, "stdout", None)
        try:
            if stdout is not None:
                for line in iter(stdout.readline, ""):
                    if not line:
                        break
                    self._stdout_q.put(line)
        except Exception:
            pass
        finally:
            self._stdout_q.put(None)

    def _drain_stderr(self) -> None:
        stderr = getattr(self.proc, "stderr", None)
        try:
            if stderr is not None:
                for line in iter(stderr.readline, ""):
                    if not line:
                        break
                    with self._stderr_lock:
                        self._stderr_tail.append(line[:500])
                        if len(self._stderr_tail) > 200:
                            del self._stderr_tail[:100]
        except Exception:
            pass

    def _enforce_scope(self, tool: str, arguments: dict) -> None:
        """Reject + raise if a scope is configured for `tool` and its rules
        are violated by `arguments`.

        Enforces:
          - denied_args: any argument name in this list is rejected.
          - read_only: True -> reject `path` / `src` / `file` arguments that
            contain shell-meta characters (`&&`, `;`, `|`, `$(`, backtick, redirects)
            OR do not start with any entry in cwd_allowlist.
          - cwd_allowlist: when set, an empty cwd_allowlist with read_only=True
            blocks ALL paths; a populated cwd_allowlist restricts reads to
            those prefixes.

        Argument ENFORCEMENT is intended as defense-in-depth against an LLM
        that starts calling creative arguments. It is NOT a sandbox.
        """
        scope = self._scopes.get(tool)
        if scope is None:
            return
        for k in (arguments or {}):
            if k in scope.denied_args:
                raise PermissionError(
                    f"MCP {self._name}: tool {tool} denies argument {k!r}"
                )
        if scope.read_only:
            for k in ("path", "src", "file"):
                v = (arguments or {}).get(k)
                if not isinstance(v, str):
                    continue
                # Reject shell-meta characters in path-like args.
                if any(tok in v for tok in ("&&", ";", "|", "$(", "`", " > ", " >> ")):
                    raise PermissionError(
                        f"MCP {self._name}: tool {tool} read_only - denied shell-meta in {k}={v!r}"
                    )
                # If cwd_allowlist is set, the path MUST start with one of
                # the allowed prefixes. Empty cwd_allowlist with read_only=True
                # blocks all paths.
                if scope.cwd_allowlist:
                    if not any(v.startswith(p) for p in scope.cwd_allowlist):
                        raise PermissionError(
                            f"MCP {self._name}: tool {tool} read_only - {k}={v!r} not under any allowlist prefix ({scope.cwd_allowlist})"
                        )
                else:
                    # read_only with empty allowlist = block everything
                    raise PermissionError(
                        f"MCP {self._name}: tool {tool} read_only - {k}={v!r} blocked (no cwd_allowlist configured)"
                    )

    def _call(self, msg: dict, timeout: float | None = None) -> dict:
        self._w(json.dumps(msg) + "\n")
        line = self._r(timeout=self._timeout_override if timeout is None else timeout)
        return json.loads(line)

    def call_tool(self, tool: str, arguments: dict, timeout: float | None = None) -> Any:
        self._enforce_scope(tool, arguments)
        self._id += 1
        resp = self._call(
            {
                "jsonrpc": "2.0",
                "id": self._id,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            },
            timeout=timeout,
        )
        result = resp.get("result", {})
        if result.get("isError"):
            raise RuntimeError(result["content"][0]["text"])
        text = result["content"][0]["text"]
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text

    def close(self):
        proc = getattr(self, "proc", None)
        if proc is None:
            return
        stdin = getattr(proc, "stdin", None)
        if stdin is not None:
            try:
                stdin.close()
            except Exception:
                pass
        try:
            if proc.poll() is None:
                proc.wait(timeout=1.0)
        except Exception:
            pass
        if proc.poll() is None or self._timed_out:
            terminate_process_tree(proc)
        for stream_name in ("stdout", "stderr"):
            stream = getattr(proc, stream_name, None)
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass
