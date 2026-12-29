#!/usr/bin/env python3
"""Regression: hollow LLM responses (valid JSON, no content) must be detected.

Deployment rehearsal 2026-09-21: the provider returned finish_reason=stop with
`{"Technical Malware Analysis Report v2 - <sha>":""}` — llm_judge accepted it and
the technical report came back empty (deterministic fallback + red quality).
llm_judge now retries such responses with thinking disabled instead of returning
them; these tests pin the shapes the detector must catch and must allow.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "revai"))

from v2_lib import _llm_response_has_usable_content  # noqa: E402


def _resp(content):
    return {
        "choices": [
            {"message": {"role": "assistant", "content": content},
             "finish_reason": "stop"}
        ]
    }


def test_hollow_single_key_object_is_not_usable():
    assert not _llm_response_has_usable_content(
        _resp('{"Technical Malware Analysis Report v2 - abc123":""}')
    )


def test_empty_content_is_not_usable():
    assert not _llm_response_has_usable_content(_resp(""))
    assert not _llm_response_has_usable_content(_resp("   \n"))
    assert not _llm_response_has_usable_content({"choices": [{"message": {}}]})


_REAL_BODY = (
    "## Executive Summary\n"
    "We assess the sample as suspicious based on the protection-only evidence; "
    "no C2, persistence or injection was observed (source: capa). " * 4
)


def test_markdown_object_is_usable():
    assert _llm_response_has_usable_content(
        _resp(json.dumps({"markdown": _REAL_BODY, "source": "llm_judge"}))
    )


def test_corrupted_key_but_real_markdown_is_still_usable():
    # Observed master-report shape: a junk key "," with an empty value next to a
    # populated markdown field (valid JSON, salvageable).
    payload = json.dumps({",": "", "markdown": _REAL_BODY, "source": "llm_judge"})
    assert _llm_response_has_usable_content(_resp(payload))


def test_raw_markdown_is_usable():
    assert _llm_response_has_usable_content(_resp("## Report\nbody text"))


def test_verdict_json_is_usable():
    assert _llm_response_has_usable_content(
        _resp('{"verdict":"malicious","score":80,"family_guess":"x"}')
    )


def test_json_list_usable_only_when_non_empty():
    assert _llm_response_has_usable_content(_resp('[{"name":"a"}]'))
    assert not _llm_response_has_usable_content(_resp("[]"))


def test_repeated_token_garbage_is_not_usable():
    """Rehearsal regression (2026-09-21): the provider returned ~275 KB of one
    repeated placeholder token at high reasoning effort."""
    assert not _llm_response_has_usable_content(_resp("final_placeholder " * 500))


def test_json_with_degenerate_markdown_is_not_usable():
    import json as _json
    garbage = _json.dumps({"markdown": "final_placeholder " * 500, "source": "llm_judge"})
    assert not _llm_response_has_usable_content(_resp(garbage))


def test_normally_repeated_prose_is_still_usable():
    prose = (
        "The sample resolves APIs dynamically (source: capa, top_rules), which "
        "indicates packed execution flow (source: pe_imports). "
    ) * 40
    assert _llm_response_has_usable_content(_resp(prose))


def test_whitespace_dominated_content_is_not_usable():
    """Rehearsal regression (2026-09-22): the model degenerated into 64k
    whitespace tokens after a '{"' prefix (finish_reason=length)."""
    assert not _llm_response_has_usable_content(_resp('{"' + " \t\n" * 3000))


def test_length_truncation_is_not_usable():
    payload = '{"markdown":"' + "long report text " * 200
    resp = _resp(payload)
    resp["choices"][0]["finish_reason"] = "length"
    assert not _llm_response_has_usable_content(resp)


def test_llm_judge_reasoning_override(monkeypatch):
    """llm_judge must honor an explicit reasoning override for one call."""
    import json as _json
    import urllib.request

    import v2_lib as _v2

    calls = []

    class _FakeResp:
        def __init__(self, payload):
            self._payload = payload

        def read(self):
            return self._payload

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None):
        calls.append(_json.loads(req.data.decode()))
        return _FakeResp(_json.dumps({
            "choices": [{"message": {"role": "assistant", "content": '{"verdict":"unknown"}'}, "finish_reason": "stop"}],
            "usage": {},
        }).encode())

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setenv("REVAI_LLM_API_KEY", "k")
    monkeypatch.setenv("REVAI_LLM_API_URL", "http://localhost/v1/chat/completions")
    monkeypatch.setenv("REVAI_LLM_MODEL", "step-5-preview")
    monkeypatch.setenv("REVAI_LLM_REASONING", "high")
    monkeypatch.setenv("REVAI_LLM_STREAM", "0")

    # Generic OpenAI-compatible endpoints omit non-standard `thinking` objects
    # (which trigger HTTP 400 on OpenAI/vLLM/LM Studio/Ollama).
    _v2.llm_judge("probe", reasoning="disabled")
    assert "thinking" not in calls[0]
    assert "reasoning_effort" not in calls[0]

    # DeepRelay maps disabled -> reasoning_effort="none".
    monkeypatch.setenv("REVAI_LLM_API_URL", "https://api.deeprelay.ai/v1/chat/completions")
    _v2.llm_judge("probe", reasoning="disabled")
    assert calls[1]["reasoning_effort"] == "none"

    # Agnes maps disabled -> chat_template_kwargs.enable_thinking=False.
    monkeypatch.setenv("REVAI_LLM_API_URL", "https://apihub.agnes-ai.com/v1/chat/completions")
    _v2.llm_judge("probe", reasoning="disabled")
    assert calls[2]["chat_template_kwargs"] == {"enable_thinking": False}


def test_json_with_empty_report_body_is_not_usable():
    """Rehearsal regression (2026-09-22): {"markdown":"", "sections_present":
    [...]} was accepted as usable because the section list is non-empty."""
    import json as _json
    payload = _json.dumps({
        "markdown": "",
        "sections_present": ["1. Executive Summary", "2. Sample Metadata"],
        "source": "llm_judge",
    })
    assert not _llm_response_has_usable_content(_resp(payload))


def test_json_with_real_body_is_usable():
    import json as _json
    payload = _json.dumps({
        "markdown": _REAL_BODY,
        "sections_present": ["Executive Summary"],
        "source": "llm_judge",
    })
    assert _llm_response_has_usable_content(_resp(payload))


def test_placeholder_stub_bodies_are_not_usable():
    """Rehearsal regression (2026-09-22): the provider stubbed the technical
    report with {"markdown":"placeholder"} and {"":"x"}."""
    import json as _json
    assert not _llm_response_has_usable_content(
        _resp(_json.dumps({"markdown": "placeholder"}))
    )
    assert not _llm_response_has_usable_content(_resp(_json.dumps({"": "x"})))


def test_short_verdict_answers_still_usable():
    import json as _json
    assert _llm_response_has_usable_content(
        _resp(_json.dumps({"verdict": "unknown"}))
    )


def test_timeout_skips_ladder_to_no_thinking(monkeypatch):
    """A hung thinking-path call must jump straight to the disabled attempt
    (each effort level would otherwise burn the full read window)."""
    import json as _json
    import urllib.request

    import v2_lib as _v2

    calls = []
    windows = []

    class _FakeResp:
        def __init__(self, payload):
            self._payload = payload

        def read(self):
            return self._payload

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None):
        body = _json.loads(req.data.decode())
        calls.append(body)
        windows.append(timeout)
        if len(calls) == 1:
            raise TimeoutError("The read operation timed out")
        if len(calls) == 2:
            # the same-effort retry also hangs: a genuinely stuck endpoint
            raise TimeoutError("The read operation timed out")
        return _FakeResp(_json.dumps({
            "choices": [{"message": {
                "role": "assistant",
                "content": '{"verdict":"suspicious","score":45}',
            }}],
            "usage": {},
        }).encode())

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setenv("REVAI_LLM_API_KEY", "test-key")
    monkeypatch.setenv("REVAI_LLM_API_URL", "http://localhost/v1/chat/completions")
    monkeypatch.setenv("REVAI_LLM_MODEL", "step-5-preview")
    monkeypatch.setenv("REVAI_LLM_REASONING", "high")

    out = _v2.llm_judge("probe")
    # The ladder is still skipped, but a hung call now earns ONE same-effort
    # retry first (2026-09-30: a single 600 s timeout was turning into a stub
    # report on nspack and win32k_dll). So: hang, same-effort retry, then
    # straight to no-thinking -- never the full high -> medium -> low walk.
    assert len(calls) == 3, (
        f"expected hang + one same-effort retry + no-thinking, got "
        f"{len(calls)} calls")
    assert calls[0].get("reasoning_effort") == "high"
    assert calls[1].get("reasoning_effort") == calls[0].get("reasoning_effort"), (
        "the second attempt must stay at the same reasoning effort")
    assert "thinking" not in calls[1]
    assert "thinking" not in calls[2]
    assert "reasoning_effort" not in calls[2]
    efforts = [c.get("reasoning_effort") for c in calls]
    assert "medium" not in efforts and "low" not in efforts, (
        f"the step-down ladder was walked: {efforts}")
    # The retry must get a LONGER window, not an identical one: win32k_dll's
    # technical prompt is 1.5x nspack's and timed out 4x at a flat 600 s, which
    # an immediate same-window retry cannot rescue.
    assert windows[1] == windows[0] * 2, (
        f"same-effort retry should escalate the window: {windows[:2]}")
    assert out["choices"][0]["message"]["content"]
