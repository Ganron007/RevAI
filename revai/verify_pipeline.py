#!/usr/bin/env python3
"""Pipeline verification harness (read-only, stdlib only).

Answers "is the pipeline wired the way we designed it?" with checks that fail
loudly instead of silently drifting. Every check is deterministic and
side-effect free; run it in the repo (source layout) or on the VM (flat layout).

    python3 verify_pipeline.py            # human output, exit 1 on failure
    python3 verify_pipeline.py --json     # machine output

Checks
  1. syntax          every Python file compiles
  2. registry        TOOL_MANIFEST <-> real functions, ToolRegistry <->
                     TOOL_DESCRIPTIONS, LangGraph tool list <- ToolRegistry
  3. docs counts     README / architecture / tool-stack / SVGs agree with code
  4. hygiene         no private-repo references, lab IPs, model names, secrets
  5. regression      the tests that guard past regressions are present
  6. env contract    REVAI_* names documented vs referenced in code
"""

from __future__ import annotations

import argparse
import ast
import json
import py_compile
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent if (HERE.parent / "assets").is_dir() else HERE
#: On the VM the flat runtime dir is both "code" and "root".
CODE = HERE
FAILURES: list[str] = []
WARNINGS: list[str] = []
RESULTS: list[dict] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append({"check": name, "ok": bool(ok), "detail": detail})
    if not ok:
        FAILURES.append(f"{name}: {detail}")
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" - {detail}" if detail else ""))


def warn(name: str, detail: str) -> None:
    WARNINGS.append(f"{name}: {detail}")
    RESULTS.append({"check": name, "ok": True, "detail": detail, "warning": True})
    print(f"[WARN] {name} - {detail}")


# --- 1. syntax -------------------------------------------------------------


def _read_v2_bundle() -> str:
    """Read `v2_lib.py` plus its `core/` submodules (v2.0.0 split)."""
    parts = [_read("v2_lib.py")]
    core_dir = CODE / "core"
    if core_dir.is_dir():
        for p in sorted(core_dir.glob("*.py")):
            parts.append(p.read_text(encoding="utf-8", errors="replace"))
    return "\n\n".join(parts)


def check_syntax() -> None:
    files = sorted(
        p for p in CODE.rglob("*.py")
        if "__pycache__" not in p.parts and ".pytest_cache" not in p.parts
    )
    bad: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        for path in files:
            try:
                py_compile.compile(str(path), cfile=str(Path(tmp) / (path.stem + ".pyc")),
                                   doraise=True)
            except py_compile.PyCompileError as exc:
                bad.append(f"{path.name}: {str(exc).splitlines()[-1][:120]}")
    check("syntax", not bad, f"{len(files)} files" if not bad else "; ".join(bad[:4]))


# --- 2. registry coherence -------------------------------------------------


def _read(name: str) -> str:
    return (CODE / name).read_text(encoding="utf-8", errors="replace")


def _block(text: str, start: str, end_pat: str) -> str:
    """Text from `start` through the first match of `end_pat` after it.

    Fixed-width slices ([:3000], [:9000]...) silently truncated as the
    structures they scanned grew, and a renamed start anchor produced an empty
    slice whose counts were 0 -- and every downstream check PASSED on exactly
    the restructure it exists to catch (2026-10-03 review). Anchors are
    asserted separately in check_registry; these end patterns bound each
    block exactly instead of by character count.
    """
    i = text.find(start)
    if i == -1:
        return ""
    m = re.compile(end_pat, re.M).search(text, i + len(start))
    return text[i:] if not m else text[i:m.start()]


def check_registry() -> None:
    v2 = _read_v2_bundle()
    dd = _read("deep_dive_agentic.py")
    lg = _read("agentic_langgraph.py")

    # The anchors every count below depends on. If a refactor renames one, the
    # scan must FAIL LOUDLY, not pass with zero entries.
    missing_anchors = [
        f"{name}:{anchor}"
        for name, text, anchor in (
            ("v2_lib", v2, "TOOL_MANIFEST = {"),
            ("deep_dive_agentic", dd, "class ToolRegistry"),
            ("deep_dive_agentic", dd, "TOOL_DESCRIPTIONS = {"),
            ("agentic_langgraph", lg, "AGENT_TOOL_NAMES = ["),
        )
        if text.find(anchor) == -1
    ]
    check("registry.anchors_present", not missing_anchors,
          "4 structural anchors found" if not missing_anchors
          else f"anchors missing (renamed by a refactor?): {', '.join(missing_anchors)}")
    if missing_anchors:
        return

    manifest_block = _block(v2, "TOOL_MANIFEST = {", r"^\}")
    entries = re.findall(r'^    "([A-Za-z0-9_]+)": \{\n(.*?)^    \},',
                         manifest_block, re.M | re.S)
    manifest = {name: body for name, body in entries}
    missing_fn = []
    for name, body in manifest.items():
        fn = re.search(r'"fn": "([A-Za-z0-9_]+)"', body)
        if not fn or f"def {fn.group(1)}(" not in v2:
            missing_fn.append(f"{name}->{fn.group(1) if fn else '?'}")
    check("manifest.fn", not missing_fn,
          f"{len(manifest)} manifest tools" if not missing_fn
          else f"missing callables: {', '.join(missing_fn[:5])}")

    reg_block = _block(dd, "class ToolRegistry", r"^        }")
    registry = re.findall(r'"([A-Za-z0-9_]+)": self\.', reg_block)
    desc_block = _block(dd, "TOOL_DESCRIPTIONS = {", r"^\}")
    descriptions = re.findall(r'^    "([A-Za-z0-9_]+)": "', desc_block, re.M)
    undescribed = sorted(set(registry) - set(descriptions))
    check("registry.descriptions", not undescribed,
          f"{len(registry)} agent tools" if not undescribed
          else f"no description: {', '.join(undescribed)}")
    phantom = sorted(set(descriptions) - set(registry))
    check("registry.no_phantom_descriptions", not phantom,
          "descriptions match registry" if not phantom
          else f"described but not callable: {', '.join(phantom)}")

    names_block = _block(lg, "AGENT_TOOL_NAMES = [", r"^\]")
    names = re.findall(r'^    "([A-Za-z0-9_]+)",$', names_block, re.M)
    unknown = sorted(set(names) - set(registry))
    check("langgraph.tools_exist", not unknown,
          f"{len(names)} langgraph tools" if not unknown
          else f"not in ToolRegistry: {', '.join(unknown)}")

    # Tools that exist only to be called by the agent must be reachable in the
    # default (LangGraph) engine, otherwise they are dead weight.
    agent_only = {"api_lookup", "compare_files"}
    unreachable = sorted(agent_only - set(names))
    check("langgraph.agent_only_reachable", not unreachable,
          "api_lookup + compare_files exposed" if not unreachable
          else f"missing from AGENT_TOOL_NAMES: {', '.join(unreachable)}")

    # Regression guards shipped with fixes
    guarded = {
        "tests/test_pe_parser.py": ["image_base", "NumberOfRvaAndSizes", "imports"],
        "tests/test_yara_gen_rule.py": ["rule"],
        "tests/test_dynamic_pack.py": ["pack"],
        "tests/test_report_alignment.py": ["dynamic", "gap"],
        "tests/test_report_sections.py": ["component", "mbc"],
        "tests/test_ioc_confidence.py": ["tier"],
        "tests/test_report_fact_check.py": ["unverified"],
        "tests/test_agent_observability.py": ["stream"],
    }
    tests_dir = REPO / "tests" if (REPO / "tests").is_dir() else CODE / "tests"
    absent, thin = [], []
    for rel, tokens in guarded.items():
        path = tests_dir / rel.split("/")[-1]
        if not path.is_file():
            absent.append(rel.split("/")[-1])
            continue
        text = path.read_text(encoding="utf-8", errors="replace").lower()
        if not any(t.lower() in text for t in tokens):
            thin.append(rel.split("/")[-1])
    check("regression.guards_present", not absent and not thin,
          f"{len(guarded)} guard files present" if not (absent or thin)
          else f"missing={absent} thin={thin}")


# --- 3. docs counts --------------------------------------------------------


def _nums(pattern: str, text: str) -> set[int]:
    return {int(m) for m in re.findall(pattern, text, re.I)}


_MANIFEST_PATTERNS = (
    r"Tool Stack \((\d+) tools\)",
    r"(\d+) format-aware manifest tools",
    r"(\d+) tools automatically",
    r"the (\d+)-tool manifest",
    r"\((\d+) tools\)",
)
_AGENT_PATTERNS = (
    r"(\d+) agent-callable",
    r"(\d+) RE tools",
)


def _registry_tool_names(dd: str) -> set[str]:
    """Every agent-callable tool name in the deep-dive ToolRegistry.

    Discovered from the `"name": self._method` registrations, so a new tool is
    in this set the moment it is registered and a doc that forgets it can be
    caught. The regex mirrors the one check_docs_counts already uses for the
    count, so the two cannot disagree about what a tool is.
    """
    reg_block = _block(dd, "class ToolRegistry", r"^        \}")
    return set(re.findall(r'"([A-Za-z0-9_]+)":\s*self\.', reg_block))


def check_docs_counts() -> None:
    v2 = _read_v2_bundle()
    manifest_block = _block(v2, "TOOL_MANIFEST = {", r"^\}")
    n_manifest = len(re.findall(r'^    "([A-Za-z0-9_]+)": \{\n(.*?)^    \},',
                                manifest_block, re.M | re.S))
    dd = _read("deep_dive_agentic.py")
    reg_block = _block(dd, "class ToolRegistry", r"^        \}")
    n_agent = len(re.findall(r'"([A-Za-z0-9_]+)": self\.', reg_block))
    # Zero counts from a missing anchor would make every documented number
    # "wrong" or, if docs dropped their counts too, vacuously right. Fail on
    # the code side explicitly instead.
    check("registry.counts_nonzero", n_manifest > 0 and n_agent > 0,
          f"manifest={n_manifest} agent={n_agent}"
          if n_manifest > 0 and n_agent > 0
          else f"manifest={n_manifest} agent={n_agent} -- the structural "
               "anchors exist (check_registry passed) but the scans found "
               "nothing; the extraction regexes drifted")

    docs = {
        "README.md": REPO / "README.md",
        "docs/tool-stack.md": REPO / "docs" / "tool-stack.md",
        "docs/architecture.md": REPO / "docs" / "architecture.md",
        "docs/img/architecture_v2.svg": REPO / "docs" / "img" / "architecture_v2.svg",
        "assets/revai-architecture.svg": REPO / "assets" / "revai-architecture.svg",
    }
    present = {k: p for k, p in docs.items() if p.is_file()}
    if not present:
        warn("docs.counts", "not in a source checkout (flat VM layout) - skipped")
        return

    problems: list[str] = []
    for name, path in present.items():
        text = path.read_text(encoding="utf-8", errors="replace")
        found_manifest: set[int] = set()
        for pattern in _MANIFEST_PATTERNS:
            found_manifest |= _nums(pattern, text)
        for value in sorted(v for v in found_manifest if v != n_manifest):
            problems.append(f"{name}: manifest count {value} != {n_manifest}")
        found_agent: set[int] = set()
        for pattern in _AGENT_PATTERNS:
            found_agent |= _nums(pattern, text)
        for value in sorted(v for v in found_agent if v != n_agent):
            problems.append(f"{name}: agent tool count {value} != {n_agent}")
        if not found_manifest:
            # The patterns can only flag numbers that still match them:
            # DELETING the counts from a doc made this check pass silently
            # (the omission hole, 2026-10-03). Every file in this list is
            # documented as carrying the tool counts, so none may carry none.
            #
            # Each family is asserted ON ITS OWN. A single `not A and not B`
            # only catches deleting BOTH, so removing just the manifest count
            # -- or just the agent count -- still passed with the other family
            # still there: the same hole one level narrower (review finding
            # MEDIUM-3, 2026-10-03). The two patterns are independently
            # removable, so they get independent assertions.
            problems.append(
                f"{name}: no manifest tool count found -- it was removed or "
                "the pattern drifted")
        if not found_agent:
            problems.append(
                f"{name}: no agent-callable tool count found -- it was "
                "removed or the pattern drifted")
    # The NUMBER is not the claim. `load_skill` shipped in the ToolRegistry and
    # in the prompt, was omitted from both docs' enumerated tool lists, and this
    # check passed because the headline still said "26". A doc that lists 25 of
    # 26 names is exactly the kind of half-true sentence this harness exists to
    # catch, so the enumerated names are checked against the registry too.
    # Only where a doc actually enumerates them: a doc with no backticked
    # tool names is not asserting a list.
    registry_agent = _registry_tool_names(dd)
    code_names = {n for n in registry_agent if len(n) > 3}
    if len(code_names) >= 10:
        for name, path in present.items():
            text = path.read_text(encoding="utf-8", errors="replace")
            # A doc "enumerates" when it names >=10 registry tools. Names are
            # matched as WORDS, not backticked identifiers: tool-stack.md lists
            # them `ghidra_query · ida_query · ...` with no backticks at all, so
            # a backtick-only match finds 6 of 26 and concludes "not a list" --
            # which is how the omission check passed while a tool was missing.
            named = {t for t in code_names
                     if f"`{t}`" in text
                     or re.search(rf"(?<![A-Za-z0-9_]){re.escape(t)}(?![A-Za-z0-9_])",
                                  text)}
            if len(named) < 10:
                continue  # not a full list; nothing to compare
            missing = sorted(code_names - named)
            if missing:
                problems.append(
                    f"{name}: enumerates the agent tools but omits "
                    f"{len(missing)}: {', '.join(missing[:6])}"
                    + (" ..." if len(missing) > 6 else ""))
    check("docs.counts", not problems,
          f"manifest={n_manifest} agent={n_agent}" if not problems
          else "; ".join(problems[:4]))


# --- 4. hygiene ------------------------------------------------------------

_FORBIDDEN = (
    "Integrations", "revai_tools/", "REVAI_TOOLS_DIR", "192.168.77.41",
)
_MODEL_NAMES = ("stepfun", "step-3", "step-5", "mimo", "deepseek", "gpt-4",
                "claude-", "qwen")
_SECRET_VALUE_RE = re.compile(r"(?:API_KEY|TOKEN|SECRET|PASSWORD)\s*[=:]\s*(\S+)", re.I)
_PLACEHOLDER_RE = re.compile(r"[<>${}%]|^$|your|example|placeholder|redacted|<|xxx", re.I)

#: Suffixes the hygiene scan reads.
#:
#: `.txt` and `.jsonl` are here because the published case studies ship 442 .txt
#: and 56 .jsonl files (recovery.txt, audit.jsonl) that recorded the model name
#: just as the .json and .md ones did. Scanning only the first five suffixes
#: would have left the largest non-JSON evidence surface unchecked while still
#: reporting a pass -- the same shape as skipping case-studies entirely.
_SCANNED_SUFFIXES = (".py", ".md", ".svg", ".sh", ".json",
                     ".txt", ".jsonl", ".yml", ".yaml", ".yar")

#: Suffixes whose CONTENT IS PUBLISHED, and so must not name a provider/model.
#: A subset of _SCANNED_SUFFIXES: `.py` is source, not published output, and
#: this file has to contain the tokens to police them. `.svg` is here because
#: docs/img/architecture_v2.svg is published and its `<text>` nodes are exactly
#: where a "28 tools · configured-llm" label would drift back to a real name.
_PUBLISHED_SUFFIXES = (".md", ".json", ".jsonl", ".txt", ".yml", ".yaml",
                       ".yar", ".svg")


def _looks_like_secret(value: str) -> bool:
    """A literal secret, not a placeholder, template or code expression."""
    if len(value) < 20 or _PLACEHOLDER_RE.search(value):
        return False
    if value.startswith(("os.environ", "os.getenv", "\"", "'", "f\"")):
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9_\-\.+/=]+", value))


def check_hygiene(root: Path | None = None) -> None:
    scan_root = REPO if root is None else Path(root)
    if not (scan_root / "docs").is_dir():
        warn("hygiene", "no docs dir (flat VM layout) - skipped")
        return
    bad: list[str] = []
    scanned = 0
    # Local-only, gitignored files document these audit rules themselves and are
    # never published, so they are excluded from the published-content scan. The
    # harness itself necessarily contains the forbidden tokens as its patterns.
    skip_names = {"AGENTS.md", "CHANGELOG.md", "verify_pipeline.py"}
    for path in scan_root.rglob("*"):
        if not path.is_file() or path.suffix not in _SCANNED_SUFFIXES:
            continue
        # `case-studies` used to be skipped here, which is how 2260 published
        # files carried six distinct provider/model names
        # through a harness that reported 10/10. The skip is gone: the case
        # studies ARE published, so they are exactly the content this check
        # exists to police. They were scrubbed on 2026-10-03 and the scan is
        # what keeps them scrubbed.
        if any(part in ("node_modules", ".git", "internal")
               for part in path.parts):
            continue
        if path.name in skip_names:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        scanned += 1
        rel = path.relative_to(scan_root)
        for token in _FORBIDDEN:
            if token in text:
                bad.append(f"{rel}: {token}")
        if path.suffix in _PUBLISHED_SUFFIXES and (
                "docs/" in rel.as_posix()
                or rel.as_posix() in ("README.md", "LICENSE")
                or rel.name == "README.md"):
            # Every published artefact, not just the rendered markdown, and
            # not only under docs/: the repo-root README is the front page a
            # reader lands on first, and gating the model scan on "docs/" in
            # the path is how it would have drifted back (2026-10-03 review).
            # Gating this on `.md` is how 2260 case-study files kept six model
            # names while the harness reported 10/10: the bulk of the leak was
            # in .json evidence (5,742 occurrences across two model names alone),
            # plus 56 .jsonl and 442 .txt files, none of which this check ever
            # looked at. `.py` is excluded on purpose -- source comments are a
            # separate rule, and this file necessarily contains the tokens.
            for token in _MODEL_NAMES:
                if token.lower() in text.lower():
                    bad.append(f"{rel}: model name '{token}'")
        for match in _SECRET_VALUE_RE.finditer(text):
            if _looks_like_secret(match.group(1)):
                bad.append(f"{rel}: possible secret")
    check("hygiene", not bad,
          f"{scanned} files scanned" if not bad else "; ".join(bad[:4]))


# --- 5. env contract -------------------------------------------------------

#: Documented but intentionally deploy-time/ops-only (not read by Python).
#: 2026-11-07 review: the stale suppressions were removed — REVAI_LLM_TIMEOUT,
#: REVAI_PROGRESS_STREAM_SECONDS, REVAI_DISABLE_IOC_CONFIDENCE,
#: REVAI_DISABLE_DYNAMIC_SECTION, REVAI_DISABLE_GAP_SECTION and
#: REVAI_WINRE_LOGS are LIVE Python reads (v2_lib.py 4205/8886/9349/10689/7358,
#: app.py 2888) and are documented in OPERATE/CONFIGURE; the allowlist was
#: hiding exactly them from the env-contract check.
_ENV_ALLOWLIST = {
    # Deploy-time only (consumed by scripts/deploy.sh, not Python).
    "REVAI_FORCE_API_INDEX",
    # Written by the sync/deploy step (provenance), not a user knob.
    "REVAI_COMMIT",
    # Runtime layout / set automatically by the Console at launch, not user knobs.
    "REVAI_HOME", "REVAI_LLM_MODEL_REQUESTED",
}

# These documented variables are consumed by shell/deployment tooling rather
# than Python modules under revai/. They remain in the user-facing contract,
# but are not expected to appear as Python environment reads.
_ENV_NON_PYTHON_ALLOWLIST = {
    "REVAI_PE_PARITY_SAMPLE", "REVAI_PIPELINE_TEST_SHA", "REVAI_PYTHON",
    "REVAI_VM_SSH", "REVAI_WINRE_REF", "REVAI_WINRE_REPO",
    "REVAI_WITH_WINRE",
}


def _env_reads_in_python(path: Path) -> set[str]:
    """Find literal and module-constant environment reads in one Python file.

    This deliberately does not claim to prove arbitrary data flow. The
    verifier reports the remaining limit so helper-indirected or dynamically
    composed keys still receive a manual review.
    """
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError):
        return set()

    os_modules = {"os"}
    getenv_names = {"getenv"}
    environ_names = {"environ"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "os":
                    os_modules.add(alias.asname or "os")
        elif isinstance(node, ast.ImportFrom) and node.module == "os":
            for alias in node.names:
                if alias.name == "getenv":
                    getenv_names.add(alias.asname or alias.name)
                elif alias.name == "environ":
                    environ_names.add(alias.asname or alias.name)

    constants: dict[str, str] = {}
    for _ in range(max(1, len(tree.body))):
        changed = False
        for node in tree.body:
            if isinstance(node, ast.Assign):
                targets = node.targets
                value = node.value
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
                value = node.value
            else:
                continue
            if value is None:
                continue
            resolved = (value.value if isinstance(value, ast.Constant)
                        and isinstance(value.value, str)
                        else constants.get(value.id) if isinstance(value, ast.Name)
                        else None)
            if resolved is None:
                continue
            for target in targets:
                if isinstance(target, ast.Name) and constants.get(target.id) != resolved:
                    constants[target.id] = resolved
                    changed = True
        if not changed:
            break

    def key_value(expr: ast.AST | None) -> str | None:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value
        if isinstance(expr, ast.Name):
            return constants.get(expr.id)
        return None

    def env_lookup_key(node: ast.AST) -> ast.AST | None:
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute) and node.args:
                owner = fn.value
                if (isinstance(owner, ast.Name) and owner.id in os_modules
                        and fn.attr == "getenv"):
                    return node.args[0]
                if (isinstance(owner, ast.Attribute) and fn.attr == "get"
                        and owner.attr == "environ"
                        and isinstance(owner.value, ast.Name)
                        and owner.value.id in os_modules):
                    return node.args[0]
                if (isinstance(owner, ast.Name) and owner.id in environ_names
                        and fn.attr == "get"):
                    return node.args[0]
            if isinstance(fn, ast.Name) and fn.id in getenv_names and node.args:
                return node.args[0]
        if isinstance(node, ast.Subscript):
            owner = node.value
            if (isinstance(owner, ast.Attribute) and owner.attr == "environ"
                    and isinstance(owner.value, ast.Name)
                    and owner.value.id in os_modules):
                return node.slice
            if isinstance(owner, ast.Name) and owner.id in environ_names:
                return node.slice
        return None

    functions = {node.name: node for node in tree.body
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    helper_key_params: dict[str, set[int]] = {name: set() for name in functions}
    for _ in range(max(1, len(functions))):
        changed = False
        for name, function in functions.items():
            params = [arg.arg for arg in function.args.posonlyargs + function.args.args]
            for child in ast.walk(function):
                key_expr = env_lookup_key(child)
                if isinstance(key_expr, ast.Name) and key_expr.id in params:
                    index = params.index(key_expr.id)
                    if index not in helper_key_params[name]:
                        helper_key_params[name].add(index)
                        changed = True
                if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                    for index in helper_key_params.get(child.func.id, set()):
                        if index < len(child.args) and isinstance(child.args[index], ast.Name):
                            if child.args[index].id in params:
                                parent_index = params.index(child.args[index].id)
                                if parent_index not in helper_key_params[name]:
                                    helper_key_params[name].add(parent_index)
                                    changed = True
        if not changed:
            break

    reads: set[str] = set()
    for node in ast.walk(tree):
        key_expr = env_lookup_key(node)
        value = key_value(key_expr) if key_expr is not None else None
        if value and value.startswith("REVAI_"):
            reads.add(value)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            indices = helper_key_params.get(node.func.id, set())
            for index in indices:
                if index < len(node.args):
                    value = key_value(node.args[index])
                    if value and value.startswith("REVAI_"):
                        reads.add(value)
    return reads


def check_env_contract() -> None:
    docs_dir = REPO / "docs"
    # Gate on the documents this check actually reads, NOT on the directory
    # merely existing.
    #
    # The VM deploy is flat and ships only `docs/case-studies`, so `docs/` is
    # present while CONFIGURE.md and README.md are not. The old
    # `if not docs_dir.is_dir(): return` therefore did not fire, the scan read
    # zero documents, and EVERY env var in the code was reported as
    # undocumented -- dozens of fabricated "wiring regressions" that had
    # nothing to do with the code. test_wiring_coherence surfaced them as
    # failures on the VM.
    #
    # A check that cannot run in a supported layout must SKIP. Reporting a red
    # it cannot legitimately produce is how a harness stops being believed.
    if not any((docs_dir / name).is_file() for name in
               ("CONFIGURE.md", "OPERATE.md")) and not (
                   REPO / "README.md").is_file():
        warn("env.documented",
             "no operator docs deployed (flat VM layout) - skipped")
        return
    documented: set[str] = set()
    env_name_re = re.compile(r"REVAI_[A-Z][A-Z0-9_]*[A-Z0-9](?![A-Z0-9_])")
    for path in list(docs_dir.glob("*.md")) + [REPO / "README.md"]:
        if path.is_file():
            documented |= set(env_name_re.findall(path.read_text(
                encoding="utf-8", errors="replace")))
    in_code: set[str] = set()
    # Only actual environment lookups count - literal marker strings such as
    # r2backend's REVAI_MARK_* are data, not configuration.
    lookup_re = re.compile(
        r"os\.environ(?:\.get)?[\(\[]\s*[\"'](REVAI_[A-Z_]+)[\"']"
        r"|os\.getenv\(\s*[\"'](REVAI_[A-Z_]+)[\"']")
    python_sources = [path for path in CODE.rglob("*.py")
                      if "tests" not in path.relative_to(CODE).parts
                      and "__pycache__" not in path.parts]
    for path in python_sources:
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in lookup_re.finditer(text):
            name = match.group(1) or match.group(2)
            if name:
                in_code.add(name)
        in_code |= _env_reads_in_python(path)
    undocumented = sorted(in_code - documented - _ENV_ALLOWLIST)
    # The reverse direction catches stale or invented exact variable names.
    # Ops-only values are checked in shell/deployment reviews, outside CODE.
    source_names = set()
    for path in python_sources:
        source_names |= set(env_name_re.findall(path.read_text(
            encoding="utf-8", errors="replace")))
    undocumented_claims = sorted(
        documented - source_names - _ENV_ALLOWLIST - _ENV_NON_PYTHON_ALLOWLIST)
    ok = not undocumented and not undocumented_claims
    detail = (f"{len(in_code)} Python environment reads; exact docs/source names agree; "
              "dynamic key construction and non-literal helper flows still need manual review"
              if ok else "; ".join(filter(None, (
                  f"read by code but not documented: {', '.join(undocumented[:6])}"
                  if undocumented else "",
                  f"documented but absent from Python source: {', '.join(undocumented_claims[:6])}"
                  if undocumented_claims else ""))))
    check("env.documented", ok, detail)


# --- main ------------------------------------------------------------------


def run_checks() -> tuple[list[dict], list[str], list[str]]:
    """Run every check; returns (results, failures, warnings)."""
    RESULTS.clear()
    FAILURES.clear()
    WARNINGS.clear()
    check_syntax()
    check_registry()
    check_docs_counts()
    check_hygiene()
    check_env_contract()
    return RESULTS, FAILURES, WARNINGS


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RevAI pipeline verification harness")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--root",
        help=("Directory holding README.md / docs/ to check. Defaults to the "
              "source checkout containing this script. Used by the guard tests "
              "to probe a mutated COPY of the docs instead of writing to the "
              "tracked files."),
    )
    args = parser.parse_args(argv)

    # A mutable module global, set once from the CLI before any check runs.
    # The probe tests need this so they can mutate a copy: writing to the real
    # README.md makes every concurrent harness run (a CI job, an operator
    # command, a sibling test) report a spurious FAIL, and a kill between the
    # write and the restore leaves the tracked file permanently mutated.
    global REPO
    if args.root:
        REPO = Path(args.root).resolve()

    print(f"layout={'source' if (REPO / 'docs').is_dir() else 'flat'} root={REPO}")
    results, failures, warnings = run_checks()

    failed = [r for r in results if not r["ok"]]
    if args.json:
        print(json.dumps({"root": str(REPO), "results": results,
                          "failures": failures, "warnings": warnings}, indent=2))
    print()
    print(f"{len(results) - len(failed)}/{len(results)} checks passed, "
          f"{len(failures)} failure(s), {len(warnings)} warning(s)")
    for item in failures:
        print(f"  FAIL {item}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
