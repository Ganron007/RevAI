"""invoke_z3_or_angr.py — auto-invoke wrapper for deobfuscation verification.

Spec: Tools/v3-deploy/v3-plan.md section 6 + 13.1
Toolchain flow:
    quick_scan_v2.py / deep_dive_agentic.py
        -> invoke_z3_or_angr(claim_type, sample_path, timeout, ...)
            -> routes to Z3 / angr / cff_deflatten
            -> returns structured dict (never raises)

Constraint: when `ENABLE_DEOBFUSCATION_PASS_DEFAULT = False` (v2 default),
this wrapper is a no-op.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import operator
import os
import subprocess
import sys
import time
import traceback
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

# v2 baseline: this wrapper is a no-op unless explicitly enabled.
ENABLE_DEOBFUSCATION_PASS_DEFAULT = False
DEFAULT_TIMEOUT_S = 60

# Path to angr pipx venv Python (Remnux-specific; falls back to system python).
ANGR_PYTHON = os.environ.get("ANGR_PYTHON", "/home/remnux/.local/share/pipx/venvs/angr/bin/python")

# Path to cff_deflatten.py GhidraScript (clean RevAI home only).
CFF_DEFLATTEN_PY = os.environ.get(
    "CFF_DEFLATTEN_PY",
    "/opt/revai/cff-deflatten/cff_deflatten.py",
)
# Ghidra analyzeHeadless binary (required for cff_deflatten to run).
GHIDRA_ANALYZE_HEADLESS = os.environ.get("GHIDRA_ANALYZE_HEADLESS", "/opt/ghidra/support/analyzeHeadless")

_SAFE_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.BitXor: operator.xor,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
}
_SAFE_UNARYOPS = {
    ast.Invert: operator.invert,
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}


@dataclass
class DeobfuscationResult:
    tool: str = "none"              # "z3" | "angr" | "cff_deflatten" | "none"
    claim_type: str = ""            # input claim_type
    result: str = "untested"        # "sat" | "unsat" | "verified" | "recovered" | "untested" | "error" | "timeout"
    duration_s: float = 0.0
    evidence: str = ""              # human-readable summary
    raw: dict = field(default_factory=dict)

    def asdict(self) -> dict:
        return asdict(self)


def _eval_z3_ast(node: ast.AST, env: dict[str, Any], z3_mod: Any) -> Any:
    """Strictly evaluate an arithmetic/bitwise/comparison AST into a Z3 expr.

    Blocks calls, attribute lookups, subscripts, lambdas, comprehensions,
    and any identifier outside the explicit BitVec/bool allowlist.
    """
    if isinstance(node, ast.Expression):
        return _eval_z3_ast(node.body, env, z3_mod)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return z3_mod.BoolVal(node.value)
        if isinstance(node.value, int):
            return node.value
        raise ValueError(f"disallowed constant type: {type(node.value).__name__}")
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        raise ValueError(f"unknown symbol: {node.id!r} (allowed: {', '.join(sorted(env))})")
    if isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_UNARYOPS:
        return _SAFE_UNARYOPS[type(node.op)](_eval_z3_ast(node.operand, env, z3_mod))
    if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BINOPS:
        left = _eval_z3_ast(node.left, env, z3_mod)
        right = _eval_z3_ast(node.right, env, z3_mod)
        return _SAFE_BINOPS[type(node.op)](left, right)
    if isinstance(node, ast.Compare):
        if len(node.ops) != 1 or len(node.comparators) != 1:
            raise ValueError("chained comparisons are not supported")
        op = node.ops[0]
        left = _eval_z3_ast(node.left, env, z3_mod)
        right = _eval_z3_ast(node.comparators[0], env, z3_mod)
        if isinstance(op, ast.Eq):
            return left == right
        if isinstance(op, ast.NotEq):
            return left != right
        if isinstance(op, ast.Lt):
            return left < right
        if isinstance(op, ast.LtE):
            return left <= right
        if isinstance(op, ast.Gt):
            return left > right
        if isinstance(op, ast.GtE):
            return left >= right
        raise ValueError(f"disallowed comparison operator: {type(op).__name__}")
    raise ValueError(f"disallowed expression node: {type(node).__name__}")


def _cff_deflatten_available() -> tuple[bool, str]:
    """Return `(available, reason)` for `cff_deflatten.py` + `jpype`/`pyghidra`."""
    if not Path(CFF_DEFLATTEN_PY).is_file():
        return False, f"cff_deflatten.py not found at {CFF_DEFLATTEN_PY}"
    if importlib.util.find_spec("jpype") is None:
        return False, "jpype not importable"
    if importlib.util.find_spec("pyghidra") is None:
        roots = [
            os.environ.get("GHIDRA_INSTALL_DIR", ""),
            os.environ.get("GHIDRA_HOME", ""),
            "/opt/ghidra",
            "/usr/share/ghidra",
        ]
        found = any(
            r and (Path(r) / "Ghidra" / "Features" / "PyGhidra" / "pypkg" / "src").is_dir()
            for r in roots
        )
        if not found:
            return False, "pyghidra not importable and Ghidra PyGhidra source missing"
    return True, "ok"


def invoke_z3_or_angr(
    claim_type: str,
    sample_path: str,
    *,
    timeout: int = DEFAULT_TIMEOUT_S,
    claim_text: Optional[str] = None,
    find_addr: Optional[int] = None,
    avoid_addrs: Optional[list] = None,
) -> dict:
    """Top-level entry. Returns a structured dict (never raises)."""
    if not ENABLE_DEOBFUSCATION_PASS_DEFAULT:
        return {
            "tool": None,
            "result": "untested",
            "duration_s": 0.0,
            "evidence": "v2 default: deobfuscation pass disabled",
            "raw": {},
        }
    try:
        t0 = time.time()
        if claim_type in ("mba_identity", "opaque_predicate"):
            if not claim_text or not str(claim_text).strip():
                r = DeobfuscationResult(
                    tool="z3",
                    claim_type=claim_type,
                    result="error",
                    evidence="claim_text is required",
                )
            else:
                r = invoke_z3(str(claim_text), timeout=timeout, claim_type=claim_type)
        elif claim_type == "path_constraint":
            r = invoke_angr(sample_path, find_addr, avoid_addrs or [], timeout=timeout)
        elif claim_type in ("cff_dispatcher", "control_flow_obfuscation"):
            avail, reason = _cff_deflatten_available()
            if avail:
                r = invoke_cff_deflatten(sample_path, timeout=timeout)
            else:
                r = invoke_angr(
                    sample_path,
                    find_addr,
                    avoid_addrs or [],
                    timeout=timeout,
                    claim_type=claim_type,
                    mode="cff_scan",
                    fallback_reason=reason,
                )
        else:
            r = DeobfuscationResult(
                tool="none",
                claim_type=claim_type,
                result="untested",
                evidence=f"unknown claim_type: {claim_type}",
            )
        r.duration_s = time.time() - t0
        return r.asdict()
    except Exception as e:
        return {
            "tool": None,
            "result": "untested",
            "duration_s": 0.0,
            "evidence": f"{type(e).__name__}: {e}",
            "raw": {"traceback": traceback.format_exc(limit=3)},
        }


def invoke_z3(
    claim: str,
    *,
    timeout: int = DEFAULT_TIMEOUT_S,
    claim_type: str = "mba_identity",
) -> DeobfuscationResult:
    """Verify a single Z3 claim (e.g. '(x^y) + 2*(x&y) == x+y' -> unsat).

    Uses a strict Python AST evaluator over BitVec(32) symbols `x, y, z, w`
    (no raw `eval()`, no calls/attributes/builtins).
    """
    r = DeobfuscationResult(tool="z3", claim_type=claim_type, result="error")
    text = str(claim or "").strip()
    if not text:
        r.result = "error"
        r.evidence = "claim_text is required"
        return r
    try:
        tree = ast.parse(text, mode="eval")
        import z3
        x, y, z, w = z3.BitVecs("x y z w", 32)
        env = {"x": x, "y": y, "z": z, "w": w}
        s = z3.Solver()
        s.set("timeout", int(timeout * 1000))  # ms
        expr = _eval_z3_ast(tree, env, z3)
        if isinstance(tree.body, ast.Compare):
            test_kind = "equality" if isinstance(tree.body.ops[0], ast.Eq) else "comparison"
            s.add(z3.Not(expr))
        else:
            test_kind = "tautology"
            s.add(z3.Not(expr))
        check = s.check()
        if str(check) == "unsat":
            r.result = "unsat"
            r.evidence = f"Z3 verified: {test_kind} holds (unsat). timeout={timeout}s"
        elif str(check) == "sat":
            r.result = "sat"
            r.evidence = "Z3 disproved: counterexample found"
            try:
                r.raw["model"] = str(s.model())[:500]
            except Exception:
                pass
        else:
            r.result = "timeout"
            r.evidence = f"Z3 returned {check} (likely timeout after {timeout}s)"
    except SyntaxError as e:
        r.result = "error"
        r.evidence = f"Z3 syntax error: {e.msg}"
    except Exception as e:
        r.result = "error"
        r.evidence = f"Z3 error: {type(e).__name__}: {e}"
    return r


def invoke_angr(
    sample_path: str,
    find_addr: Optional[int] = None,
    avoid_addrs: Optional[list] = None,
    *,
    timeout: int = DEFAULT_TIMEOUT_S,
    claim_type: str = "path_constraint",
    mode: str = "explore",
    fallback_reason: str = "",
) -> DeobfuscationResult:
    """angr symbolic execution / CFG dispatcher scan via the ANGR_PYTHON venv."""
    r = DeobfuscationResult(tool="angr", claim_type=claim_type, result="error")
    if mode != "cff_scan" and find_addr is None:
        r.result = "untested"
        r.evidence = "angr invoke requires find_addr (target address to reach)"
        return r
    if not Path(sample_path).is_file():
        r.result = "untested"
        r.evidence = f"sample not found: {sample_path}"
        return r
    if not Path(ANGR_PYTHON).is_file():
        r.result = "untested"
        r.evidence = f"angr Python not found at {ANGR_PYTHON}; install with: pipx install angr"
        return r
    if mode == "cff_scan":
        inline = (
            "import json, sys\n"
            "import angr\n"
            "p = angr.Project(sys.argv[1], auto_load_libs=False)\n"
            "cfg = p.analyses.CFGFast(normalize=True)\n"
            "cands = []\n"
            "for addr, fn in cfg.kb.functions.items():\n"
            "    if fn.is_simprocedure or fn.is_plt:\n"
            "        continue\n"
            "    n_blocks = len(fn.block_addrs_set)\n"
            "    if n_blocks < 10:\n"
            "        continue\n"
            "    edges = fn.transition_graph.number_of_edges()\n"
            "    cyc = edges - n_blocks + 2\n"
            "    max_out = max((fn.transition_graph.out_degree(b) for b in fn.transition_graph.nodes()), default=0)\n"
            "    if max_out >= 5 or cyc >= 15:\n"
            "        cands.append({'addr': hex(addr), 'name': fn.name, 'blocks': n_blocks, 'edges': edges, 'cyclomatic': cyc, 'max_out': max_out})\n"
            "cands.sort(key=lambda c: (-c['max_out'], -c['cyclomatic']))\n"
            "print(json.dumps({'result': 'recovered' if cands else 'no_candidates', 'candidates': cands[:25], 'func_count': len(cfg.kb.functions)}))\n"
        )
        argv = [ANGR_PYTHON, "-c", inline, sample_path]
    else:
        avoid_args = ",".join(str(int(a)) for a in (avoid_addrs or []))
        find_arg = f"0x{int(find_addr):x}" if isinstance(find_addr, int) else str(find_addr)
        inline = (
            "import json, sys\n"
            "import angr\n"
            "p = angr.Project(sys.argv[1], auto_load_libs=False)\n"
            f"find = {find_arg}\n"
            f"avoid = [{avoid_args}]\n"
            "sm = p.factory.simulation_manager()\n"
            f"sm.explore(find=find, avoid=avoid, n={int(timeout)})\n"
            "if sm.found:\n"
            "    print(json.dumps({'result': 'recovered', 'path_len': len(sm.found[0].history.bbl_addrs)}))\n"
            "else:\n"
            "    print(json.dumps({'result': 'no_path', 'active': len(sm.active)}))\n"
        )
        argv = [ANGR_PYTHON, "-c", inline, sample_path]
    try:
        proc = subprocess.run(
            argv,
            capture_output=True, text=True, timeout=timeout + 30,
        )
        last_line = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else ""
        try:
            j = json.loads(last_line)
            r.result = j.get("result", "error")
            r.raw = j
            prefix = f"cff_deflatten unavailable ({fallback_reason}); used angr CFGFast: " if fallback_reason else "angr: "
            r.evidence = f"{prefix}{j}"
        except json.JSONDecodeError:
            r.result = "error"
            r.evidence = f"angr output unparseable: {last_line[:200] or proc.stderr[:200]}"
    except subprocess.TimeoutExpired:
        r.result = "timeout"
        r.evidence = f"angr timed out after {timeout}s"
    except Exception as e:
        r.result = "error"
        r.evidence = f"angr error: {type(e).__name__}: {e}"
    return r


def invoke_cff_deflatten(sample_path: str, *, timeout: int = DEFAULT_TIMEOUT_S) -> DeobfuscationResult:
    """Invoke the PyGhidra CFF deflatten script on sample_path."""
    r = DeobfuscationResult(tool="cff_deflatten", claim_type="cff_dispatcher", result="error")
    if not Path(sample_path).is_file():
        r.result = "untested"
        r.evidence = f"sample not found: {sample_path}"
        return r
    if not Path(CFF_DEFLATTEN_PY).is_file():
        r.result = "untested"
        r.evidence = f"cff_deflatten.py not found at {CFF_DEFLATTEN_PY}; copy from v3-deploy/cff-deflatten/"
        return r
    if sample_path.endswith(".i64"):
        raw_path = _resolve_raw_from_i64(sample_path)
        if raw_path:
            sample_path = raw_path
            r.evidence = f"resolved .i64 -> {raw_path}; "
    try:
        proc = subprocess.run(
            [sys.executable, CFF_DEFLATTEN_PY, "--input", sample_path, "--json"],
            capture_output=True, text=True, timeout=timeout,
        )
        if proc.returncode == 0 and proc.stdout.strip().startswith("{"):
            try:
                j = json.loads(proc.stdout)
                r.result = "recovered" if j.get("candidates") else "no_candidates"
                r.raw = j
                r.evidence += f"cff_deflatten: {len(j.get('candidates', []))} CFF candidates found"
            except json.JSONDecodeError:
                r.result = "error"
                r.evidence += f"cff_deflatten output not JSON: {proc.stdout[:200]}"
        else:
            r.result = "error"
            r.evidence += f"cff_deflatten failed (exit {proc.returncode}): {proc.stderr[:200] or proc.stdout[:200]}"
    except subprocess.TimeoutExpired:
        r.result = "timeout"
        r.evidence += f"cff_deflatten timed out after {timeout}s"
    except Exception as e:
        r.result = "error"
        r.evidence += f"cff_deflatten error: {type(e).__name__}: {e}"
    return r


def _resolve_raw_from_i64(i64_path: str) -> str | None:
    """Given a .i64 file path, return the raw binary path via session.json."""
    p = Path(i64_path)
    parent = p.parent
    for cand_dir in (parent, parent.parent):
        sess_path = cand_dir / "session.json"
        if sess_path.exists():
            try:
                sess = json.loads(sess_path.read_text())
                raw = sess.get("sample_path")
                if raw and Path(raw).exists():
                    return raw
            except Exception:
                pass
    for f in parent.iterdir():
        if f.is_file() and f.suffix.lower() not in (".i64", ".id0", ".id1", ".id2", ".nam", ".til"):
            return str(f)
    return None


def _self_test() -> None:
    """Smoke test: verify invoke_z3 works on known MBA identities."""
    print("=== invoke_z3_or_angr self-test ===")
    r1 = invoke_z3("(x ^ y) + 2 * (x & y) == x + y", timeout=10)
    assert r1.result == "unsat", f"expected unsat, got {r1.result}"

    r2 = invoke_z3("((x * x - x) & 1) == 0", timeout=10)
    assert r2.result == "unsat", f"expected unsat, got {r2.result}"

    r3 = invoke_z3("x == y", timeout=10)
    assert r3.result == "sat", f"expected sat, got {r3.result}"

    r4 = invoke_z3_or_angr("mba_identity", "/nonexistent", claim_text="x == x")
    assert r4["result"] == "untested", f"expected untested (no-op), got {r4['result']}"

    print("  ALL TESTS PASSED")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--test":
        _self_test()
    else:
        print("invoke_z3_or_angr.py — deobfuscation verification wrapper (importable module)")
        print("Usage: from invoke_z3_or_angr import invoke_z3_or_angr, invoke_z3, invoke_angr, invoke_cff_deflatten")
        print("Self-test: python3 invoke_z3_or_angr.py --test")
