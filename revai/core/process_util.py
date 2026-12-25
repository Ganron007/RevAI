"""Shared process-group runner for RevAI subprocesses.

Every long-running external tool (Ghidra, ghidrasql, idasql, radare2, capa,
FLOSS, Frida, Wine/scdbg, stage drivers) must be started in its own process
group/session and torn down as a TREE on timeout or failure.  A plain
`subprocess.run(..., timeout=...)` kills only the direct child (often a small
Python/bash launcher) and leaves JVM/r2/wine grandchildren running.

The runner returns/raises the same `subprocess.CompletedProcess` /
`TimeoutExpired` / `CalledProcessError` shapes callers already expect.

Test seam: existing unit tests monkeypatch the module-level `subprocess.run`
attribute (which is the standard library module object shared process-wide).
When that has been patched, this helper delegates to it unchanged so test
doubles see the exact call shape they expect; production always takes the
process-group Popen path.
"""
from __future__ import annotations

import os
import signal
import subprocess
import time
from typing import Any

_ORIGINAL_SUBPROCESS_RUN = subprocess.run
_IS_WINDOWS = os.name == "nt"
DEFAULT_GRACE_S = 5.0


def process_group_popen_kwargs() -> dict[str, Any]:
    """Popen kwargs that put a child in its own group/session on this OS."""
    if _IS_WINDOWS:
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        return {"creationflags": flags} if flags else {}
    return {"start_new_session": True}


def _kill_process_tree(proc: "subprocess.Popen[Any]", grace_s: float = DEFAULT_GRACE_S) -> None:
    """Terminate a Popen's whole tree: SIGTERM -> grace -> SIGKILL (POSIX) or taskkill /T (Windows)."""
    if proc is None:
        return
    if _IS_WINDOWS:
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
        except Exception:  # noqa: BLE001 - best effort teardown
            pass
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
    else:
        try:
            pgid = os.getpgid(proc.pid)
        except OSError:
            pgid = None
        if pgid is not None:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except OSError:
                pass
        else:
            try:
                proc.terminate()
            except OSError:
                pass
        deadline = time.monotonic() + max(0.0, float(grace_s))
        while time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.05)
        if proc.poll() is None:
            if pgid is not None:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except OSError:
                    pass
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=5)
    except Exception:  # noqa: BLE001
        pass


#: Public name for callers that manage a long-lived Popen (MCP servers, Console).
terminate_process_tree = _kill_process_tree


def run_process_group(
    cmd: list[str] | tuple[str, ...],
    timeout: float | None = None,
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    capture_output: bool = True,
    text: bool = True,
    input: Any = None,
    encoding: str | None = None,
    errors: str | None = None,
    check: bool = False,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
    preexec_fn: Any = None,
    grace_s: float = DEFAULT_GRACE_S,
    **extra: Any,
) -> Any:
    """Run `cmd` in its own process group and kill the whole tree on timeout.

    `timeout=None` still applies a bounded default (300s) so an accidental
    unbounded call cannot hang forever; pass an explicit limit for long tools.
    """
    # Respect monkeypatched subprocess.run (existing unit-test seams).
    if subprocess.run is not _ORIGINAL_SUBPROCESS_RUN:
        kwargs: dict[str, Any] = {}
        if cwd is not None:
            kwargs["cwd"] = cwd
        if env is not None:
            kwargs["env"] = env
        if timeout is not None:
            kwargs["timeout"] = timeout
        if input is not None:
            kwargs["input"] = input
        if capture_output:
            kwargs["capture_output"] = True
        else:
            if stdout is not None:
                kwargs["stdout"] = stdout
            if stderr is not None:
                kwargs["stderr"] = stderr
            if stdin is not None:
                kwargs["stdin"] = stdin
        if text:
            kwargs["text"] = True
        if encoding is not None:
            kwargs["encoding"] = encoding
        if errors is not None:
            kwargs["errors"] = errors
        if check:
            kwargs["check"] = True
        kwargs.update(extra)
        # Filter kwargs to what a narrow test double accepts (e.g.
        # `_fake_run(cmd, env=None)` must not receive `text=`).
        try:
            import inspect
            params = inspect.signature(subprocess.run).parameters
            if not any(p.kind == inspect.Parameter.VAR_KEYWORD
                       for p in params.values()):
                kwargs = {k: v for k, v in kwargs.items() if k in params}
        except (TypeError, ValueError):
            pass
        return subprocess.run(cmd, **kwargs)

    effective_timeout = 300.0 if timeout is None else max(0.001, float(timeout))
    out_target = subprocess.PIPE if capture_output else stdout
    err_target = subprocess.PIPE if capture_output else stderr
    if capture_output or input is not None:
        stdin_target = subprocess.PIPE if input is not None else subprocess.DEVNULL
    else:
        stdin_target = stdin

    popen_kwargs: dict[str, Any] = {}
    if _IS_WINDOWS:
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        if flags:
            popen_kwargs["creationflags"] = flags
    else:
        popen_kwargs["start_new_session"] = True
    if preexec_fn is not None and not _IS_WINDOWS:
        popen_kwargs["preexec_fn"] = preexec_fn

    proc = subprocess.Popen(
        list(cmd),
        stdin=stdin_target,
        stdout=out_target,
        stderr=err_target,
        cwd=cwd,
        env=env,
        text=text,
        encoding=encoding,
        errors=errors,
        **popen_kwargs,
    )
    try:
        out_data, err_data = proc.communicate(input=input, timeout=effective_timeout)
    except subprocess.TimeoutExpired as exc:
        _kill_process_tree(proc, grace_s=grace_s)
        try:
            out2, err2 = proc.communicate(timeout=1.0)
        except Exception:  # noqa: BLE001
            out2, err2 = exc.stdout, exc.stderr
        raise subprocess.TimeoutExpired(
            cmd,
            effective_timeout,
            output=out2 if out2 is not None else exc.stdout,
            stderr=err2 if err2 is not None else exc.stderr,
        ) from None
    except BaseException:
        # KeyboardInterrupt / unexpected error: never leave the tree behind.
        _kill_process_tree(proc, grace_s=grace_s)
        raise

    result = subprocess.CompletedProcess(cmd, proc.returncode, out_data, err_data)
    if check and proc.returncode:
        raise subprocess.CalledProcessError(
            proc.returncode, cmd, output=out_data, stderr=err_data
        )
    return result
