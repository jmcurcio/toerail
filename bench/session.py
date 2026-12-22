"""Drive one headless Claude Code session and wait for its background hooks.

`claude -p "<prompt>"` kills background hooks when it exits, so a plugin that
reviews in the background would never report. This keeps stdin open until the
turn is over and every hook that started has finished.
"""

import json
import os
import queue
import signal
import subprocess
import threading
import time

STREAM_FLAGS = [
    "-p",
    "--input-format", "stream-json",
    "--output-format", "stream-json",
    "--verbose",
    "--include-hook-events",
]


def run(argv, prompt, cwd, env, log_path, timeout_s, settle_s=5):
    """Run one prompt to the end. Raw events go to log_path."""
    start = time.monotonic()
    with open(log_path, "w") as log, open(f"{log_path}.stderr", "w") as err:
        proc = subprocess.Popen(
            argv + STREAM_FLAGS, cwd=cwd, env=env, text=True, start_new_session=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        try:
            outcome = _drive(proc, prompt, log, start, timeout_s, settle_s)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    outcome["seconds"] = round(time.monotonic() - start, 1)
    return outcome


def _drive(proc, prompt, log, start, timeout_s, settle_s):
    lines = queue.Queue()

    def pump():
        for line in proc.stdout:
            lines.put(line)
        lines.put(None)

    threading.Thread(target=pump, daemon=True).start()
    message = {"type": "user", "message": {"role": "user", "content": prompt}}
    proc.stdin.write(json.dumps(message) + "\n")
    proc.stdin.flush()

    running, hooks, result, idle_since, status = {}, [], {}, None, None
    window = 0.0
    while True:
        now = time.monotonic()
        if now - start > timeout_s:
            status = "timed_out"
            break
        if idle_since and not running and now - idle_since > settle_s:
            break
        try:
            line = lines.get(timeout=0.5)
        except queue.Empty:
            continue
        if line is None:
            break
        log.write(line)
        try:
            event = json.loads(line)
        except ValueError:
            continue
        kind, sub = event.get("type"), event.get("subtype")
        if kind == "system" and sub == "hook_started":
            running[event["hook_id"]] = (event.get("hook_event"), now)
        elif kind == "system" and sub == "hook_response":
            name, began = running.pop(event["hook_id"], (event.get("hook_event"), now))
            hooks.append({"event": name, "seconds": round(now - began, 2),
                          "exit": event.get("exit_code"), "outcome": event.get("outcome")})
            idle_since = now if idle_since else None
        elif kind == "result":
            result, idle_since = event, now
        elif kind == "rate_limit_event":
            windows = (event.get("rate_limit_info") or {}).get("unifiedWindows") or {}
            window = max([window] + [w.get("utilization") or 0 for w in windows.values()])
        elif kind in ("assistant", "user"):
            idle_since = None

    if status is None:
        try:
            proc.stdin.close()
            proc.wait(timeout=60)
        except (BrokenPipeError, subprocess.TimeoutExpired):
            pass
        if not result:
            status = "no_result"
        elif result.get("is_error"):
            status = "api_error" if result.get("subtype") == "success" else result["subtype"]
        else:
            status = "finished"
    return {"status": status, "cost_usd": result.get("total_cost_usd"),
            "turns": result.get("num_turns"), "hooks": hooks,
            "plan_window_used": window,
            "hooks_unfinished": [name for name, _ in running.values()],
            "text": (result.get("result") or "")[:300]}
