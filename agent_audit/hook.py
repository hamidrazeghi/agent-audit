"""Claude Code hook entrypoint.

Claude Code runs this script for every registered hook event and passes the
event as JSON on stdin. The script stores it in SQLite and exits.

Safety rules (do not break them):
  * Never write to stdout or stderr. For some events (SessionStart,
    UserPromptSubmit) stdout is added to the model's context, which costs
    tokens and changes the agent's behaviour.
  * Always exit with code 0. Exit code 2 blocks the agent's action.
  * Errors go to errors.log in the data folder, nowhere else.
"""

import datetime
import json
import os
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent_audit import db  # noqa: E402

CLIP = 4000  # max characters kept per large field


def clip(value, limit=CLIP):
    """Return value as text, cut to `limit` characters."""
    if value is None:
        return None
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    if len(text) > limit:
        return text[:limit] + f"... [clipped, {len(text)} chars total]"
    return text


def build_row(data):
    payload = dict(data)
    for key in ("tool_input", "tool_response", "prompt", "last_assistant_message"):
        if key in payload:
            payload[key] = clip(payload[key])
    return {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "session_id": data.get("session_id"),
        "event": data.get("hook_event_name"),
        "tool_name": data.get("tool_name"),
        "tool_use_id": data.get("tool_use_id"),
        "agent_id": data.get("agent_id"),
        "agent_type": data.get("agent_type"),
        "cwd": data.get("cwd"),
        "transcript_path": data.get("transcript_path"),
        "payload": json.dumps(payload, ensure_ascii=False),
    }


def log_error():
    try:
        import traceback  # imported only on error: it adds ~50 ms to startup

        os.makedirs(db.data_dir(), exist_ok=True)
        with open(os.path.join(db.data_dir(), "errors.log"), "a", encoding="utf-8") as f:
            f.write(f"--- {datetime.datetime.now().isoformat()}\n{traceback.format_exc()}\n")
    except Exception:
        pass


def main():
    devnull = open(os.devnull, "w")
    sys.stdout = devnull
    sys.stderr = devnull
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("hook input is not a JSON object")
        conn = db.connect()
        try:
            db.insert_event(conn, build_row(data))
        finally:
            conn.close()
    except BaseException:
        log_error()
    os._exit(0)


if __name__ == "__main__":
    main()
