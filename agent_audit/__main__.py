"""agent-audit serve | install | uninstall | status | classify"""

import argparse
import json
import os
import sys

if __package__ in (None, ""):  # run as a file path, e.g. python agent_audit/__main__.py
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent_audit import db, install, server  # noqa: E402


def cmd_status(_args):
    print("hooks installed:", "yes" if install.is_installed() else "no", f"({install.settings_path()})")
    print("database:", db.db_path())
    conn = db.connect()
    try:
        print("events recorded:", db.count_events(conn))
        rows = db.recent_events(conn, 15)
    finally:
        conn.close()
    if rows:
        print("\nlatest events:")
    for r in reversed(rows):
        who = f"subagent {r['agent_type'] or ''} {r['agent_id']}".strip() if r["agent_id"] else "main"
        extra = r["tool_name"] or ""
        if r["event"] in ("PreToolUse", "PostToolUse") and r["payload"]:
            try:
                inp = json.loads(r["payload"]).get("tool_input") or ""
                extra += "  " + str(inp)[:70].replace("\n", " ")
            except ValueError:
                pass
        print(f"  {r['ts'][11:19]}  {(r['session_id'] or '')[:8]}  {r['event']:<17} {who:<28} {extra}")


def cmd_install(_args):
    path, cmd = install.install()
    print(f"hooks added to {path}")
    print(f"command: {cmd}")
    print("A backup of the previous settings was saved next to it (settings.json.bak-*).")
    print("New Claude Code sessions will be recorded.")


def cmd_uninstall(_args):
    path, changed = install.uninstall()
    print(f"hooks removed from {path}" if changed else "no agent-audit hooks were installed")


def cmd_serve(args):
    server.serve(port=args.port, open_browser=not args.no_open)


def cmd_classify(args):
    from agent_audit import classify
    tool = args.tool
    text = args.text or ""
    if tool in classify.SHELL_TOOLS:
        inp = {"command": text}
    elif tool in classify.FILE_READ_TOOLS or tool in classify.FILE_WRITE_TOOLS:
        inp = {"file_path": text}
    elif tool in classify.WEB_TOOLS:
        inp = {"url": text}
    else:
        inp = {}
    r = classify.classify(tool, inp, args.cwd)
    status = classify.rules_status()
    for e in status["errors"]:
        print("rules error:", e)
    if r["internal"]:
        print("internal tool (not labeled)")
        return
    print(f"risk:   {r['risk'].upper()}")
    print(f"access: {', '.join(r['access']) or '-'}")
    for reason in r["reasons"]:
        print(f"  - [{reason['risk']}] {reason['text']}" + (f"  ({reason['rule']})" if reason["rule"] else ""))
    if r["unclassified"]:
        print(f"no rule matched: {', '.join(r['unclassified_programs'])}")
    print(f"\nrules: {status['active_count']} active; your rules file: {status['user_path']}"
          + ("" if status["user_exists"] else " (not created yet)"))


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(prog="agent-audit", description="Audit Claude Code agents and subagents.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="open the web viewer")
    s.add_argument("--port", type=int, default=8777)
    s.add_argument("--no-open", action="store_true", help="do not open a browser")
    s.set_defaults(fn=cmd_serve)
    sub.add_parser("install", help="add the hooks to ~/.claude/settings.json").set_defaults(fn=cmd_install)
    sub.add_parser("uninstall", help="remove the hooks").set_defaults(fn=cmd_uninstall)
    sub.add_parser("status", help="show recorded events").set_defaults(fn=cmd_status)
    c = sub.add_parser("classify", help="show how a command or tool call would be labeled")
    c.add_argument("text", nargs="?", help="the command (shell tools) or the file path / URL")
    c.add_argument("--tool", default="Bash", help="tool name, e.g. Bash, PowerShell, Read, Edit, mcp__x__delete_item")
    c.add_argument("--cwd", default=None, help="project folder, to detect paths outside it")
    c.set_defaults(fn=cmd_classify)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
