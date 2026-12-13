"""Add or remove agent-audit's hooks in Claude Code's settings.json.

Existing hooks (from other tools) are never changed. A backup of the file is
written before every change.
"""

import datetime
import json
import os
import shutil
import sys

HOOK_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hook.py")
MARKER = "agent_audit"  # our command always contains this (the package folder name)

# event -> matcher (None = no matcher, the hook runs for every occurrence)
EVENTS = {
    "PreToolUse": "*",
    "PostToolUse": "*",
    "SubagentStart": None,
    "SubagentStop": None,
    "SessionStart": None,
    "SessionEnd": None,
    "UserPromptSubmit": None,
}


def settings_path():
    return os.environ.get("AGENT_AUDIT_SETTINGS") or os.path.join(
        os.path.expanduser("~"), ".claude", "settings.json"
    )


def hook_command():
    py = sys.executable.replace("\\", "/")
    script = HOOK_SCRIPT.replace("\\", "/")
    return f'"{py}" -I "{script}"'


def _is_ours(hook):
    return isinstance(hook, dict) and MARKER in str(hook.get("command", "")) and \
        "hook.py" in str(hook.get("command", ""))


def _strip_ours(settings):
    """Remove our hooks; return True if anything was removed."""
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return False
    changed = False
    for event in list(hooks):
        groups = hooks[event]
        if not isinstance(groups, list):
            continue
        kept_groups = []
        for g in groups:
            inner = g.get("hooks") if isinstance(g, dict) else None
            if isinstance(inner, list):
                kept = [h for h in inner if not _is_ours(h)]
                if len(kept) != len(inner):
                    changed = True
                    if not kept:
                        continue
                    g = {**g, "hooks": kept}
            kept_groups.append(g)
        if kept_groups:
            hooks[event] = kept_groups
        else:
            del hooks[event]
    return changed


def _load(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return json.loads(text) if text.strip() else {}


def _save(path, settings):
    if os.path.exists(path):
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        shutil.copy2(path, f"{path}.bak-{stamp}")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(settings, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def install():
    path = settings_path()
    settings = _load(path)
    _strip_ours(settings)
    hooks = settings.setdefault("hooks", {})
    cmd = hook_command()
    for event, matcher in EVENTS.items():
        group = {"hooks": [{"type": "command", "command": cmd, "timeout": 5}]}
        if matcher is not None:
            group = {"matcher": matcher, **group}
        hooks.setdefault(event, []).append(group)
    _save(path, settings)
    return path, cmd


def uninstall():
    path = settings_path()
    settings = _load(path)
    if _strip_ours(settings):
        if settings.get("hooks") == {}:
            del settings["hooks"]
        _save(path, settings)
        return path, True
    return path, False


def is_installed():
    try:
        settings = _load(settings_path())
    except (OSError, ValueError):
        return False
    for groups in (settings.get("hooks") or {}).values():
        for g in groups if isinstance(groups, list) else []:
            for h in (g.get("hooks") or []) if isinstance(g, dict) else []:
                if _is_ours(h):
                    return True
    return False
