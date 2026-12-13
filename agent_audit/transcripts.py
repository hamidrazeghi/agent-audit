"""Read Claude Code transcripts and rebuild the agent tree.

Layout on disk (Claude Code):
  ~/.claude/projects/<project>/<session>.jsonl                      main agent
  ~/.claude/projects/<project>/<session>/subagents/agent-<id>.jsonl  a subagent
  ~/.claude/projects/<project>/<session>/subagents/agent-<id>.meta.json
      {"agentType", "description", "toolUseId", "spawnDepth", ...}

`toolUseId` in a subagent's meta file is the id of the `Agent` (or `Task`)
tool call that created it. Whichever transcript holds that tool call is the
subagent's parent; that is how the tree is built, nesting included.
"""

import glob
import json
import os
import re

from agent_audit import classify

CLIP = 4000
SPAWN_TOOLS = ("Agent", "Task")
HANDBACK_TOOLS = ("SubagentHandback",)  # a subagent may report through a tool instead of text
_SAFE_NAME = re.compile(r"^[A-Za-z0-9._\-]+$")


def projects_dir():
    return os.environ.get("AGENT_AUDIT_PROJECTS_DIR") or os.path.join(
        os.path.expanduser("~"), ".claude", "projects"
    )


def safe_name(name):
    return bool(name) and bool(_SAFE_NAME.match(name)) and name not in (".", "..")


def clip(value, limit=CLIP):
    if value is None:
        return None
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=1)
    if len(text) > limit:
        return text[:limit] + f"\n... [clipped, {len(text)} chars total]"
    return text


def _block_text(content):
    """Flatten message content (string or list of blocks) to text."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    parts = []
    for b in content:
        if not isinstance(b, dict):
            continue
        if b.get("type") == "text":
            parts.append(b.get("text", ""))
        elif b.get("type") == "image":
            parts.append("[image]")
        elif b.get("type") == "tool_reference":
            parts.append(f"[tool: {b.get('tool_name', '')}]")
    return "\n".join(parts)


def _iter_records(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    yield rec
    except OSError:
        return


def parse_transcript(path, root_cwd=None):
    """Return the timeline of one agent's transcript.

    root_cwd is the project folder used to spot paths outside the project.
    It defaults to the transcript's first working folder: the per-record cwd
    follows every `cd` the agent makes, so it is not the project root.

    Timeline items:
      {"kind": "prompt", "ts", "text"}          a user/parent message
      {"kind": "text", "ts", "text"}            something the agent said
      {"kind": "tool", "ts", "id", "name", "input", "result", "is_error",
       "result_ts"}                             a tool call and its result
    """
    items = []
    tools = {}
    info = {"title": None, "cwd": None, "first_ts": None, "last_ts": None,
            "git_branch": None, "version": None, "handback": None}

    for rec in _iter_records(path):
        rtype = rec.get("type")
        if rtype == "custom-title":
            info["title"] = rec.get("customTitle") or info["title"]
            continue
        if rtype not in ("user", "assistant"):
            continue
        ts = rec.get("timestamp")
        if ts:
            info["first_ts"] = info["first_ts"] or ts
            info["last_ts"] = ts
        info["cwd"] = info["cwd"] or rec.get("cwd")
        info["git_branch"] = info["git_branch"] or rec.get("gitBranch")
        info["version"] = info["version"] or rec.get("version")

        msg = rec.get("message") or {}
        content = msg.get("content")

        if rtype == "user":
            if isinstance(content, str):
                if content.strip():
                    items.append({"kind": "prompt", "ts": ts, "text": clip(content)})
                continue
            if not isinstance(content, list):
                continue
            plain = []
            for b in content:
                if not isinstance(b, dict):
                    continue
                if b.get("type") == "tool_result":
                    t = tools.get(b.get("tool_use_id"))
                    if t is not None:
                        t["result"] = clip(_block_text(b.get("content")))
                        t["is_error"] = bool(b.get("is_error"))
                        t["result_ts"] = ts
                elif b.get("type") == "text" and b.get("text", "").strip():
                    plain.append(b["text"])
            if plain:
                items.append({"kind": "prompt", "ts": ts, "text": clip("\n".join(plain))})
            continue

        # assistant
        if not isinstance(content, list):
            continue
        for b in content:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "text" and b.get("text", "").strip():
                items.append({"kind": "text", "ts": ts, "text": clip(b["text"])})
            elif b.get("type") == "tool_use":
                tid = b.get("id")
                if tid in tools:  # same call can be written more than once
                    continue
                t = {"kind": "tool", "ts": ts, "id": tid, "name": b.get("name"),
                     "input": b.get("input") or {}, "result": None,
                     "is_error": False, "result_ts": None}
                tools[tid] = t
                items.append(t)
                inp = t["input"]
                if b.get("name") in HANDBACK_TOOLS and isinstance(inp, dict):
                    msg = inp.get("message") or inp.get("report") or inp.get("result")
                    if isinstance(msg, str) and msg.strip():
                        info["handback"] = clip(msg)

    project_root = root_cwd or info["cwd"]
    for t in tools.values():
        t["summary"] = summarize_input(t["name"], t["input"])
        try:
            t["labels"] = classify.classify(t["name"], t["input"], project_root)
        except Exception as e:  # a bad rule must never break the viewer
            t["labels"] = {"access": [], "risk": "low", "reasons": [
                {"rule": None, "risk": "low", "text": f"labeling failed: {e!r}"}],
                "unclassified": True, "unclassified_programs": [], "internal": False}
        t["input"] = clip(t["input"])
    return {"items": items, "tool_ids": set(tools), **info}


def summarize_input(name, inp):
    if not isinstance(inp, dict):
        return ""
    for key in ("command", "file_path", "notebook_path", "pattern", "description",
                "url", "query", "path", "skill", "prompt"):
        v = inp.get(key)
        if isinstance(v, str) and v.strip():
            v = v.strip().splitlines()[0]
            return v[:160]
    for v in inp.values():
        if isinstance(v, str) and v.strip():
            return v.strip().splitlines()[0][:160]
    return ""


def _session_paths(project, session_id):
    if not (safe_name(project) and safe_name(session_id)):
        raise ValueError("bad project or session name")
    base = os.path.join(projects_dir(), project)
    return os.path.join(base, session_id + ".jsonl"), os.path.join(base, session_id, "subagents")


def _first_prompt(items):
    for it in items:
        if it["kind"] == "prompt":
            return it["text"]
    return None


def _last_text(items):
    for it in reversed(items):
        if it["kind"] == "text":
            return it["text"]
    return None


def load_session(project, session_id):
    """Return the session's agents as a flat list with parent links."""
    main_path, sub_dir = _session_paths(project, session_id)
    if not os.path.isfile(main_path):
        raise FileNotFoundError(main_path)

    main = parse_transcript(main_path)
    agents = [{
        "id": "main", "parent": None, "type": "main", "description": "Main agent",
        "spawned_by": None, "depth": 0, "background": False,
        "first_ts": main["first_ts"], "last_ts": main["last_ts"],
        "items": main["items"], "_tool_ids": main["tool_ids"],
    }]

    for meta_path in sorted(glob.glob(os.path.join(sub_dir, "agent-*.meta.json"))):
        agent_id = os.path.basename(meta_path)[len("agent-"):-len(".meta.json")]
        try:
            with open(meta_path, encoding="utf-8") as f:
                meta = json.load(f)
        except (OSError, ValueError):
            meta = {}
        jsonl = os.path.join(sub_dir, f"agent-{agent_id}.jsonl")
        parsed = parse_transcript(jsonl, root_cwd=main["cwd"]) if os.path.isfile(jsonl) else {
            "items": [], "tool_ids": set(), "first_ts": None, "last_ts": None, "handback": None}
        agents.append({
            "id": agent_id, "parent": None,
            "type": meta.get("agentType") or "subagent",
            "description": meta.get("description") or "",
            "spawned_by": meta.get("toolUseId"),
            "depth": meta.get("spawnDepth"),
            "background": meta.get("requestShape") == "background",
            "first_ts": parsed["first_ts"], "last_ts": parsed["last_ts"],
            "items": parsed["items"], "_tool_ids": parsed["tool_ids"],
            "_handback": parsed["handback"],
        })

    owner = {}
    for a in agents:
        for tid in a["_tool_ids"]:
            owner.setdefault(tid, a)
    for a in agents[1:]:
        parent = owner.get(a["spawned_by"])
        a["parent"] = parent["id"] if parent is not None and parent is not a else "main"
        a["parent_known"] = parent is not None
        if parent is not None:
            for it in parent["items"]:
                if it["kind"] == "tool" and it["id"] == a["spawned_by"]:
                    it["spawned_agent"] = a["id"]

    for a in agents:
        a["prompt"] = _first_prompt(a["items"]) if a["id"] != "main" else None
        a["result"] = a.pop("_handback", None) or _last_text(a["items"])
        a["tool_count"] = sum(1 for it in a["items"] if it["kind"] == "tool")
        a["error_count"] = sum(1 for it in a["items"] if it["kind"] == "tool" and it["is_error"])
        counts = {r: 0 for r in classify.RISKS}
        for it in a["items"]:
            if it["kind"] == "tool" and not it["labels"]["internal"]:
                counts[it["labels"]["risk"]] += 1
        a["risk_counts"] = counts
        a["max_risk"] = _max_risk(r for r, n in counts.items() if n)
        del a["_tool_ids"]

    return {
        "project": project, "session_id": session_id,
        "title": main["title"] or _short(_first_prompt(main["items"])),
        "cwd": main["cwd"], "git_branch": main["git_branch"], "version": main["version"],
        "first_ts": main["first_ts"], "last_ts": main["last_ts"],
        "max_risk": _max_risk(a["max_risk"] for a in agents),
        "agents": agents,
    }


def _max_risk(risks):
    return max(risks, key=classify.RISK_RANK.get, default="low")


def _short(text, n=90):
    if not text:
        return None
    text = " ".join(text.split())
    return text[:n] + ("…" if len(text) > n else "")


_summary_cache = {}


def _quick_summary(path):
    """Title, cwd and first prompt of a session, cached by file mtime."""
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return {}
    hit = _summary_cache.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    title = cwd = first = None
    for n, rec in enumerate(_iter_records(path)):
        if (title and first) or n > 3000:
            break
        t = rec.get("type")
        if t == "custom-title":
            title = rec.get("customTitle") or title
        elif t == "user" and first is None:
            cwd = cwd or rec.get("cwd")
            c = (rec.get("message") or {}).get("content")
            if isinstance(c, str) and c.strip():
                first = c
            elif isinstance(c, list):
                txt = _block_text([b for b in c if isinstance(b, dict) and b.get("type") == "text"])
                if txt.strip():
                    first = txt
    out = {"title": title or _short(first), "cwd": cwd}
    _summary_cache[path] = (mtime, out)
    return out


def list_sessions(limit=300):
    root = projects_dir()
    found = []
    for path in glob.glob(os.path.join(root, "*", "*.jsonl")):
        project = os.path.basename(os.path.dirname(path))
        session_id = os.path.basename(path)[:-len(".jsonl")]
        if not (safe_name(project) and safe_name(session_id)):
            continue
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        found.append((mtime, project, session_id, path))
    found.sort(reverse=True)
    out = []
    for mtime, project, session_id, path in found[:limit]:
        sub_dir = os.path.join(os.path.dirname(path), session_id, "subagents")
        n_sub = len(glob.glob(os.path.join(sub_dir, "agent-*.meta.json")))
        s = _quick_summary(path)
        out.append({"project": project, "session_id": session_id, "mtime": mtime,
                    "subagents": n_sub, "title": s.get("title"), "cwd": s.get("cwd")})
    return out
