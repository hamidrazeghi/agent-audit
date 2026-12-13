"""Label agent tool calls by kind of access and by risk.

classify(tool_name, tool_input, cwd) returns
    {"access": ["Write", "System"], "risk": "high",
     "reasons": [{"rule": "rm-recursive", "risk": "high", "text": "..."}],
     "unclassified": False, "unclassified_programs": [], "internal": False}

Rules come from default_rules.json (shipped with the tool) and the user's
own rules.json in the data folder (%USERPROFILE%\\.agent-audit\\rules.json).
A user rule with the same id overrides the default one (fields are merged);
{"id": "...", "disabled": true} turns a default rule off.

Rule fields:
    id        unique name
    tools     tool names or aliases (shell, file_read, file_write, file,
              mcp, web, any); fnmatch patterns such as "mcp__*" work
    exclude_tools  tool name patterns the rule never applies to
    target    one or a list of: segment, command, redirect, path, url,
              tool_name, tool_action, input
    pattern   regular expression, case-insensitive
    access    list of access kinds this rule adds
    risk      low | medium | high | critical
    reason    short text shown to the user

Shell commands are split into segments on && || ; | and new lines (quotes
respected), and every segment is checked on its own, so "cd x && rm -rf y"
is labeled by its rm part. Backslashes are turned into forward slashes
before matching, so patterns only need "/".
"""

import fnmatch
import json
import os
import re

from agent_audit import db

RISKS = ("low", "medium", "high", "critical")
RISK_RANK = {r: i for i, r in enumerate(RISKS)}
ACCESS_ORDER = ("Read", "Write", "Execute", "Network", "System", "Privileged")
TARGETS = {"segment", "command", "redirect", "path", "url", "tool_name", "tool_action", "input"}

SHELL_TOOLS = {"Bash", "PowerShell", "mcp__terminal__run_in_terminal"}
FILE_READ_TOOLS = {"Read", "Grep", "Glob", "NotebookRead", "LS"}
FILE_WRITE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
WEB_TOOLS = {"WebFetch", "WebSearch"}
SPAWN_TOOLS = {"Agent", "Task"}
INTERNAL_TOOLS = {
    "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "TaskStop", "TaskOutput", "TodoWrite",
    "AskUserQuestion", "ExitPlanMode", "EnterPlanMode", "ToolSearch", "Skill", "SubagentHandback",
    "SendMessage", "ListAgents", "SendUserFile", "ScheduleWakeup", "Monitor", "ReportFindings",
    "McpTaskCheck", "EnterWorktree", "ExitWorktree", "SuggestPluginInstall", "SuggestSkills",
    "SearchPlugins", "ListPlugins", "ListSkills", "SearchSkills", "PushNotification",
    "ListMcpResourcesTool", "ReadMcpResourceTool", "ReadMcpResourceDirTool", "KillShell", "BashOutput",
}
INTERNAL_PREFIXES = ("mcp__ccd_", "mcp__visualize__")

ALIASES = {
    "shell": sorted(SHELL_TOOLS),
    "file_read": sorted(FILE_READ_TOOLS),
    "file_write": sorted(FILE_WRITE_TOOLS),
    "file": sorted(FILE_READ_TOOLS | FILE_WRITE_TOOLS),
    "mcp": ["mcp__*"],
    "web": sorted(WEB_TOOLS),
    "any": ["*"],
}

# Paths outside the project that are normal scratch space, not "System".
EXEMPT_OUTSIDE = re.compile(r"(/appdata/local/temp/|^/tmp/|/\.claude/plans/)")

DEFAULT_RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "default_rules.json")


# --------------------------------------------------------------------------- rules

class Rule:
    __slots__ = ("id", "tools", "exclude", "targets", "regex", "access", "risk", "reason", "source")

    def __init__(self, raw, source):
        self.id = str(raw["id"])
        tools = raw.get("tools", "any")
        tools = [tools] if isinstance(tools, str) else list(tools)
        self.tools = [p.lower() for t in tools for p in ALIASES.get(t, [t])]
        excl = raw.get("exclude_tools") or []
        excl = [excl] if isinstance(excl, str) else list(excl)
        self.exclude = [p.lower() for t in excl for p in ALIASES.get(t, [t])]
        targets = raw.get("target", "segment")
        targets = [targets] if isinstance(targets, str) else list(targets)
        bad = [t for t in targets if t not in TARGETS]
        if bad:
            raise ValueError(f"unknown target {bad}")
        self.targets = tuple(targets)
        if not raw.get("pattern"):
            raise ValueError("missing pattern")
        self.regex = re.compile(raw["pattern"], re.IGNORECASE)
        access = raw.get("access") or []
        self.access = [access] if isinstance(access, str) else list(access)
        self.risk = str(raw.get("risk", "low")).lower()
        if self.risk not in RISK_RANK:
            raise ValueError(f"unknown risk {self.risk!r}")
        self.reason = raw.get("reason") or ""
        self.source = source

    def applies_to(self, tool):
        t = tool.lower()
        if any(fnmatch.fnmatchcase(t, p) for p in self.exclude):
            return False
        return any(fnmatch.fnmatchcase(t, p) for p in self.tools)


def user_rules_path():
    return os.path.join(db.data_dir(), "rules.json")


def _mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return None


def rules_stamp():
    """Changes whenever a rules file changes; used to invalidate caches."""
    up = user_rules_path()
    return (up, _mtime(DEFAULT_RULES_PATH), _mtime(up))


_cache = {"key": None, "rules": [], "status": {}}


def _read_rules_file(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    rules = data.get("rules", []) if isinstance(data, dict) else data
    if not isinstance(rules, list):
        raise ValueError("'rules' must be a list")
    return rules


def load_rules():
    key = rules_stamp()
    if _cache["key"] == key:
        return _cache["rules"]
    errors = []
    merged = {}
    try:
        for r in _read_rules_file(DEFAULT_RULES_PATH):
            merged[r["id"]] = (r, "default")
    except (OSError, ValueError, KeyError, TypeError) as e:
        errors.append(f"default rules: {e}")
    default_count = len(merged)

    up = user_rules_path()
    user_count = 0
    if os.path.exists(up):
        try:
            for r in _read_rules_file(up):
                if not isinstance(r, dict) or not r.get("id"):
                    errors.append("user rule without an id was skipped")
                    continue
                user_count += 1
                if r.get("disabled"):
                    merged.pop(r["id"], None)
                    continue
                base = merged.get(r["id"], ({}, "user"))[0]
                merged[r["id"]] = ({**base, **r}, "user")
        except (OSError, ValueError) as e:
            errors.append(f"{up}: {e} (using default rules only)")

    rules = []
    for rid, (raw, source) in merged.items():
        try:
            rules.append(Rule(raw, source))
        except (re.error, ValueError, KeyError, TypeError) as e:
            errors.append(f"rule {rid!r}: {e}")
    _cache.update(key=key, rules=rules, status={
        "default_path": DEFAULT_RULES_PATH, "default_count": default_count,
        "user_path": up, "user_exists": os.path.exists(up), "user_count": user_count,
        "active_count": len(rules), "errors": errors,
    })
    return rules


def rules_status():
    load_rules()
    return dict(_cache["status"])


# --------------------------------------------------------------------------- labels

class Labels:
    def __init__(self):
        self.access = set()
        self.risk = "low"
        self.reasons = []
        self._seen = set()
        self.unclassified = set()
        self.internal = False

    def add(self, access, risk, reason, rule_id=None):
        self.access.update(access)
        if RISK_RANK[risk] > RISK_RANK[self.risk]:
            self.risk = risk
        key = (rule_id, reason)
        if reason and key not in self._seen:
            self._seen.add(key)
            self.reasons.append({"rule": rule_id, "risk": risk, "text": reason})

    def add_rule(self, rule):
        self.add(rule.access, rule.risk, rule.reason, rule.id)

    def result(self):
        order = {a: i for i, a in enumerate(ACCESS_ORDER)}
        reasons = sorted(self.reasons, key=lambda r: -RISK_RANK[r["risk"]])
        return {
            "access": sorted(self.access, key=lambda a: (order.get(a, 99), a)),
            "risk": self.risk,
            "reasons": reasons,
            "unclassified": bool(self.unclassified),
            "unclassified_programs": sorted(self.unclassified),
            "internal": self.internal,
        }


# --------------------------------------------------------------------------- shell parsing

_HEREDOC = re.compile(r"(?<!<)<<-?\s*(['\"]?)([A-Za-z_][\w-]*)\1")
_PS_HERESTRING = re.compile(r"@(['\"])\s*$")


def _strip_heredocs(cmd):
    """Drop heredoc / PowerShell here-string bodies: they are data, not commands."""
    lines = cmd.split("\n")
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        i += 1
        delims = [m.group(2) for m in _HEREDOC.finditer(line)]
        ps = _PS_HERESTRING.search(line)
        if delims:
            out.append(line)
            for d in delims:
                while i < len(lines) and lines[i].strip() != d:
                    i += 1
                i += 1
        elif ps:
            out.append(line[:ps.start()] + "@HERE")
            close = ps.group(1) + "@"
            while i < len(lines) and not lines[i].lstrip().startswith(close):
                i += 1
            if i < len(lines):
                out.append(lines[i].lstrip()[2:])
                i += 1
        else:
            out.append(line)
    return "\n".join(out)


_NULL_TARGETS = {"/dev/null", "$null", "nul", "null"}


def _split(cmd):
    """Split a shell command into [(segment_text, [redirect_targets])]."""
    cmd = re.sub(r"\\\r?\n", " ", cmd)   # bash line continuation
    cmd = re.sub(r"`\r?\n", " ", cmd)    # PowerShell line continuation
    cmd = _strip_heredocs(cmd.replace("\r", ""))
    segs, buf, redirects = [], [], []
    quote = None
    sub_depth = 0  # inside $( ... ): never split there
    i, n = 0, len(cmd)

    def flush():
        text = "".join(buf).strip()
        if text:
            segs.append((text, list(redirects)))
        buf.clear()
        redirects.clear()

    while i < n:
        ch = cmd[i]
        nxt = cmd[i + 1] if i + 1 < n else ""
        if quote:
            buf.append(ch)
            if quote == '"' and ch == "\\" and nxt:
                buf.append(nxt)
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "$" and nxt == "(":
            sub_depth += 1
            buf.append("$(")
            i += 2
            continue
        if sub_depth:
            if ch == "(":
                sub_depth += 1
            elif ch == ")":
                sub_depth -= 1
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and nxt and nxt not in "\n":
            buf.append(ch + nxt)
            i += 2
            continue
        if ch in "&|" and nxt == ch:
            flush()
            i += 2
            continue
        if ch in ";|\n":
            flush()
            i += 1
            continue
        if ch in "{}":
            prev = cmd[i - 1] if i else " "
            if prev.isspace() and (not nxt or nxt.isspace() or nxt == ";"):
                flush()
                i += 1
                continue
        if ch == ">":
            prev = cmd[i - 1] if i else " "
            j = i + 1
            if j < n and cmd[j] == ">":
                j += 1
            while j < n and cmd[j] in " \t":
                j += 1
            if j < n and cmd[j] == "&":          # 2>&1, >&2
                buf.append(cmd[i:j + 1])
                i = j + 1
                continue
            if prev not in "-=" :                 # not -> or =>
                k = j
                if k < n and cmd[k] in "'\"":
                    q = cmd[k]
                    end = cmd.find(q, k + 1)
                    end = n if end < 0 else end + 1
                    target = cmd[k + 1:end - 1]
                    k = end
                else:
                    while k < n and not cmd[k].isspace() and cmd[k] not in ";|&<>)":
                        k += 1
                    target = cmd[j:k]
                if target and target.lower() not in _NULL_TARGETS:
                    redirects.append(target.replace("\\", "/"))
                buf.append(cmd[i:k])
                i = k
                continue
        buf.append(ch)
        i += 1
    flush()
    return segs


def split_shell(cmd):
    return [s for s, _ in _split(cmd)]


_ASSIGN = re.compile(r"""^[A-Za-z_][A-Za-z0-9_]*=("[^"]*"|'[^']*'|\$\((?:[^()]|\([^()]*\))*\)\S*|\S*)(\s+|$)""")
_PS_ASSIGN = re.compile(r"^\$[\w:]+(\[[^\]]*\])?\s*[+\-*/]?=\s*")
_WRAPPERS = {"do", "then", "else", "elif", "if", "while", "until", "!", "time", "nohup", "exec",
             "command", "builtin", "nice", "xargs", "env", "stdbuf", "timeout", "caffeinate", "call"}
_IGNORE = {"cd", "chdir", "set-location", "sl", "pushd", "popd", "push-location", "pop-location",
           "export", "local", "declare", "typeset", "readonly", "unset", "shopt", "set", "done",
           "fi", "esac", "for", "in", "case", "break", "continue", "return", "exit", "trap", ":",
           "function", "}", ")", ";;", "@here", "else", "then", "do", "try", "catch", "finally",
           "param", "begin", "process", "end", "setlocal", "endlocal", "rem", "@echo", "throw",
           "switch", "default", "elseif", "until", "while", "if", "[cmdletbinding()]", "return;"}
_NESTED_SHELLS = {"bash", "sh", "zsh", "powershell", "pwsh", "cmd"}
_ELEVATORS = {"sudo", "doas", "gsudo", "pkexec"}
_NESTED_ARG = re.compile(r"(?:^|\s)(?:-c|-command|/c|/k)\s+(.+)$", re.IGNORECASE | re.DOTALL)
_GIT_OPTS = re.compile(r"""^((-C|-c)\s+("[^"]*"|'[^']*'|\S+)\s*|--no-pager\s*|--git-dir=\S+\s*|--work-tree=\S+\s*)+""")
_OPTION_TOKEN = re.compile(r"""^(-\S*|\d+[smhd]?|\{\}|[A-Za-z_]\w*=("[^"]*"|'[^']*'|\S*))(\s+|$)""")


def _first_token(s):
    if s[:1] in "'\"":
        end = s.find(s[0], 1)
        if end < 0:
            return s[1:], ""
        return s[1:end], s[end + 1:].strip()
    parts = s.split(None, 1)
    return parts[0], (parts[1] if len(parts) > 1 else "")


def _program_name(token):
    name = re.split(r"[/\\]", token)[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|com)$", "", name)


def _prepare(seg):
    """Return (program, normalized_segment) or None if the segment does nothing."""
    s = seg.strip()
    for _ in range(10):
        s = s.strip()
        while s[:1] in ("(", "{", "!") or s.startswith("& ") or s.startswith(". "):
            s = s[2:].strip() if s[:2] in ("& ", ". ") else s[1:].strip()
        while s[-1:] in (")", "}", ";"):
            s = s[:-1].strip()
        if not s or s.startswith("#") or s.startswith("::"):
            return None
        m = _ASSIGN.match(s)
        if m:
            s = s[m.end():]
            if not s.strip():
                return None
            continue
        m = _PS_ASSIGN.match(s)
        if m:
            s = s[m.end():].strip()
            if s.startswith("("):
                continue
            if not s or s[0] in "\"'@[$0123456789-":
                return None
            continue
        tok, rest = _first_token(s)
        prog = _program_name(tok)
        if prog in _WRAPPERS and rest:
            while True:
                m = _OPTION_TOKEN.match(rest)
                if not m:
                    break
                rest = rest[m.end():]
            s = rest
            continue
        break
    else:
        return None
    if prog in _IGNORE and not (prog in ("set", "export") and not rest.strip()):
        return None
    # PowerShell expressions ($_.Name, $x++) and stray options left over from splitting
    if (prog.startswith("$") and not prog.startswith("$(")) or prog.startswith("-"):
        return None
    if prog == "git":
        rest = _GIT_OPTS.sub("", rest)
    return prog, f"{prog} {rest}".strip().replace("\\", "/")


def _strip_quotes(s):
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s


def _substitutions(text):
    """Contents of top-level $( ... ) in text."""
    out, i = [], 0
    while True:
        start = text.find("$(", i)
        if start < 0:
            return out
        depth, j = 1, start + 2
        while j < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[j], 0)
            j += 1
        out.append(text[start + 2:j - 1])
        i = j


def _classify_shell(cmd, tool, rules, labels, depth=0):
    full = cmd.replace("\\", "/")
    if depth == 0:
        for r in rules:
            if "command" in r.targets and r.applies_to(tool) and r.regex.search(full):
                labels.add_rule(r)
    for seg, redirects in _split(cmd):
        if depth < 3:
            for inner in _substitutions(seg):
                _classify_shell(inner, tool, rules, labels, depth + 1)
        prep = _prepare(seg)
        if prep is None:
            continue
        prog, norm = prep
        matched = False
        for r in rules:
            if not r.applies_to(tool):
                continue
            if "segment" in r.targets and r.regex.search(norm):
                labels.add_rule(r)
                matched = True
            if "redirect" in r.targets and any(r.regex.search(t) for t in redirects):
                labels.add_rule(r)
        if prog in _ELEVATORS and depth < 2:
            # label the elevated command too: "sudo iptables ..." is Privileged and System
            rest = norm[len(prog):].strip()
            while True:
                m = _OPTION_TOKEN.match(rest)
                if not m:
                    break
                rest = rest[m.end():]
            if rest:
                _classify_shell(rest, tool, rules, labels, depth + 1)
        if prog in _NESTED_SHELLS and depth < 2:
            m = _NESTED_ARG.search(norm[len(prog):])
            if m:
                _classify_shell(_strip_quotes(m.group(1)), tool, rules, labels, depth + 1)
                matched = True
        if not matched:
            labels.unclassified.add(prog)
            labels.add(["Execute"], "low", f"no rule for '{prog}'", None)


# --------------------------------------------------------------------------- paths

def _norm_path(p, cwd=None):
    p = str(p).strip().strip("'\"").replace("\\", "/")
    if p.startswith("~"):
        p = os.path.expanduser("~").replace("\\", "/") + p[1:]
    m = re.match(r"^/([a-zA-Z])(/|$)", p)
    if m:
        p = f"{m.group(1)}:/{p[3:]}"
    if cwd and not re.match(r"^([a-zA-Z]:/|/)", p):
        p = _norm_path(cwd).rstrip("/") + "/" + p.lstrip("./")
    return p.lower()


def _outside(path, cwd):
    if not cwd:
        return False
    root = _norm_path(cwd).rstrip("/")
    return not (path == root or path.startswith(root + "/")) and not EXEMPT_OUTSIDE.search(path)


# --------------------------------------------------------------------------- main entry

def classify(tool, tool_input, cwd=None):
    tool = tool or ""
    inp = tool_input if isinstance(tool_input, dict) else {}
    labels = Labels()
    if tool in INTERNAL_TOOLS or tool.startswith(INTERNAL_PREFIXES):
        labels.internal = True
        return labels.result()

    rules = load_rules()
    values = {"tool_name": [tool.lower()]}
    is_mcp = tool.startswith("mcp__")
    if is_mcp:
        values["tool_action"] = [tool.split("__")[-1].lower()]
        try:
            values["input"] = [json.dumps(inp, ensure_ascii=False)]
        except (TypeError, ValueError):
            values["input"] = []

    if tool in SHELL_TOOLS:
        _classify_shell(str(inp.get("command") or ""), tool, rules, labels)
    elif tool in FILE_READ_TOOLS or tool in FILE_WRITE_TOOLS:
        write = tool in FILE_WRITE_TOOLS
        labels.add(["Write" if write else "Read"], "low", None)
        raw = inp.get("file_path") or inp.get("notebook_path") or inp.get("path")
        if raw:
            path = _norm_path(raw, cwd)
            values["path"] = [path]
            if _outside(path, cwd):
                labels.add(["System"], "medium" if write else "low",
                           "writes outside the project folder" if write else "reads outside the project folder",
                           "outside-project")
    elif tool in WEB_TOOLS:
        labels.add(["Network"], "low", "accesses the web", "web")
        values["url"] = [str(inp.get("url") or inp.get("query") or "")]
    elif tool in SPAWN_TOOLS:
        labels.add(["Execute"], "low", "starts a subagent", "subagent")
    elif "url" in inp:
        values["url"] = [str(inp.get("url"))]

    generic_hits = 0
    for r in rules:
        if not r.applies_to(tool):
            continue
        for t in r.targets:
            if any(r.regex.search(v) for v in values.get(t, [])):
                labels.add_rule(r)
                generic_hits += 1
                break

    if not (tool in SHELL_TOOLS or tool in FILE_READ_TOOLS or tool in FILE_WRITE_TOOLS
            or tool in WEB_TOOLS or tool in SPAWN_TOOLS) and not generic_hits:
        labels.unclassified.add(tool)
        labels.add(["Network"] if is_mcp else ["Execute"], "low", f"no rule for tool '{tool}'", None)
    return labels.result()
