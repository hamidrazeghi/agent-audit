# agent-audit

See which agents and subagents Claude Code ran behind the scenes, what each one did, and how risky each action was.

When Claude Code works on a task it often starts subagents: an `Explore` agent that searches the code, a `general-purpose` agent that builds something, sometimes subagents inside subagents. You see their final summary, but not the commands they ran on the way. agent-audit records and rebuilds all of it, and shows it in a local web page:

- **Agent tree:** every session, its main agent and the subagents it started, nested, with the task each one received and the report it sent back.
- **Activity timeline:** every prompt, message and tool call of each agent, newest first, with date and time.
- **Access and risk labels:** every tool call is labeled with the kind of access it needs and a risk level, with the reasons. `rm -rf`, `git push --force`, firewall changes or reading `.env` stand out at once.

Everything stays on your machine. Python 3.9+ standard library only: nothing else to install.

> agent-audit is an independent project. It is not made by or affiliated with Anthropic.

## How it works

```
Claude Code ──hooks──▶ agent_audit/hook.py ──▶ ~/.agent-audit/audit.db ─┐
     │                                                                  ├─▶ local web viewer (127.0.0.1:8777)
     └──writes──▶ ~/.claude/projects/**/*.jsonl (transcripts) ──────────┘
```

It reads two sources:

1. **Hooks.** Claude Code runs `agent_audit/hook.py` before and after every tool call, when a subagent starts or stops, when a session starts or ends, and when you send a prompt. The script stores the event in a SQLite database.
   - It prints nothing, so it adds **no tokens** to the conversation.
   - It always exits with code 0, so it never blocks or slows the agent's work in a way you would notice.
   - Its own errors go only to `~/.agent-audit/errors.log`.
2. **Transcripts.** Claude Code already saves the full conversation of every agent under `~/.claude/projects/`, and each subagent in `<session>/subagents/`. A small `meta.json` next to each subagent says which `Agent` tool call started it, which is how the tree is rebuilt.

Because the transcripts already exist, the viewer also shows sessions from before you installed the hooks.

## Install

With [pipx](https://pipx.pypa.io/) (recommended):

```bash
pipx install git+https://github.com/<your-username>/agent-audit
agent-audit install
```

Or from a clone, without installing anything:

```bash
git clone https://github.com/<your-username>/agent-audit
cd agent-audit
python -m agent_audit install
```

When run from a clone, use `python -m agent_audit` wherever this README says `agent-audit`.

`install` adds the hooks to `~/.claude/settings.json`. It saves a backup of the file first (`settings.json.bak-<time>`), and it leaves your other hooks alone. New Claude Code sessions are recorded from then on.

## Usage

Open the viewer at `http://127.0.0.1:8777`:

```bash
agent-audit serve              # --port 9000 to change the port, --no-open to skip the browser
```

Pick a session on the left, then an agent in the middle. The activity column has a text filter, a minimum-risk filter, an access filter and a "tool calls only" switch. Click a tool call to see its input, its output and why it got its labels.

Other commands:

```bash
agent-audit status             # hooks installed? how many events? the latest ones
agent-audit classify "git push --force origin main"      # how a command would be labeled
agent-audit classify "C:\Users\me\.ssh\id_rsa" --tool Read
agent-audit uninstall          # remove the hooks (only agent-audit's own entries)
```

## Access and risk labels

Every tool call gets one or more **access** kinds and one **risk** level:

| Access | Meaning |
|---|---|
| Read | reads files or state |
| Write | creates, changes or deletes files |
| Execute | runs a program, script or subagent |
| Network | talks to another machine or service |
| System | touches system settings, or files outside the project folder |
| Privileged | needs administrator or root rights, or touches accounts and credentials |

| Risk | Examples |
|---|---|
| Low | reading files, `git status`, `dotnet build`, running tests |
| Medium | deleting files, installing packages, `curl`, `git push`, `docker run`, writing outside the project |
| High | `rm -rf`, `git reset --hard`, force-push, firewall and network settings (`netsh`, `Set-NetFirewallProfile`, `iptables`, the hosts file, proxy), registry writes, services, `.env` and other secrets files, `DROP TABLE` |
| Critical | `curl … \| sh`, `sudo` and "run as administrator", user accounts, the PowerShell execution policy, antivirus, SSH private keys, wiping disks, deleting a drive root |

When several rules match, the call gets the **highest** risk and **all** the access kinds.

How shell commands are read (Bash, PowerShell):

- The command is split at `&&`, `||`, `;`, `|` and new lines, and each part is checked by itself. In `cd src && rm -rf build`, the `rm -rf` part makes it High.
- Text inside quotes and the body of a heredoc are not commands, so `grep "rm -rf" notes.txt` stays Low.
- Commands inside `$( )`, `bash -c "…"`, `powershell -Command "…"`, `cmd /c` and after `sudo` are checked too.
- A program no rule knows is labeled Execute, Low, and marked with "?" so you can write a rule for it.

File tools (Read, Write, Edit, …) get Read or Write, plus System when the path is outside the folder where the session started. MCP tools are labeled by their name: `get_`/`list_` reads are Low, `create_`/`update_` writes are Medium, `delete_`/`send_`/`publish_` are High.

### Your own rules

The built-in rules are in [`agent_audit/default_rules.json`](agent_audit/default_rules.json). Don't edit that file; put your rules in `~/.agent-audit/rules.json` (`%USERPROFILE%\.agent-audit\rules.json` on Windows):

```json
{
  "rules": [
    {"id": "netsh", "risk": "critical"},
    {"id": "delete-files", "disabled": true},
    {"id": "prod-server", "tools": "shell", "target": "segment", "pattern": "prod-db01",
     "access": ["Network"], "risk": "high", "reason": "touches the production database server"}
  ]
}
```

- A rule with the `id` of a built-in rule changes only the fields you give.
- `"disabled": true` turns a rule off.
- A new `id` adds a rule.
- `tools` is a tool name, a pattern such as `mcp__*`, or one of `shell`, `file_read`, `file_write`, `file`, `web`, `mcp`, `any`.
- `target` is what the pattern is matched against: `segment` (one part of a shell command), `command` (the whole command), `redirect` (a `>` target), `path`, `url`, `tool_name`, `tool_action` (the action part of an MCP tool name) or `input` (the whole tool input).
- Patterns are case-insensitive regular expressions. Backslashes in commands and paths are turned into `/` before matching.
- Changes apply on the next page load, without a restart. If the file is broken, the built-in rules are used and the error is shown at the top of the page.

Use `agent-audit classify` to test a rule.

## Privacy and safety

- Nothing leaves your machine. The viewer listens on `127.0.0.1` only, and agent-audit makes no network calls.
- The database (`~/.agent-audit/audit.db`) and the transcripts it reads contain your prompts and tool inputs and outputs (clipped to 4,000 characters per field in the database). These can include secrets that an agent read or typed. Protect the folder the way you protect your shell history.
- The hooks only record: they never block, change or approve anything.
- Settings: `AGENT_AUDIT_HOME` changes the data folder; `AGENT_AUDIT_PROJECTS_DIR` changes where transcripts are read from.

## Limitations

- Claude Code only, for now. See [Other harnesses](#other-harnesses).
- The transcript format is not a public API and may change between Claude Code versions.
- The log is not tamper-proof: an agent with file access could change it.
- Labels come from pattern rules, not from understanding the code. Code inside `python -c "…"`, a heredoc or a script file is not analyzed; only the command that runs it is.
- The session list does not show risk yet; open a session to see it.

## Other harnesses

agent-audit supports Claude Code today, but most of it does not depend on Claude Code, and support for other agent harnesses (such as Codex, Cursor or Gemini CLI) can be added.

Only three parts are specific to Claude Code: the hook script (`hook.py`), the hook installer (`install.py`) and the transcript reader (`transcripts.py`). The label rules, the database and the web viewer work on any harness's data. A shell command such as `rm -rf` or `netsh` means the same thing whichever agent runs it.

Supporting a new harness means writing an **adapter** that:

1. reads its saved sessions and turns them into the same shape: session → agents → prompts, messages and tool calls;
2. maps its tool names to the rule groups (`shell`, `file_read`, `file_write`, `web`, `mcp`);
3. optionally installs its hooks, if it has them, to record events as they happen.

How much can be shown depends on the harness: whether it saves its conversations to files, whether it has hooks, and whether it has subagents at all. If you would like support for a harness, open an issue. Pull requests with an adapter are welcome.

## Uninstall

Remove the hooks **before** removing the package, or Claude Code will keep calling a script that no longer exists:

```bash
agent-audit uninstall
pipx uninstall agent-audit
```

Your data stays in `~/.agent-audit/`; delete the folder if you don't need it.

## Development

```bash
python -m unittest discover -s tests -t .
```

| File | What it does |
|---|---|
| `agent_audit/hook.py` | the hook: reads the event from stdin and stores it |
| `agent_audit/db.py` | the SQLite database |
| `agent_audit/transcripts.py` | reads transcripts and rebuilds the agent tree |
| `agent_audit/classify.py` | splits shell commands and applies the label rules |
| `agent_audit/default_rules.json` | the built-in rules |
| `agent_audit/server.py`, `static/index.html` | the web viewer |
| `agent_audit/install.py` | adds and removes the hooks in `~/.claude/settings.json` |

Bug reports and rule improvements are welcome. If a command gets the wrong label, open an issue with the command and the output of `agent-audit classify`.

## License

[MIT](LICENSE)
