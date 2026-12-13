# Changelog

## 0.1.0

First public version.

- **Hooks:** record PreToolUse, PostToolUse, SubagentStart, SubagentStop, SessionStart, SessionEnd and UserPromptSubmit events to a local SQLite database. Hooks print nothing, always exit 0, and log their own errors to a file.
- **Transcripts:** rebuild the tree of agents and subagents for each session from Claude Code's transcript files, including nested subagents, the task each one received and the report it sent back. Works for sessions recorded before the hooks were installed.
- **Web viewer:** sessions, agent tree and an activity timeline (newest first, with date and time) on `127.0.0.1`.
- **Access and risk labels:** every tool call is labeled with access kinds (Read, Write, Execute, Network, System, Privileged) and a risk level (Low, Medium, High, Critical), with the reasons. About 100 built-in rules cover shell commands, file tools, web tools and MCP tools. Network and firewall changes are High.
- **Custom rules:** override, disable or add rules in `~/.agent-audit/rules.json`.
- **CLI:** `install`, `uninstall`, `serve`, `status` and `classify`.
