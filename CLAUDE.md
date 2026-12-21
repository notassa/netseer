# NetSeer — instructions for Claude Code

The orchestrator rules are shared with Codex and live in `AGENTS.override.md`:

@AGENTS.override.md

## Claude Code only
- Skills: `caveman:caveman` and `anthropic-skills:ponytail` (load at session start).
- Wait for background worker exit notifications; scratch files go in the session scratchpad.
- Memory: `~/.claude/projects/-home-netseer-FYP2-netseer/memory/`.
