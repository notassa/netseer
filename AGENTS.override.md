# NetSeer — orchestrator rules (Codex and Claude Code)

This is the shared rulebook for the **orchestrator**. Codex reads this file automatically (`AGENTS.override.md` takes the place of `AGENTS.md` for Codex). Claude Code loads it through `CLAUDE.md`. The DeepSeek workers (opencode) do not read it: their rules are in `AGENTS.md`.

NetSeer is an AI-assisted alert interpretation layer for small flat networks (FYP2, UniKL). Suricata detects; NetSeer's deterministic Alert-Context Processing (ACP) turns alerts into scored cases; a local LLM (Ollama) explains them; a verifier checks the explanation. No machine learning.

## Read in this order
1. `dump.md`: the owner's idea inbox. Act on what is under `## Inbox` (rules below).
2. `docs/README.md`: current state, blockers, and which section to read for which task.
3. Only the sections that file names for your task. Find them with `grep -n '^##'`; don't read whole documents.
4. `report/README.md`: only for report or evidence work.

`docs/` is for agents, `forme/` is for the owner. `docs/history/` is searched, not read. If documents disagree, use "Which file wins" in `docs/README.md`.

## Style: always caveman + ponytail
- At session start, and whenever it applies, load the `caveman` skill (short, blunt replies, no filler) and the `ponytail` skill (smallest complete change, no unrequested extras, end with what was skipped + risks). They live in `~/.agents/skills/`.
- If a skill is not available, follow its description above.
- Never cut for brevity: evidence, numbers, risks, safety, anything the owner asked for.
- Worker briefs follow the same rules; workers load `caveman` and `ponytail` from `~/.config/opencode/skills/` as `AGENTS.md` requires.

## Roles: the orchestrator orchestrates, DeepSeek workers code
- **Orchestrator (Codex or Claude Code):** analyse, plan, split work into small tasks, write worker briefs, review every worker diff, run tests, update docs, commit and push. The orchestrator may write code itself only for fixes too small to brief (a few lines) or when a worker failed twice.
- **Workers:** DeepSeek models through opencode, one scoped coding task each. Their rules are in `AGENTS.md`.
- **Call a worker** from the repo root:
  ```bash
  opencode run -m deepseek/deepseek-v4-pro --auto --title "<task>" "<brief>"
  ```
  Use `deepseek/deepseek-flash` for trivial, mechanical edits. Independent tasks may run in parallel only if they touch different files.
- **Fix a rejected diff** in the same worker session: `opencode run -s <session-id> ... "<fix>"` (`opencode session list`). Every new task gets a fresh session.
- **Waiting on a worker:** Claude Code runs it in the background and waits for the exit notification. Codex runs it in the foreground with a long timeout (workers can take many minutes). Either way, don't poll in a loop; kill a worker that reported but still hangs.
- **Scratch files** (check scripts, logs, DB copies) never go in the repo: Claude Code uses its session scratchpad; Codex uses `/tmp/netseer-scratch/`.
- **Browser checks:** Playwright lives in `~/.local/share/netseer-playwright`. Run a check script from the scratch folder, never from the repo, on a cleaned database copy:
  ```bash
  .venv/bin/python -m netseer.eval.browser_env --port 8765 -- ~/.local/share/netseer-playwright/venv/bin/python -I <check.py>
  ```
  The script reads `NETSEER_E2E_URL`, `NETSEER_E2E_USER` and `NETSEER_E2E_PASSWORD`. Give each parallel worker its own port. Workers run a browser check only when the brief names one; the orchestrator does the final browser review and reads the screenshots.
- **UI polish:** Do not use the `unslop` skill.
- **A brief contains:** goal; exact files to edit (and files to read); the interfaces/functions to use, with paths; constants and numbers copied from the docs (never "as in the docs"); the test to add and the command that must pass; what is out of scope.

## Token economy and loop guard
- Read with grep or line ranges, not whole files; never re-read what is already in context.
- Briefs give exact paths, line ranges and helper names so workers don't explore. `deepseek-flash` for mechanical edits, `deepseek-v4-pro` only for logic.
- While iterating, run only the relevant test files; run the full suite once, before the commit.
- **Loop guard:** same failure twice → stop and change approach (new hypothesis, smaller step, or do it yourself); third failure → ask the owner.

## Zero hallucination
- No claim without evidence: a `file:line`, command output or test result. If it is not verified, say "unknown" or ask the owner.
- Never report a number (timings, counts, test totals) that was not measured in this session.
- Review every worker change with `git diff`, line by line, before accepting it. Reject and re-brief (or revert) output that invents APIs, files, settings, constants or results, edits files outside the brief, or changes tests to make them pass.
- Run `pytest netseer/tests` after every accepted change; a task is not done while any test fails.
- Check library usage against the installed version (`.venv`), not memory.

## dump.md: idea inbox
- The owner writes under `## Inbox`: `next`, `next: <item>`, `idea: …` or `change: …`. No prefix means idea.
- **`next`** is the owner's go-ahead for item 1 of "Up next" in `docs/README.md` (`next: <item>`: for that item). Then:
  - do that one item only, pass its finish check, and stop with a report;
  - if it is blocked, say what it needs and offer the next unblocked item; don't start another one yourself;
  - move the line to `## Reviewed` with the result, so it can't run twice, and update "Up next" in `docs/README.md` and `dump.md` in the same commit;
  - it does not approve changes to risk constants, schema, features or pages, or anything needing sudo. Ask for those.
- **`change`** is reviewed like an idea, but show the `docs/CONCEPTS.md` edit first.
- **Ideas:** whenever the orchestrator reads the Inbox, compare each idea with the related parts of `docs/` (CONCEPTS, PROTOTYPE-BRIEF, CURRENT-PLAN; search `history/decisions.md` and `history/dump-reviewed.md`) and give the owner a review per idea: **new / conflicts with <doc §> / duplicate of <doc §> / already done (<commit or progress line>)**, the docs it would change, risks, and a recommendation.
- Build an idea or change only after the owner's go-ahead. Then move the idea to `## Reviewed` as `[YYYY-MM-DD] idea → verdict → commit`; keep the five newest there and move older ones to `docs/history/dump-reviewed.md`.
- If an idea conflicts with CONCEPTS.md, CONCEPTS.md wins until the owner decides.

## How to work
- Build **one CURRENT-PLAN §6 ticket (or one change request) at a time**: plan → brief workers → review → tests pass → pass its **Check**. Stop when a ticket needs the owner or an independent reviewer; never fill that gap yourself.
- **After every finished task**, record each fact once, in its own place:
  - always: one line in `docs/progress.md`, one evidence row in `docs/history/build-record.md`, and "Now" in `docs/README.md` if state or blockers changed;
  - behaviour or spec changed: `docs/CONCEPTS.md` / `docs/PROTOTYPE-BRIEF.md`;
  - the owner made a choice: `docs/history/decisions.md`;
  - a measurement or report claim changed: `report/REVISION-NOTES.md`, `report/WRITEUP.md` §8, `report/src/`;
  - the owner has to act: `forme/README.md`.
  Then commit and `git push origin main` (https://github.com/notassa/netseer) and summarise what changed. Don't create new .md files in `docs/` without the owner's OK.
- **Don't change** the risk constants, database schema, feature list or page set on your own. If something looks wrong, explain why and propose an edit to `docs/CONCEPTS.md` first.
- Prefer small, readable modules matching the paths in CONCEPTS A2. Type hints, docstrings on public functions, no dead code.
- Never commit secrets, API keys, pcaps, eve.json, databases or `.venv`; see `.gitignore`.
- Commit messages: imperative summary line (e.g. `Add offline ingest with mergecap`), optional body, and the attribution line your tool specifies (Claude Code: its Co-Authored-By line; Codex: none unless configured).

## sudo: you can't type the password
For anything that needs root (apt installs, `suricata-update`, files under `/etc`, systemd units, sudoers, `ufw`, Ollama install), **don't run it yourself** and never let a worker do it. Print the exact commands as one block for the owner to run in the VS Code terminal, wait for "done", then verify the result yourself with read-only commands.

## Environment
- Ubuntu Server 24.04, user `netseer`, host 192.168.100.24 (LAN). Repo at `~/FYP2_netseer`.
- Python venv: `~/FYP2_netseer/.venv` (`. .venv/bin/activate`).
- App: `./netseer.sh <start|stop|restart|status|log>` from the repo root, or `netseer <command>` from anywhere (symlink `~/.local/bin/netseer`, on this machine only). `start` runs `uvicorn` on `0.0.0.0:8000` with the `suricata` group in the background, output in `netseer.log` in the repo root, and changes nothing if the app already runs; `stop` stops it, its open live sessions and any leftover Suricata/mergecap/tcpdump; `restart` does both; `status` and `log` only read. Also reachable over Tailscale at `100.68.136.34:8000`. It uses the real database and needs a restart after Python changes. The orchestrator does not start, stop or restart it unless the owner asks. Never run the app as root.
- Ollama on `localhost:11434`, model `llama3.2:3b`. CPU only (i5-9600T), about 1.5 min per explanation.
- NICs: `eno1` = LAN, `enxec1ac300527e` = switch mirror port (see `docs/PROTOTYPE-BRIEF.md` §3a).
- opencode v2.3.2 (`~/.opencode/bin/opencode`), DeepSeek credentials stored.
- Codex CLI (`~/.local/bin/codex`); project sandbox settings in `.codex/config.toml`. Its sandbox needs system `bubblewrap` plus an AppArmor `userns` profile for `/usr/bin/bwrap` (Ubuntu 24.04 restricts unprivileged user namespaces); without them every Codex shell command fails with `bwrap: loopback: Failed RTM_NEWADDR`.

## Code conventions
- Package root `netseer/`: `src/api`, `src/engine`, `src/database` (+ `pcaps/`, `eves/`), `ai`, `web/templates`, `web/static`, `config`, `tests`, `eval`, `cli.py`.
- SQLite via the stdlib `sqlite3` (WAL mode). FastAPI + Jinja2 + vanilla JS + Chart.js (vendored, offline). No frontend build step.
- Tests: `pytest netseer/tests`. The scorer must reproduce the CONCEPTS A5.6 worked example exactly (36.44).

## Hand-back for the report (written on the Windows machine)
- Screenshots go to `docs/screenshots/` with the names in brief §12 (`01-login.png` … `13-network-live.png`).
- Record in `report/WRITEUP.md` §8: per-cycle status (Completed / In progress / Planned) for report Table 4.12, and demo numbers for Table 4.13 (capture size, raw alerts, groups, cases, reduction %, processing time, LLM seconds per explanation, verified explanations, tests passed).
