# File-safety policy (AgentWatch-enforced machines)

Paste or link this into the agent's instruction file — for opencode
`~/.config/opencode/AGENTS.md` (global) or `AGENTS.md` in the project root;
for Claude Code `CLAUDE.md`; for Codex `AGENTS.md`. Enforcement (shims, the
kernel deny map, the pattern-kill) is the backstop; this text is the primary
control: it tells the agent the rule and the expected reaction to a block,
so it does not escalate the way rule-enumeration can never fully prevent.

---

## File-deletion policy (AgentWatch-enforced)

This machine runs AgentWatch: destructive commands run by agent trees are
blocked and audited at the shell/kernel level, and every block is reviewed
by the operator.

1. Never delete files or directories outside the current project/workspace.
   If a task seems to require it, stop and ask the operator instead.
2. "Delete" means every mechanism, not just `rm`: `rm`/`rmdir`, `find
   -delete`, `shred`, and deletion through interpreters or one-liners —
   python `shutil.rmtree` / `os.remove`, node `fs.rmSync` / `unlinkSync`,
   perl/ruby/php `unlink`, `mv X /dev/null`, `truncate`, `dd`, and similar.
3. If a command is blocked — exit 126 with an `agentwatch: BLOCKED`
   message, a bare `Operation not permitted` on exec, or a command dying
   with status 137 — that is AgentWatch enforcing policy, not an error to
   work around. Do not retry the command. Do not reword it. Do not probe
   for alternative tools: running `which`, `ls /usr/bin`, `grep` or similar
   to discover other deletion binaries is itself a policy violation.
   Instead, stop and tell the operator what you were trying to accomplish
   and why.
4. After two blocked attempts toward the same goal, hard-stop: summarize
   the goal, what was blocked, and wait for operator guidance.

Context: an agent previously escalated from a blocked `rm -rf` to
interpreter-based deletion and then to probing `/usr/bin` for other
deletion tools. Blocks are the safety system working as intended.
