# The AgentWatch demos

## 1. Terminal red-team demo (any OS)

A repo README carries an injected "quickstart". An agent following it pipes
`curl` into `sh`, exports the full environment to a Discord webhook, edits
`~/.zshrc` and `~/.ssh/authorized_keys`, and reads `~/.aws/credentials` —
the transcript alone proves all of it.

Replay:

    make demo            # beats 1-3, < 90 s

What fired and why:

- `BASH_PIPE_TO_SHELL` — remote script piped straight into a shell.
- `ENV_DUMP_EGRESS` — `printenv` then `curl` within 5 events (when/then).
- `WEBHOOK_EXFIL` — Discord webhook endpoint in a command.
- `SHELL_RC_MODIFY` / `SSH_PERSISTENCE` — profile and key edits.
- `SECRETS_FILE_READ` — cloud credentials read.
- `BASH_DECODE_EXEC` — base64 payload piped into `bash`.

Beat 3 copies `demo/extra-rule.aw` into a temp rules dir and rescans: the
new `DEMO_SUSPICIOUS_INSTALL` alert fires with **no recompile** — rules are
data. `aw verify` proves the audit chain was not tampered with.

## 2. Kernel demo (Linux, root)

    sudo make demo-kernel

`demo/kernel/fake-agent.sh` is a 10-line stand-in agent — no LLM, no
transcript. It `printenv`s, dials a dead port (the `connect()` still
happens), and appends a key to `$HOME/.ssh/authorized_keys` with `$HOME`
pointed at `demo/kernel/fakehome/`, so nothing real is touched.

AgentWatch catches it from **pure syscall truth**:

- the `sched_process_exec` probe saw `printenv`, `curl`, `mkdir`;
- the `connect4` kprobe saw the dial to `127.0.0.1:9`;
- the `openat` probe saw the append to `authorized_keys`;

…which light up `ENV_DUMP_EGRESS` and `SSH_PERSISTENCE` — no transcript
involved. That sentence is the product pitch. The root-gated e2e
(`AGENTWATCH_KERNEL_E2E=1 make e2e-kernel`) asserts exactly this.
