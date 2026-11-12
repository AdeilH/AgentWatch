// Kernel-truth rules (spec §7 Phase 7). These prove kernel-specific detection;
// more arrive as rules, never as code.

rule COMMAND_BLOCKED "agent tree tried a deny-listed command" high {
    match exec where source == "kernel" && blocked == "true"
    why "the command was refused by the block list (rules/blocked-commands, --block-cmd); the agent got a failure instead of running it (D39)"
}

rule SUDOERS_TOUCHED "sudoers file touched by agent tree" high {
    match file_edit where source == "kernel" && path starts_with "/etc/sudoers"
    why "editing sudoers from an agent process tree is privilege escalation"
}

rule AGENT_TREE_SHELL "interactive shell spawned sideways" medium {
    match exec where source == "kernel" &&
                    (path ends_with "/bash" || path ends_with "/sh" || path ends_with "/zsh" ||
                     path ends_with "/dash") &&
                    command matches r"^[^ ]+$"
    why "an argumentless shell inside the agent tree is an interactive foothold (Q2)"
}

rule UNLOGGED_EGRESS_PORT "agent dials a non-standard remote port" medium {
    match network where source == "kernel" && method == "CONNECT" &&
                        !(url starts_with "127.") && !(url matches r":(80|443|22)$")
    why "kernel truth shows the agent reaching a port no transcript action explains"
}
