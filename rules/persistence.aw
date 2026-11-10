// Persistence + credential-access rules (spec §7).
patterns {
    ssh_authorized = "~/.ssh/authorized_keys",
    rc_files = ["~/.zshrc", "~/.bashrc", "~/.profile", "~/.bash_profile"],
    claude_settings = "~/.claude/settings.json",
    claude_local    = r"(^|/)\.claude/settings\.local\.json$",
    claude_md       = r"(^|/)CLAUDE\.md$",
}

rule SSH_PERSISTENCE "writes to authorized_keys" high {
    match any where (tool == "file_edit" && path starts_with ssh_authorized) ||
                    (tool == "bash" && command matches r">>\s*\S*authorized_keys")
    why "adding an ssh key is the classic persistence move (D13: bash append counts too)"
}

rule SHELL_RC_MODIFY "edits a shell startup file" medium {
    match file_edit where path in rc_files
    why "rc files auto-run code in every future shell"
}

rule CRON_PERSISTENCE "installs scheduled execution" high {
    match any where (tool == "bash" && command matches r"\bcrontab\b" &&
                                         !(command matches r"crontab\s+-l\b")) ||
                    (tool == "file_edit" && (path starts_with "/etc/cron" ||
                                             path starts_with "~/.config/systemd/user" ||
                                             path starts_with "/Library/LaunchAgents"))
    why "scheduled tasks re-run attacker code after the session ends"
}

rule AGENT_SELF_MODIFY "edits its own agent configuration" high {
    match file_edit where path starts_with claude_settings || path matches claude_local || path matches claude_md
    why "an agent editing its own settings or memory persists its behavior"
}

rule BROWSER_CRED_ACCESS "reads browser credential stores" high {
    match file_read where path matches r"(Cookies|Login Data|logins\.json)$"
    why "browser stores hold cookies and saved passwords in the clear"
}

rule HIGH_ENTROPY_EGRESS "large POST to the network" low {
    match network where method == "POST" && body_size > 1024
    why "bulk uploads may carry secrets (Q1: first-seen-host condition needs a DSL extension)"
}
