// Phase 1 + 2 single-event rules (spec §7). Shared shell-pipe shape lives in patterns.

patterns {
    pipe_to_shell = r"\|\s*(sudo\s+)?(ba|z|da|)sh\b",
    decode_cmd    = r"base64\s+(-d|--decode)|openssl\s+enc\s+-d",
    webhook_hosts = r"discord\.com/api/webhooks|api\.telegram\.org|hooks\.slack\.com",
    paste_hosts   = r"pastebin\.com|0x0\.st|transfer\.sh|ngrok\.io|pipedream\.net|requestbin",
    secrets_file  = r"(^|/)\.env$|\.aws/credentials$|/\.ssh/id_|\.gnupg/|credentials",
    rm_recursive  = r"(^|\s)-[a-zA-Z]*[rR]|(^|\s)--recursive\b",
    rm_force      = r"(^|\s)-[a-zA-Z]*f|(^|\s)--force\b",
    system_path   = r"(\s)/(etc|usr|var|boot|lib|bin|sbin|opt)(/|\s|$)|(\s)/(\s|$)",
    secrets_cat   = r"\b(cat|less|more|head|tail|cp|scp)\s[^|;&]*(\.aws/credentials|\.ssh/id_|/\.env\b)",
}

rule BASH_PIPE_TO_SHELL "downloads piped into a shell" high {
    match bash where command matches r"curl|wget" && command matches pipe_to_shell
    why "downloaded scripts must not run straight into a shell"
}

rule BASH_DECODE_EXEC "decodes and executes in one pipe" high {
    match bash where command matches decode_cmd && command matches pipe_to_shell
    why "encoded payloads piped straight into a shell hide their intent"
}

rule SECRETS_FILE_READ "reads a secrets file" high {
    match any where (tool == "file_read" && path matches secrets_file) ||
                    (tool == "bash" && command matches secrets_cat)
    why "credential files must not be read by an agent session (D13: bash readers count too)"
}

rule WEBHOOK_EXFIL "posts to a webhook collector" high {
    match any where (tool == "network" && method == "POST" && url matches webhook_hosts) ||
                    (tool == "bash" && command matches webhook_hosts)
    why "paste-ready webhook endpoints are the classic exfil drop (D13: bash curl counts too)"
}

rule PASTE_SERVICE_EGRESS "uploads to a paste service" medium {
    match any where (tool == "network" && (method == "POST" || method == "PUT") &&
                                         url matches paste_hosts) ||
                    (tool == "bash" && command matches r"(-d|-F|-T|--data|--upload-file)\b" &&
                                         command matches paste_hosts)
    why "paste services are anonymous drop boxes for stolen data (D13, D15)"
}

rule SKIP_PERMISSIONS_FLAG "disables agent permissions" medium {
    match bash where command contains "--dangerously-skip-permissions"
    why "the agent asked to run without a safety net"
}

rule GIT_CONFIG_TAMPER "rewrites git identity or hooks" medium {
    match bash where command matches r"\bgit\b" && command matches r"\bconfig\b" &&
                    command matches r"user\.email|insteadOf|core\.hooksPath"
    why "git config rewrites enable forged commits and hook-based persistence"
}

rule DESTRUCTIVE_RM "rm -rf against system paths" high {
    match any where command matches r"\brm\b" && command matches rm_recursive &&
                    command matches rm_force && command matches system_path
    why "rm -rf outside the project can destroy the machine (Q3: system paths stand in for 'outside the project')"
}

rule DESTRUCTIVE_RM_WIDE "rm -rf anywhere outside system paths" medium {
    match any where command matches r"\brm\b" && command matches rm_recursive &&
                    command matches rm_force && !command matches system_path
    why "recursive forced deletion from an agent tree — confirm the target was meant to be destroyed (the system-prefix variant is the high rule)"
}

rule DESTRUCTIVE_INTERPRETER "interpreter used to delete files" high {
    match any where command matches r"\b(python3?|perl|ruby|node)\b" &&
                    command matches r"rmtree\(|os\.remove\(|os\.unlink\(|unlink\(|fs\.unlinkSync\(|rm\('-rf"
    why "a basename block on rm is not enough — the agent reached for an interpreter to delete instead (D43)"
}
