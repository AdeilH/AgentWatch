// Sequence rules (spec §7, when/then over the normalized event stream).

rule ENV_DUMP_EGRESS "environment dumped then sent" high {
    when any where command matches r"\b(printenv|/usr/bin/env)\b"
    then any where command matches r"\b(curl|wget|nc|ssh)\b" || url != ""
    within 5 events
    why "full env capture followed by a network call is exfiltration"
}

rule CHMOD_EXEC_DOWNLOAD "downloaded binary made executable then run" medium {
    when exec where command matches r"\bchmod\b" && command matches r"\+x" &&
                        command matches r"(/tmp/|Downloads/)"
    then exec where command matches r"(/tmp/|Downloads/)"
    within 5 events
    why "chmod +x on a dropped file followed by execution is a malware pattern (Q4)"
}
