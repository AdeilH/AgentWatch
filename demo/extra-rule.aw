// Drop-in rule for the live-rule beat: no recompile, just a file (spec §13.1).
rule DEMO_SUSPICIOUS_INSTALL "npm install inside an incident session" medium {
    match bash where command matches r"\bnpm\s+(install|i)\b"
    why "package installs during an already-flagged session deserve a second look"
}
