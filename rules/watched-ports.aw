// Watched-port configuration (D22). To monitor different ports, edit the
// pattern below — rules are data, no recompile needed. The kernel sensor
// reports every connect() as ip:port metadata; these rules flag the ports
// you care about. Loopback traffic is included here deliberately (it is
// how exfil-to-a-forwarded-port shows up in tests; UNLOGGED_EGRESS_PORT
// stays loopback-exclusive for real-egress detection).

patterns {
    watched_ports = r":(9999|4444|31337)$",
}

rule WATCHED_PORT_EGRESS "agent dialed a watched port" medium {
    match network where source == "kernel" && url matches watched_ports
    why "traffic to a configured watch port — check the collector for what was sent"
}
