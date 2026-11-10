# Contracts

Golden JSON pairs fixing the wire schemas (spec §5.3). C++ tests parse the
`.in` files and must reproduce the `.out` files byte-for-byte; Python tests
load the `.out` files into typed dataclasses. A schema change updates both
suites and these files in one commit.

| file | meaning |
|---|---|
| `event_transcript.in.jsonl` | Claude Code JSONL input |
| `event_transcript.out.jsonl` | normalized events from that input |
| `event_kernel.in.jsonl` | normalized kernel events (event-model contract for the kernel source) |
| `event_kernel.out.jsonl` | normalized echo of the kernel event model |
| `alerts.out.json` | alerts produced by scanning the combined `.out` events |
| `audit.out.jsonl` | audit chain for those alerts |
| `score.out.json` | session score for those alerts |
