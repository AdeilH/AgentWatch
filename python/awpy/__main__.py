"""awpy CLI: `python -m awpy eval corpus`, `python -m awpy demo`,
`python -m awpy ship --telemetry FILE` (D32: Elasticsearch/ClickHouse sinks)
and `python -m awpy shims --out DIR` (D41: readable-denial PATH shims)."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import eval as eval_mod


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="awpy")
    sub = parser.add_subparsers(dest="command", required=True)
    p_eval = sub.add_parser("eval", help="run the labeled corpus and print the report")
    p_eval.add_argument("corpus_dir", nargs="?", default="corpus", type=Path)
    p_eval.add_argument("--rules", default="rules", type=Path)
    sub.add_parser("demo", help="stage the end-to-end demos")
    p_ship = sub.add_parser(
        "ship", help="tail a --telemetry JSONL into Elasticsearch/ClickHouse (D32)"
    )
    p_ship.add_argument("--telemetry", required=True, type=Path)
    p_ship.add_argument("--elasticsearch", default=None, help="ES base URL (or AGENTWATCH_ES_URL)")
    p_ship.add_argument("--es-index", default="aw")
    p_ship.add_argument("--clickhouse", default=None, help="CH http URL (or AGENTWATCH_CH_URL)")
    p_ship.add_argument("--ch-database", default="agentwatch")
    p_ship.add_argument("--ch-table", default="events")
    p_ship.add_argument("--batch-size", type=int, default=50)
    p_ship.add_argument("--no-follow", action="store_true", help="ship to EOF and exit")
    p_shims = sub.add_parser(
        "shims", help="write PATH shims that give blocked agents a readable denial (D41)"
    )
    p_shims.add_argument("--out", required=True, type=Path, help="directory for the shim scripts")
    p_shims.add_argument("--rules", default="rules", type=Path, help="rules dir (deny list source)")
    p_shims.add_argument(
        "--block-cmd",
        action="append",
        default=[],
        help="extra deny names, comma-separated (repeatable, matches aw kernel --block-cmd)",
    )
    args = parser.parse_args(argv)
    if args.command == "eval":
        return eval_mod.main(args.corpus_dir, args.rules)
    if args.command == "ship":
        from . import sink

        return sink.main(
            sink.ShipConfig(
                telemetry=args.telemetry,
                elasticsearch=args.elasticsearch,
                es_index=args.es_index,
                clickhouse=args.clickhouse,
                ch_database=args.ch_database,
                ch_table=args.ch_table,
                batch_size=args.batch_size,
                follow=not args.no_follow,
            )
        )
    if args.command == "shims":
        from . import shims

        return shims.main(args.rules, args.block_cmd, args.out)
    from . import demo  # imported lazily; demo lands in phase 8

    return demo.main()


if __name__ == "__main__":
    raise SystemExit(main())
