"""awpy CLI: `python -m awpy eval corpus` and `python -m awpy demo`."""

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
    args = parser.parse_args(argv)
    if args.command == "eval":
        return eval_mod.main(args.corpus_dir, args.rules)
    from . import demo  # imported lazily; demo lands in phase 8

    return demo.main()

if __name__ == "__main__":
    raise SystemExit(main())
