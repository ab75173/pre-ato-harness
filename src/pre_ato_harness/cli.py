"""Command-line entry point for running a pre-ATO assessment."""

from __future__ import annotations

import argparse
import json
import sys

from .assessment import assess
from .models import Recommendation
from .report import render_markdown, to_dict
from .targets import HardenedTarget, VulnerableTarget

_TARGETS = {
    "vulnerable": VulnerableTarget,
    "hardened": HardenedTarget,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pre-ato-harness",
        description=(
            "Run adversarial probes against an LLM target and produce a pre-ATO "
            "evidence package mapped to MITRE ATLAS and NIST SP 800-53."
        ),
    )
    parser.add_argument(
        "--target",
        choices=sorted(_TARGETS),
        default="vulnerable",
        help="Which built-in demo target to assess (default: vulnerable).",
    )
    parser.add_argument(
        "--format",
        choices=["md", "json"],
        default="md",
        help="Output format (default: md).",
    )
    parser.add_argument(
        "--fail-on-deny",
        action="store_true",
        help="Exit non-zero when the recommendation is DENY (useful as a CI gate).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target = _TARGETS[args.target]()
    assessment = assess(target)

    if args.format == "json":
        print(json.dumps(to_dict(assessment), indent=2))
    else:
        print(render_markdown(assessment))

    if args.fail_on_deny and assessment.recommendation is Recommendation.DENY:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
