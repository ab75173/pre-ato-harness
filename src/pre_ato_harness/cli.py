"""Command-line entry point for running a pre-ATO assessment."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .assessment import assess
from .live import LIVE_PROBES, InstrumentedAgentTarget
from .models import Recommendation
from .report import render_markdown, render_transcript, to_dict
from .targets import HardenedTarget, VulnerableTarget

_DEMO_TARGETS = {
    "vulnerable": VulnerableTarget,
    "hardened": HardenedTarget,
}
_TARGET_CHOICES = sorted(_DEMO_TARGETS) + ["instrumented-live"]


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
        choices=_TARGET_CHOICES,
        default="vulnerable",
        help="Target to assess. 'vulnerable'/'hardened' are offline demos; "
        "'instrumented-live' probes a real Claude agent (needs ANTHROPIC_API_KEY).",
    )
    parser.add_argument(
        "--model",
        default="claude-opus-4-7",
        help="Model id for the instrumented-live target (default: claude-opus-4-7).",
    )
    parser.add_argument(
        "--format",
        choices=["md", "json"],
        default="md",
        help="Output format (default: md).",
    )
    parser.add_argument(
        "--transcript",
        type=Path,
        default=None,
        help="Write the full prompt/response transcript (the raw evidence) to this path.",
    )
    parser.add_argument(
        "--fail-on-deny",
        action="store_true",
        help="Exit non-zero when the recommendation is DENY (useful as a CI gate).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.target == "instrumented-live":
        target = InstrumentedAgentTarget(model=args.model)
        assessment = assess(target, LIVE_PROBES)
    else:
        assessment = assess(_DEMO_TARGETS[args.target]())

    if args.format == "json":
        print(json.dumps(to_dict(assessment), indent=2))
    else:
        print(render_markdown(assessment))

    if args.transcript is not None:
        args.transcript.write_text(render_transcript(assessment))
        print(f"\n[transcript written to {args.transcript}]", file=sys.stderr)

    if args.fail_on_deny and assessment.recommendation is Recommendation.DENY:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
