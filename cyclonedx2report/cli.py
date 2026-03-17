from __future__ import annotations

import argparse
import sys

from .generator import export_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyclonedx2report",
        description="Export a CycloneDX JSON SBOM into report.html using the shared browser renderer.",
    )
    parser.add_argument("input", help="Path to CycloneDX JSON file")
    parser.add_argument(
        "-o",
        "--output",
        default="report.generated.html",
        help="Output HTML path (default: report.generated.html)",
    )
    parser.add_argument(
        "--title",
        default=None,
        help="Optional report title",
    )
    parser.add_argument(
        "--template",
        default="light",
        choices=["main", "light"],
        help="Report template (main or light, default: light)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        output = export_report(
            input_path=args.input,
            output_path=args.output,
            title=args.title,
            template=args.template,
        )
    except Exception as exc:  # pragma: no cover
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Report generated: {output}")
    print(f"Runtime asset: {output.parent / 'report-core.js'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
