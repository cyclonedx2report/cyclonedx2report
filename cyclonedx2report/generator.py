from __future__ import annotations

import base64
import gzip
import json
from importlib import resources
from pathlib import Path
from typing import Any


PACKAGE_DIR = Path(__file__).resolve().parent
ROOT_DIR = PACKAGE_DIR.parent
ICON_PATH = ROOT_DIR / "cyclonedx2report.ico"


def _read_asset_text(filename: str) -> str:
    """Read an asset from installed package data, with a local fallback for dev use."""
    try:
        return resources.files("cyclonedx2report").joinpath(filename).read_text(encoding="utf-8")
    except Exception:
        fallback_path = ROOT_DIR / filename
        if not fallback_path.exists():
            raise FileNotFoundError(f"Asset not found: {filename}")
        return fallback_path.read_text(encoding="utf-8")


def compress_to_pako_payload(sbom_json_text: str) -> str:
    """Compress SBOM JSON text using gzip and base64url encode it for #pako links."""
    compressed = gzip.compress(sbom_json_text.encode("utf-8"))
    return base64.urlsafe_b64encode(compressed).decode("ascii").rstrip("=")


def _build_bootstrap_script(payload: str, title: str | None, template: str) -> str:
    title_json = json.dumps(title) if title else "null"
    template_json = json.dumps(template or "main")
    payload_json = json.dumps(payload)

    return (
        "<script>\n"
        f"window.__CDX_EMBEDDED_PAKO_PAYLOAD = {payload_json};\n"
        f"window.__CDX_EMBEDDED_TITLE = {title_json};\n"
        f"window.__CDX_EMBEDDED_TEMPLATE = {template_json};\n"
        "if (!window.location.hash) {\n"
        "  window.location.hash = '#pako:' + window.__CDX_EMBEDDED_PAKO_PAYLOAD;\n"
        "}\n"
        "if (!window.location.search) {\n"
        "  const q = new URLSearchParams();\n"
        "  if (window.__CDX_EMBEDDED_TEMPLATE) q.set('template', window.__CDX_EMBEDDED_TEMPLATE);\n"
        "  if (window.__CDX_EMBEDDED_TITLE) q.set('title', window.__CDX_EMBEDDED_TITLE);\n"
        "  const query = q.toString();\n"
        "  const newUrl = window.location.pathname + (query ? ('?' + query) : '') + window.location.hash;\n"
        "  window.history.replaceState(null, '', newUrl);\n"
        "}\n"
        "</script>"
    )


def build_embedded_report_html(sbom: dict[str, Any], title: str | None = None, template: str = "main") -> str:
    """Build a report.html file with embedded SBOM payload for offline/CLI use."""
    template_html = _read_asset_text("report.html")

    if "<script src=\"report-core.js\"></script>" not in template_html:
        raise ValueError("report.html template must reference report-core.js")

    sbom_text = json.dumps(sbom, separators=(",", ":"), ensure_ascii=False)
    payload = compress_to_pako_payload(sbom_text)

    bootstrap = _build_bootstrap_script(payload=payload, title=title, template=template)

    return template_html.replace(
        '<script src="report-core.js"></script>',
        bootstrap + "\n  <script src=\"report-core.js\"></script>",
    )


def export_report(
    input_path: str | Path,
    output_path: str | Path,
    title: str | None = None,
    template: str = "main",
) -> Path:
    """Export a standalone report HTML and required JS asset."""
    in_path = Path(input_path)
    out_path = Path(output_path)

    if not in_path.exists():
        raise FileNotFoundError(f"Input SBOM not found: {in_path}")

    sbom = json.loads(in_path.read_text(encoding="utf-8"))
    report_html = build_embedded_report_html(sbom=sbom, title=title, template=template)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(report_html, encoding="utf-8")

    # Copy runtime JS next to output HTML so generated file works from disk.
    (out_path.parent / "report-core.js").write_text(_read_asset_text("report-core.js"), encoding="utf-8")

    if ICON_PATH.exists():
        (out_path.parent / ICON_PATH.name).write_bytes(ICON_PATH.read_bytes())

    return out_path
