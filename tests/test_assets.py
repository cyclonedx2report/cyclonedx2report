from __future__ import annotations

from cyclonedx2report import generator


def _normalize_text(text: str) -> str:
    # Ignore BOM and newline style differences in sync checks.
    return text.lstrip("\ufeff").replace("\r\n", "\n")


def test_packaged_report_html_contains_required_runtime_hooks() -> None:
    html = generator._read_asset_text("report.html")

    assert '<script src="report-core.js"></script>' in html
    assert 'id="appRoot"' in html
    assert "echarts.min.js" in html
    assert "pako.min.js" in html


def test_packaged_report_core_contains_expected_entrypoints() -> None:
    js = generator._read_asset_text("report-core.js")

    assert "function getPakoPayloadFromHash" in js
    assert "async function main()" in js
    assert "function renderError" in js
    assert "document.getElementById('appRoot')" in js


def test_packaged_assets_match_root_assets() -> None:
    package_html = _normalize_text(generator._read_asset_text("report.html"))
    package_js = _normalize_text(generator._read_asset_text("report-core.js"))

    root_html_path = generator.ROOT_DIR / "report.html"
    root_js_path = generator.ROOT_DIR / "report-core.js"

    assert root_html_path.exists(), "Root report.html should exist in repository"
    assert root_js_path.exists(), "Root report-core.js should exist in repository"

    root_html = _normalize_text(root_html_path.read_text(encoding="utf-8"))
    root_js = _normalize_text(root_js_path.read_text(encoding="utf-8"))

    assert package_html == root_html
    assert package_js == root_js
