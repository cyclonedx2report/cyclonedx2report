from __future__ import annotations

import base64
import gzip
import json
from pathlib import Path

import pytest

from cyclonedx2report import generator


def test_compress_to_pako_payload_round_trip() -> None:
    raw = '{"bomFormat":"CycloneDX","specVersion":"1.5"}'

    payload = generator.compress_to_pako_payload(raw)
    padded = payload + "=" * ((4 - len(payload) % 4) % 4)
    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    restored = gzip.decompress(decoded).decode("utf-8")

    assert restored == raw


def test_build_embedded_report_html_injects_bootstrap(monkeypatch: pytest.MonkeyPatch) -> None:
    template = "<html><body><script src=\"report-core.js\"></script></body></html>"
    monkeypatch.setattr(generator, "_read_asset_text", lambda filename: template)

    html = generator.build_embedded_report_html(
        sbom={"bomFormat": "CycloneDX", "specVersion": "1.5"},
        title="My Report",
        template="light",
    )

    assert "window.__CDX_EMBEDDED_PAKO_PAYLOAD" in html
    assert "window.__CDX_EMBEDDED_TITLE" in html
    assert "window.__CDX_EMBEDDED_TEMPLATE" in html
    assert html.count('<script src="report-core.js"></script>') == 1


def test_build_embedded_report_html_requires_core_script(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(generator, "_read_asset_text", lambda filename: "<html></html>")

    with pytest.raises(ValueError, match="must reference report-core.js"):
        generator.build_embedded_report_html(sbom={"bomFormat": "CycloneDX"})


def test_export_report_writes_html_and_runtime_js(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    input_path = tmp_path / "sbom.json"
    output_path = tmp_path / "out" / "report.html"
    input_path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}), encoding="utf-8")

    def fake_read_asset_text(filename: str) -> str:
        if filename == "report.html":
            return "<html><body><script src=\"report-core.js\"></script></body></html>"
        if filename == "report-core.js":
            return "console.log('runtime');"
        raise FileNotFoundError(filename)

    monkeypatch.setattr(generator, "_read_asset_text", fake_read_asset_text)
    monkeypatch.setattr(generator, "ICON_PATH", tmp_path / "missing.ico")

    result = generator.export_report(input_path=input_path, output_path=output_path, template="light")

    assert result == output_path
    assert output_path.exists()
    assert (output_path.parent / "report-core.js").read_text(encoding="utf-8") == "console.log('runtime');"
    assert "window.__CDX_EMBEDDED_TEMPLATE" in output_path.read_text(encoding="utf-8")


def test_export_report_missing_input_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="Input SBOM not found"):
        generator.export_report(tmp_path / "missing.json", tmp_path / "report.html")


def test_read_asset_text_uses_fallback_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fallback = tmp_path / "report-core.js"
    fallback.write_text("fallback js", encoding="utf-8")

    class FailingTraversable:
        def joinpath(self, _filename: str):
            raise RuntimeError("no package data")

    monkeypatch.setattr(generator.resources, "files", lambda _pkg: FailingTraversable())
    monkeypatch.setattr(generator, "ROOT_DIR", tmp_path)

    assert generator._read_asset_text("report-core.js") == "fallback js"


def test_read_asset_text_raises_when_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class FailingTraversable:
        def joinpath(self, _filename: str):
            raise RuntimeError("no package data")

    monkeypatch.setattr(generator.resources, "files", lambda _pkg: FailingTraversable())
    monkeypatch.setattr(generator, "ROOT_DIR", tmp_path)

    with pytest.raises(FileNotFoundError, match="Asset not found"):
        generator._read_asset_text("does-not-exist.txt")
