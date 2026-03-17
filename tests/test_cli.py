from cyclonedx2report import cli
from pathlib import Path


def test_parser_uses_light_template_by_default() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(["input.json"])

    assert args.template == "light"


def test_main_passes_light_template_when_not_specified(monkeypatch) -> None:
    captured = {}

    def fake_export_report(input_path, output_path, title, template):
        captured["input_path"] = input_path
        captured["output_path"] = output_path
        captured["title"] = title
        captured["template"] = template

        class DummyPath:
            parent = Path(".")

            def __str__(self):
                return "report.generated.html"

        return DummyPath()

    monkeypatch.setattr(cli, "export_report", fake_export_report)

    exit_code = cli.main(["input.json"])

    assert exit_code == 0
    assert captured["template"] == "light"
    assert captured["input_path"] == "input.json"
    assert captured["output_path"] == "report.generated.html"


def test_main_returns_error_code_when_export_fails(monkeypatch, capsys) -> None:
    def fake_export_report(**_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "export_report", fake_export_report)

    exit_code = cli.main(["input.json"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Error: boom" in captured.err
