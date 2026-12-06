"""CLI integration tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_grafanadrift.cli import main
from baysoz_grafanadrift.version import ATTRIBUTION, __version__


def _write_findings_assets(root: Path) -> Path:
    assets = root / "assets"
    assets.mkdir(parents=True)
    (assets / "datasources.json").write_text(
        json.dumps([{"uid": "prom", "name": "Prom", "type": "prometheus"}]),
        encoding="utf-8",
    )
    (assets / "dashboard.json").write_text(
        json.dumps(
            {
                "uid": "dash",
                "title": "Overview",
                "panels": [
                    {
                        "id": 1,
                        "title": "Q",
                        "datasource": {"type": "prometheus", "uid": "gone"},
                        "targets": [{"expr": "up{job=\"$missing\"}"}],
                    }
                ],
                "templating": {"list": [{"name": "job"}]},
            }
        ),
        encoding="utf-8",
    )
    return assets


def _write_clean_assets(root: Path) -> Path:
    assets = root / "clean"
    assets.mkdir(parents=True)
    (assets / "dashboard.json").write_text(
        json.dumps({"uid": "dash", "title": "Clean", "panels": []}),
        encoding="utf-8",
    )
    return assets


def test_version_prints_attribution(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert __version__ in out
    assert ATTRIBUTION in out


def test_help_prints_attribution(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert ATTRIBUTION in out
    assert "Offline Grafana" in out


def test_list_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    assert "GDR000" in out
    assert "GDR020" in out
    assert ATTRIBUTION in out


def test_text_run_with_findings(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assets = _write_findings_assets(tmp_path)
    code = main([str(assets), "--fail-on", "error"])
    out = capsys.readouterr().out
    assert code == 1
    assert "FAIL" in out
    assert "GDR001" in out
    assert ATTRIBUTION in out


def test_clean_run_exits_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assets = _write_clean_assets(tmp_path)
    code = main([str(assets)])
    out = capsys.readouterr().out
    assert code == 0
    assert "PASS" in out


def test_fail_on_never(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assets = _write_findings_assets(tmp_path)
    code = main([str(assets), "--fail-on", "never"])
    assert code == 0
    assert "FAIL" in capsys.readouterr().out


def test_json_and_sarif_formats(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assets = _write_findings_assets(tmp_path)
    main([str(assets), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "baysoz-grafanadrift"
    assert payload["summary"]["total"] >= 2

    main([str(assets), "--format", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "baysoz-grafanadrift"


def test_output_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assets = _write_findings_assets(tmp_path)
    target = tmp_path / "report.json"
    code = main([str(assets), "--format", "json", "--output", str(target)])
    assert code == 1
    assert capsys.readouterr().out == ""
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["summary"]["total"] >= 2


def test_rule_filter(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assets = _write_findings_assets(tmp_path)
    code = main([str(assets), "--rule", "GDR006", "--format", "json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert {f["rule"] for f in payload["findings"]} == {"GDR006"}


def test_missing_path(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["definitely-not-here"])
    assert code == 2
    assert "does not exist" in capsys.readouterr().err


def test_invalid_json_reports_gdr000(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    code = main([str(broken)])
    out = capsys.readouterr().out
    assert code == 1
    assert "GDR000" in out


def test_output_write_failure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assets = _write_clean_assets(tmp_path)
    bad_target = tmp_path / "missing-dir" / "report.txt"
    code = main([str(assets), "--output", str(bad_target)])
    assert code == 2
    assert "cannot write report" in capsys.readouterr().err
