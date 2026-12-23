import json

from src import config
from src.pipeline import run


def test_end_to_end_synthetic(tmp_path, monkeypatch):
    # redirect every output folder into a temp dir so the repo stays untouched
    monkeypatch.setattr(config, "DATA_RAW", tmp_path / "raw")
    monkeypatch.setattr(config, "DATA_PROCESSED", tmp_path / "processed")
    monkeypatch.setattr(config, "DOCS", tmp_path / "docs")
    monkeypatch.setattr(config, "REPORTS", tmp_path / "reports")
    monkeypatch.setattr(config, "FIGURES", tmp_path / "reports" / "figures")
    import src.pipeline as pl
    monkeypatch.setattr(pl, "make_charts", lambda rep, df: [])

    summary = run(synthetic_rows=4000, quiet=True)
    assert summary["synthetic"] and summary["flagged"] > 0
    assert (tmp_path / "processed" / "clean_flows.csv").exists()
    assert (tmp_path / "docs" / "data_dictionary.md").exists()
    assert (tmp_path / "reports" / "insight_memo.md").exists()
    data = json.loads((tmp_path / "reports" / "run_summary.json").read_text())
    assert data["cleaning"]["rows_out"] <= data["cleaning"]["rows_in"]
