"""End-to-end workflow: load -> profile -> clean -> features -> detect -> evaluate -> charts -> memo.

Demo (synthetic data, no download):   python -m src.pipeline
Real data:                            python -m src.pipeline --input data/raw/YOUR_FILE.xlsx --nrows 100000
"""
import argparse
import json
import sys
import time
from pathlib import Path

from src import config
from src.clean import clean
from src.detect import detect, host_summary
from src.evaluate import evaluate, to_text
from src.exception import CustomException
from src.features import add_features
from src.load_data import load_csv
from src.logger import logging
from src.profile import build_data_dictionary, dictionary_to_markdown
from src.report import MARKER, build_memo
from src.synthetic import make_raw_synthetic
from src.visualize import make_charts

THRESHOLD_NAMES = ["SCAN_PORTS_PER_MIN", "BURST_FLOWS_PER_MIN", "RARE_PORT_SHARE", "IQR_K", "MIN_RULES_FOR_ALERT"]


def run(input_path=None, nrows=None, synthetic_rows=20000, seed=7, quiet=False) -> dict:
    t0 = time.time()
    say = (lambda *a: None) if quiet else print
    synthetic = input_path is None
    for d in (config.DATA_RAW, config.DATA_PROCESSED, config.DOCS, config.REPORTS, config.FIGURES):
        d.mkdir(parents=True, exist_ok=True)

    # 1. Load
    if synthetic:
        input_path = config.DATA_RAW / "synthetic_raw.csv"
        make_raw_synthetic(synthetic_rows, seed).to_csv(input_path, index=False)
        say(f"[1/7] No --input given: generated SYNTHETIC demo data -> {input_path.name}")
    raw = load_csv(input_path, nrows)
    say(f"[1/7] Loaded {len(raw):,} rows x {raw.shape[1]} columns")

    # 2-3. Clean (profiling happens on the cleaned data below)
    df, rep = clean(raw)
    say(f"[2/7] Cleaned: {rep['rows_in']:,} -> {rep['rows_out']:,} rows "
        f"({rep['duplicates_removed']:,} duplicates, {rep['rows_dropped_missing_key_fields']:,} unusable rows removed)")

    # 4. Features + detection
    df = add_features(df, rep["duration_unit"])
    df = detect(df)
    say(f"[3/7] Features and detection: {int(df['is_suspicious'].sum()):,} flows flagged")

    # 5. Profile / data dictionary
    dd = build_data_dictionary(df)
    dd.to_csv(config.DOCS / "data_dictionary.csv", index=False)
    (config.DOCS / "data_dictionary.md").write_text(dictionary_to_markdown(dd), encoding="utf-8")
    say("[4/7] Data dictionary written to docs/")

    # 6. Evaluate + outputs
    metrics = evaluate(df)
    hosts = host_summary(df)
    out = df.drop(columns=["minute"], errors="ignore")
    out.to_csv(config.DATA_PROCESSED / "clean_flows.csv", index=False)
    out[out["is_suspicious"]].sort_values("rules_triggered", ascending=False).head(100) \
        .to_csv(config.REPORTS / "top_alerts.csv", index=False)
    if len(hosts):
        hosts.to_csv(config.REPORTS / "top_hosts.csv")
    (config.REPORTS / "evaluation.txt").write_text(to_text(metrics), encoding="utf-8")
    say("[5/7] Cleaned export, alert table and evaluation written")

    # 7. Charts + memo + summary
    charts = make_charts(rep, df)
    say(f"[6/7] {len(charts)} charts saved to reports/figures/")
    summary = {
        "source": "SYNTHETIC demo data (generated)" if synthetic else Path(input_path).name,
        "synthetic": synthetic,
        "cleaning": rep,
        "evaluation": metrics,
        "thresholds": {k: getattr(config, k) for k in THRESHOLD_NAMES},
        "flows": int(len(df)), "flagged": int(df["is_suspicious"].sum()),
        "top_hosts": hosts.head(10).reset_index().to_dict("records") if len(hosts) else [],
        "top_ports": [{"port": int(p), "flows": int(c), "flagged": int(df[(df.destination_port == p) & df.is_suspicious].shape[0])}
                      for p, c in df["destination_port"].value_counts().head(8).items()],
        "rules_fired": {c: int(df[c].sum()) for c in df.columns
                        if c in ("outlier_packets_per_sec", "outlier_bytes_per_packet", "outlier_total_bytes",
                                 "rare_port", "port_scan", "burst")},
        "runtime_seconds": round(time.time() - t0, 1),
    }
    memo_path = config.REPORTS / "insight_memo.md"
    if memo_path.exists() and MARKER not in memo_path.read_text(encoding="utf-8"):
        memo_path = config.REPORTS / "insight_memo.auto.md"   # never overwrite a hand-edited memo
    memo_path.write_text(build_memo(summary, df, hosts), encoding="utf-8")
    (config.REPORTS / "run_summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    say(f"[7/7] Memo written to reports/{memo_path.name} ({summary['runtime_seconds']}s)")
    logging.info("Pipeline finished: %s", summary["source"])
    return summary


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", help="path to a flow CSV/.binetflow/.xlsx (omit for synthetic demo data)")
    ap.add_argument("--nrows", type=int, default=100000, help="max rows to load (default 100000)")
    ap.add_argument("--synthetic-rows", type=int, default=20000, help="rows of demo data when no --input")
    ap.add_argument("--seed", type=int, default=7, help="random seed for demo data")
    args = ap.parse_args(argv)
    try:
        run(args.input, args.nrows, args.synthetic_rows, args.seed)
    except Exception as e:  # noqa: BLE001
        logging.info("Pipeline failed")
        raise CustomException(e, sys)


if __name__ == "__main__":
    main()
