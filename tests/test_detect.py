import pandas as pd

from src.clean import clean
from src.detect import detect, host_summary, iqr_outlier
from src.evaluate import evaluate
from src.features import add_features
from src.synthetic import make_raw_synthetic


def run_small():
    df, rep = clean(make_raw_synthetic(6000, seed=3))
    return detect(add_features(df, rep["duration_unit"]))


def test_iqr_outlier_flags_extreme_only():
    s = pd.Series([10, 11, 12, 10, 9, 11, 10_000_000], dtype=float)
    flags = iqr_outlier(s)
    assert flags.iloc[-1] and not flags.iloc[:-1].any()


def test_missing_values_are_never_flagged():
    assert not iqr_outlier(pd.Series([1.0, 2.0, 3.0, None])).iloc[-1]


def test_attacks_are_found_and_benign_is_quiet():
    df = run_small()
    m = evaluate(df)
    assert m["has_labels"]
    assert m["recall"] > 0.9
    assert m["false_positive_rate"] < 0.01


def test_port_scan_and_burst_rules_fire():
    df = run_small()
    assert df.loc[df.label_clean == "portscan", "port_scan"].mean() > 0.9
    assert df.loc[df.label_clean == "dos", "burst"].mean() > 0.9


def test_host_summary_ranks_attackers_first():
    hosts = host_summary(run_small(), top=5)
    assert hosts.index[0].startswith(("10.66.6.", "10.77.7."))
