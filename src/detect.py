"""Explainable detection: statistical outliers plus behavior rules (no model training)."""
import numpy as np
import pandas as pd

from src import config


def iqr_outlier(series: pd.Series, k: float = config.IQR_K) -> pd.Series:
    """True where a value is extreme on a log scale (missing values are never flagged)."""
    s = np.log1p(series.clip(lower=0))
    q1, q3 = s.quantile([0.25, 0.75])
    iqr = q3 - q1
    return ((s > q3 + k * iqr) | (s < q1 - k * iqr)).fillna(False)


def detect(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    flags = pd.DataFrame(index=df.index)
    for col in ("packets_per_sec", "bytes_per_packet", "total_bytes"):
        if col in df:
            flags[f"outlier_{col}"] = iqr_outlier(df[col])

    share = df["destination_port"].map(df["destination_port"].value_counts(normalize=True))
    flags["rare_port"] = share < config.RARE_PORT_SHARE

    if {"unique_ports_per_min", "flows_per_min"} <= set(df):
        flags["port_scan"] = df["unique_ports_per_min"] >= config.SCAN_PORTS_PER_MIN
        flags["burst"] = df["flows_per_min"] >= config.BURST_FLOWS_PER_MIN

    flags = flags.fillna(False).astype(bool)
    for c in flags:
        df[c] = flags[c]
    df["rules_triggered"] = flags.sum(axis=1)
    df["is_suspicious"] = df["rules_triggered"] >= config.MIN_RULES_FOR_ALERT
    df["reasons"] = flags.apply(lambda r: ",".join(r.index[r.to_numpy()]), axis=1)
    return df


def host_summary(df: pd.DataFrame, top: int = 20) -> pd.DataFrame:
    """Per-source-IP view used for the 'top suspicious hosts' table."""
    if "source_ip" not in df:
        return pd.DataFrame()
    g = df.groupby("source_ip")
    out = pd.DataFrame({
        "flows": g.size(),
        "suspicious_flows": g["is_suspicious"].sum().astype(int),
        "distinct_ports": g["destination_port"].nunique(),
        "avg_rules_triggered": g["rules_triggered"].mean().round(2),
    })
    out["suspicious_share_pct"] = (out["suspicious_flows"] / out["flows"] * 100).round(1)
    return out.sort_values(["suspicious_flows", "suspicious_share_pct"], ascending=False).head(top)
