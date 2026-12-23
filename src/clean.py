"""Reproducible cleaning: every decision is counted and returned in a report."""
import numpy as np
import pandas as pd
from pandas.api.types import is_numeric_dtype

from src import config
from src.logger import logging


def normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = (df.columns.astype(str).str.strip().str.lower()
                  .str.replace(r"[^a-z0-9]+", "_", regex=True).str.strip("_"))
    return df


def detect_profile(columns) -> str:
    """Guess the dataset family from (normalized) column names."""
    cols = set(columns)
    if {"srcaddr", "dstaddr", "starttime"} <= cols:
        return "ctu13"
    if "flow_duration" in cols or "total_fwd_packets" in cols:
        return "cic"
    return "generic"


def label_group(label) -> str:
    """Map a raw label to benign / malicious / background / unknown."""
    if label is None or pd.isna(label):
        return "unknown"
    s = str(label).strip().lower()
    if "background" in s:
        return "background"
    if "normal" in s or s in {"benign", "0"}:
        return "benign"
    return "malicious"


def clean(df_raw: pd.DataFrame):
    """Return (clean_df, report). Nothing is changed silently: see the report."""
    rep = {"rows_in": int(len(df_raw))}
    df = normalize_columns(df_raw)
    rep["profile"] = detect_profile(df.columns)
    rep["duration_unit"] = "s" if rep["profile"] == "ctu13" else "us"
    df = df.rename(columns={k: v for k, v in config.COLUMN_ALIASES.items() if k in df.columns})
    rep["missing_pct_before"] = (df.isna().mean() * 100).round(2).to_dict()

    # 1. whitespace and empty strings
    for c in df.columns:
        if not is_numeric_dtype(df[c]):
            s = df[c].astype("string").str.strip()
            df[c] = s.mask(s == "")

    # 2. numbers stored as text -> numeric (unparseable becomes missing)
    coerced = 0
    for c in config.NUMERIC_COLUMNS:
        if c in df:
            before = int(df[c].notna().sum())
            df[c] = pd.to_numeric(df[c], errors="coerce")
            coerced += before - int(df[c].notna().sum())
    rep["non_numeric_values_set_missing"] = coerced

    # 3. infinite values -> missing
    num = df.select_dtypes("number").columns
    rep["infinite_values_set_missing"] = int(np.isinf(df[num]).sum().sum())
    df[num] = df[num].replace([np.inf, -np.inf], np.nan)

    # 4. impossible values
    lo, hi = config.VALID_PORT_RANGE
    bad_port = df["destination_port"].notna() & ~df["destination_port"].between(lo, hi)
    rep["invalid_ports"] = int(bad_port.sum())
    df.loc[bad_port, "destination_port"] = np.nan
    neg = df["flow_duration"].notna() & (df["flow_duration"] < 0) if "flow_duration" in df else pd.Series(False, index=df.index)
    rep["negative_durations"] = int(neg.sum())
    if "flow_duration" in df:
        df.loc[neg, "flow_duration"] = np.nan
    if "total_fwd_packets" in df:
        rep["zero_fwd_packet_flows_kept"] = int((df["total_fwd_packets"] == 0).sum())

    # 5. rows without the key fields cannot be analyzed
    keys = [c for c in ("destination_port", "flow_duration") if c in df]
    n0 = len(df)
    df = df.dropna(subset=keys)
    rep["rows_dropped_missing_key_fields"] = int(n0 - len(df))
    df["destination_port"] = df["destination_port"].astype("int64")

    # 6. exact duplicates
    n0 = len(df)
    df = df.drop_duplicates()
    rep["duplicates_removed"] = int(n0 - len(df))

    # 7. timestamps (mixed formats allowed)
    if "timestamp" in df:
        before = int(df["timestamp"].notna().sum())
        df["timestamp"] = pd.to_datetime(df["timestamp"].astype("string"), errors="coerce",
                                         format="mixed", dayfirst=config.TIMESTAMP_DAYFIRST)
        rep["unparseable_timestamps"] = before - int(df["timestamp"].notna().sum())

    # 8. labels
    if "label" in df:
        df["label_clean"] = df["label"].astype("string").str.strip().str.lower()
        df["label_group"] = df["label"].map(label_group)

    df = df.reset_index(drop=True)
    rep["rows_out"] = int(len(df))
    rep["missing_pct_after"] = (df.isna().mean() * 100).round(2).to_dict()
    logging.info("Cleaning: %d -> %d rows (profile=%s)", rep["rows_in"], rep["rows_out"], rep["profile"])
    return df, rep
