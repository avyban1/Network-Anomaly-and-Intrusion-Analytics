"""Feature engineering: rates, ratios, time windows and per-source statistics."""
import pandas as pd

from src import config


def add_features(df: pd.DataFrame, duration_unit: str = "us") -> pd.DataFrame:
    df = df.copy()
    if "total_packets" not in df and {"total_fwd_packets", "total_backward_packets"} <= set(df):
        df["total_packets"] = df["total_fwd_packets"] + df["total_backward_packets"]
    if "total_bytes" not in df and {"total_length_of_fwd_packets", "total_length_of_bwd_packets"} <= set(df):
        df["total_bytes"] = df["total_length_of_fwd_packets"] + df["total_length_of_bwd_packets"]

    scale = 1e-6 if duration_unit == "us" else 1.0
    df["duration_sec"] = (df["flow_duration"] * scale).clip(lower=config.MIN_DURATION_SEC)
    if "total_packets" in df:
        df["packets_per_sec"] = df["total_packets"] / df["duration_sec"]
        if "total_bytes" in df:
            df["bytes_per_packet"] = df["total_bytes"] / df["total_packets"].clip(lower=1)
            df["bytes_per_sec"] = df["total_bytes"] / df["duration_sec"]
    if "timestamp" in df:
        df["minute"] = df["timestamp"].dt.floor("min")
        df["hour"] = df["timestamp"].dt.hour
    if {"source_ip", "minute"} <= set(df):
        grp = df.groupby(["source_ip", "minute"])["destination_port"]
        df["flows_per_min"] = grp.transform("size")
        df["unique_ports_per_min"] = grp.transform("nunique")
    return df
