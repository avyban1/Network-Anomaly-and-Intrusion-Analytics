"""The five charts required by the project brief."""
import matplotlib

matplotlib.use("Agg")  # write files; no window needed
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from src import config
from src.logger import logging

BLUE, RED, GREY = "#2563eb", "#dc2626", "#94a3b8"
plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.alpha": 0.25, "figure.dpi": 110,
                     "axes.titleweight": "bold", "axes.titlesize": 12})


def _save(fig, name, out_dir):
    fig.tight_layout()
    path = out_dir / name
    fig.savefig(path, dpi=140)
    plt.close(fig)
    return path


def make_charts(report: dict, df: pd.DataFrame, out_dir=config.FIGURES) -> list:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []

    # 1. Missing values before vs after cleaning
    before = pd.Series(report["missing_pct_before"])
    after = pd.Series(report["missing_pct_after"]).reindex(before.index).fillna(0)
    top = before.sort_values(ascending=False).head(10)
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    y = np.arange(len(top))
    ax.barh(y - 0.2, top.values, 0.4, label="raw", color=GREY)
    ax.barh(y + 0.2, after[top.index].values, 0.4, label="cleaned", color=BLUE)
    ax.set_yticks(y, top.index)
    ax.invert_yaxis()
    ax.set(title="1. Missing values by column, before and after cleaning", xlabel="% of rows missing")
    ax.legend()
    paths.append(_save(fig, "1_missing_values.png", out_dir))

    # 2. Traffic over time with flagged flows
    if "minute" in df and df["minute"].notna().any():
        total = df.groupby("minute").size()
        flagged = df[df["is_suspicious"]].groupby("minute").size().reindex(total.index, fill_value=0)
        fig, ax = plt.subplots(figsize=(8, 4))
        ax.plot(total.index, total.values, color=BLUE, lw=1, label="all flows")
        ax.plot(flagged.index, flagged.values, color=RED, lw=1.2, label="flagged flows")
        ax.set(title="2. Flows per minute over time", xlabel="time", ylabel="flows per minute")
        ax.legend()
        fig.autofmt_xdate()
        paths.append(_save(fig, "2_traffic_over_time.png", out_dir))
    else:
        logging.info("Chart 2 skipped: no usable timestamps")

    # 3. Top destination ports
    top_ports = df["destination_port"].value_counts().head(10).index
    sub = df[df["destination_port"].isin(top_ports)]
    ct = (sub.groupby(["destination_port", "is_suspicious"]).size().unstack(fill_value=0)
          .reindex(top_ports))
    ct = ct.reindex(columns=[False, True], fill_value=0)
    fig, ax = plt.subplots(figsize=(7.5, 4))
    x = np.arange(len(ct))
    ax.bar(x, ct[False], color=BLUE, label="not flagged")
    ax.bar(x, ct[True], bottom=ct[False], color=RED, label="flagged")
    ax.set_xticks(x, ct.index.astype(str))
    ax.set(title="3. Top 10 destination ports", xlabel="destination port", ylabel="flows")
    ax.legend()
    paths.append(_save(fig, "3_top_ports.png", out_dir))

    # 4. Packet-rate distribution
    if "packets_per_sec" in df:
        vals = np.log10(df["packets_per_sec"].clip(lower=1e-3).dropna())
        flag = df.loc[vals.index, "is_suspicious"]
        fig, ax = plt.subplots(figsize=(7.5, 4))
        bins = np.linspace(vals.min(), vals.max(), 60)
        ax.hist(vals[~flag], bins=bins, color=BLUE, alpha=0.75, label="not flagged")
        ax.hist(vals[flag], bins=bins, color=RED, alpha=0.85, label="flagged")
        ax.set_yscale("log")
        ax.set(title="4. Packet rate per flow (log scale), flagged vs not",
               xlabel="log10(packets per second)", ylabel="flows (log scale)")
        ax.legend()
        paths.append(_save(fig, "4_packet_rate_distribution.png", out_dir))

    # 5. Flagged flows by source host (or by label)
    fig, ax = plt.subplots(figsize=(7.5, 4))
    if "source_ip" in df and df["is_suspicious"].any():
        s = df[df["is_suspicious"]]["source_ip"].value_counts().head(10)
        s.plot.bar(ax=ax, color=RED)
        ax.set(title="5. Flagged flows by source host (top 10)", xlabel="source IP", ylabel="flagged flows")
        ax.tick_params(axis="x", rotation=45)
    elif "label_clean" in df:
        s = df[df["is_suspicious"]]["label_clean"].value_counts().head(10)
        s.plot.bar(ax=ax, color=RED)
        ax.set(title="5. Flagged flows by label", xlabel="label", ylabel="flagged flows")
    else:
        ax.text(0.5, 0.5, "No flagged flows", ha="center")
    paths.append(_save(fig, "5_flagged_by_source.png", out_dir))
    logging.info("Saved %d charts to %s", len(paths), out_dir)
    return paths
