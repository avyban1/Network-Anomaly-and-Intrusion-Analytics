"""Synthetic RAW (deliberately messy) flow data for demos and tests.

This is NOT real traffic. It exists so the workflow can be run and tested
without downloading a dataset. It contains an injected port scan and traffic
burst plus realistic data-quality problems for the cleaning step to find.
"""
import numpy as np
import pandas as pd

COLS = [" Source IP", " Destination Port", " Timestamp", " Flow Duration",
        " Total Fwd Packets", " Total Backward Packets",
        " Total Length of Fwd Packets", " Total Length of Bwd Packets", " Label"]


def make_raw_synthetic(n_rows: int = 20000, seed: int = 7) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    n_scan = max(int(n_rows * 0.065), 50)
    n_burst = max(int(n_rows * 0.097), 50)
    n_dupes = int(n_rows * 0.04)
    n = max(n_rows - n_dupes - n_scan - n_burst, 100)
    start = pd.Timestamp("2026-03-10 08:00:00")
    ips = [f"192.168.10.{i}" for i in range(2, 120)]
    C = COLS
    df = pd.DataFrame({
        C[0]: rng.choice(ips, n),
        C[1]: rng.choice([80, 443, 53, 22, 25, 3389, 8080, 445], n,
                         p=[.28, .34, .15, .06, .04, .04, .05, .04]),
        C[2]: start + pd.to_timedelta(rng.integers(0, 12 * 3600, n), unit="s"),
        C[3]: rng.lognormal(12, 1.6, n).round(0),                  # microseconds
        C[4]: rng.poisson(9, n) + 1, C[5]: rng.poisson(7, n) + 1,
        C[6]: rng.lognormal(6, 1.1, n).round(0), C[7]: rng.lognormal(7, 1.1, n).round(0),
        C[8]: "BENIGN"})

    n_scanners = max(1, min(8, n_scan // 150))
    per = n_scan // n_scanners
    scans = []
    for k in range(n_scanners):
        t = start + pd.Timedelta(hours=1 + k) + pd.Timedelta(minutes=int(rng.integers(0, 50)))
        scans.append(pd.DataFrame({
            C[0]: f"10.66.6.{k + 1}", C[1]: (np.arange(per) % 60000) + 1 + k * 600,
            C[2]: t + pd.to_timedelta(rng.integers(0, 55, per), unit="s"),   # stays inside one minute
            C[3]: rng.integers(40, 400, per).astype(float), C[4]: 1, C[5]: 1,
            C[6]: 40.0, C[7]: 0.0, C[8]: "PortScan"}))
    n_bursters = max(1, min(5, n_burst // 350))
    perb = n_burst // n_bursters
    bursts = []
    for k in range(n_bursters):
        t = start + pd.Timedelta(hours=2 + 2 * k) + pd.Timedelta(minutes=int(rng.integers(0, 50)))
        bursts.append(pd.DataFrame({
            C[0]: f"10.77.7.{k + 1}", C[1]: 80,
            C[2]: t + pd.to_timedelta(rng.integers(0, 55, perb), unit="s"),
            C[3]: rng.integers(100, 1500, perb).astype(float),
            C[4]: rng.integers(300, 900, perb), C[5]: 1,
            C[6]: rng.integers(50000, 110000, perb).astype(float), C[7]: 0.0, C[8]: "DoS"}))
    df = pd.concat([df] + scans + bursts, ignore_index=True)
    df = df.sample(frac=1, random_state=1).reset_index(drop=True)

    # ---- make it messy ----
    ts = df[C[2]].dt.strftime("%Y-%m-%d %H:%M:%S").astype(object)
    alt = df.sample(frac=0.08, random_state=2).index                 # second date format
    ts.loc[alt] = pd.to_datetime(df.loc[alt, C[2]]).dt.strftime("%d %b %Y %H:%M")
    df[C[2]] = ts
    for c in (C[0], C[1], C[3], C[6], C[8]):
        df[c] = df[c].astype(object)
    m = len(df)

    def pick(frac, seed_, where=None):
        pool = df if where is None else df[where]
        return pool.sample(n=max(int(m * frac), 1), random_state=seed_).index

    df.loc[pick(.010, 3), C[3]] = np.inf
    df.loc[pick(.008, 4), C[3]] = -1
    df.loc[pick(.013, 5), C[3]] = np.nan
    df.loc[pick(.020, 6), C[6]] = "N/A"
    df.loc[pick(.015, 7), C[6]] = np.nan
    df.loc[pick(.007, 8), C[1]] = "?"
    df.loc[pick(.005, 9), C[1]] = 99999
    df.loc[pick(.012, 10), C[0]] = np.nan
    df.loc[pick(.004, 11), C[0]] = " 192.168.10.5 "
    df.loc[pick(.010, 12), C[2]] = ""
    df.loc[pick(.025, 13, df[C[8]] == "BENIGN"), C[8]] = "benign"
    df.loc[pick(.010, 14, df[C[8]] == "BENIGN"), C[8]] = "Benign "
    df.loc[pick(.007, 15, df[C[8]] == "PortScan"), C[8]] = "portscan"
    df.loc[pick(.003, 16), C[4]] = 0
    df = pd.concat([df, df.sample(n_dupes, random_state=17)], ignore_index=True)
    return df.sample(frac=1, random_state=18).reset_index(drop=True)
