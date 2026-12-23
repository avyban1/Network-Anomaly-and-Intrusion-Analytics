import numpy as np
import pandas as pd

from src.clean import clean, detect_profile, label_group, normalize_columns


def raw_frame():
    return pd.DataFrame({
        " Source IP": [" 10.0.0.1 ", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"],
        " Destination Port": ["80", "80", "?", "99999", "443"],
        " Timestamp": ["2026-03-10 10:00:00", "2026-03-10 10:00:00", "10 Mar 2026 10:01", "", "2026-03-10 10:02:00"],
        " Flow Duration": [1000, 1000, 500, 700, -5],
        " Total Fwd Packets": [3, 3, 2, 2, 2],
        " Label": ["BENIGN", "BENIGN", "DoS", "BENIGN", "BENIGN"],
    })


def test_normalize_columns():
    cols = normalize_columns(raw_frame()).columns.tolist()
    assert cols[:2] == ["source_ip", "destination_port"]


def test_clean_fixes_documented_problems():
    df, rep = clean(raw_frame())
    assert rep["invalid_ports"] == 1                 # 99999
    assert rep["non_numeric_values_set_missing"] == 1  # "?"
    assert rep["negative_durations"] == 1
    assert rep["duplicates_removed"] == 1            # first two rows are the same flow
    assert rep["rows_out"] == len(df) == 1
    assert df["destination_port"].dtype == "int64"
    assert df["source_ip"].iloc[0] == "10.0.0.1"     # whitespace trimmed


def test_label_group():
    assert label_group("BENIGN") == "benign"
    assert label_group("flow=From-Normal-V42-UDP-DNS") == "benign"
    assert label_group("flow=Background-UDP-Established") == "background"
    assert label_group("flow=From-Botnet-V42-TCP-HTTP") == "malicious"
    assert label_group(np.nan) == "unknown"


def test_detect_profile():
    assert detect_profile(["srcaddr", "dstaddr", "starttime", "dur"]) == "ctu13"
    assert detect_profile(["flow_duration", "label"]) == "cic"


def test_ctu13_style_file_maps_to_standard_columns():
    ctu = pd.DataFrame({
        "StartTime": ["2011/08/10 09:46:53.047277", "2011/08/10 09:46:54.000000"],
        "Dur": [1.026539, 0.0], "Proto": ["tcp", "udp"], "SrcAddr": ["147.32.84.165", "147.32.84.165"],
        "Sport": ["1234", "5678"], "Dir": ["->", "->"], "DstAddr": ["77.75.73.32", "8.8.8.8"],
        "Dport": ["80", "53"], "TotPkts": [4, 1], "TotBytes": [276, 80],
        "Label": ["flow=From-Botnet-V42-TCP-HTTP", "flow=Background-UDP"],
    })
    df, rep = clean(ctu)
    assert rep["profile"] == "ctu13" and rep["duration_unit"] == "s"
    assert {"source_ip", "destination_port", "flow_duration", "total_packets", "total_bytes"} <= set(df.columns)
    assert df["label_group"].tolist() == ["malicious", "background"]
    assert df["timestamp"].notna().all()
