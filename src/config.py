"""Central settings: paths, detection thresholds and column aliases.

Change thresholds here (and document every change in reports/insight_memo.md).
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_RAW = ROOT / "data" / "raw"
DATA_PROCESSED = ROOT / "data" / "processed"
DATA_SAMPLE = ROOT / "data" / "sample"
DOCS = ROOT / "docs"
REPORTS = ROOT / "reports"
FIGURES = REPORTS / "figures"

# ---- Detection thresholds ---------------------------------------------------
SCAN_PORTS_PER_MIN = 100     # distinct destination ports from one source in a minute
BURST_FLOWS_PER_MIN = 300    # flows from one source in a minute
RARE_PORT_SHARE = 0.001      # a port seen in < 0.1% of flows counts as "rare"
IQR_K = 1.5                  # textbook IQR fence on a log scale; raise it for fewer outlier flags
MIN_RULES_FOR_ALERT = 2      # a flow needs >= 2 triggered rules to be flagged
MIN_DURATION_SEC = 1e-3      # floor used when computing rates (avoids divide-by-zero)

# ---- Cleaning ---------------------------------------------------------------
VALID_PORT_RANGE = (0, 65535)
TIMESTAMP_DAYFIRST = False   # slash dates such as 10/03/2026 are read as month/day/year

NUMERIC_COLUMNS = [
    "destination_port", "source_port", "flow_duration",
    "total_fwd_packets", "total_backward_packets",
    "total_length_of_fwd_packets", "total_length_of_bwd_packets",
    "total_packets", "total_bytes", "src_bytes",
]

# Normalized raw column name -> standard name used by the pipeline.
COLUMN_ALIASES = {
    # CTU-13 (.binetflow)
    "srcaddr": "source_ip", "dstaddr": "destination_ip",
    "sport": "source_port", "dport": "destination_port",
    "starttime": "timestamp", "dur": "flow_duration",
    "totpkts": "total_packets", "totbytes": "total_bytes", "srcbytes": "src_bytes",
    # CIC-IDS2017 variants
    "src_ip": "source_ip", "dst_ip": "destination_ip", "dst_port": "destination_port",
    "total_length_of_fwd_packet": "total_length_of_fwd_packets",
    "total_length_of_bwd_packet": "total_length_of_bwd_packets",
}
