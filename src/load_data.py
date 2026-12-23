"""Load raw flow data from CSV (or CSV-like text such as CTU-13 .binetflow)."""
from pathlib import Path

import pandas as pd

from src.logger import logging


def load_csv(path, nrows=None) -> pd.DataFrame:
    """Read a flow file into a DataFrame without altering its contents."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")
    logging.info("Loading %s (nrows=%s)", path, nrows)
    df = pd.read_csv(path, nrows=nrows, low_memory=False)
    logging.info("Loaded %d rows x %d columns", *df.shape)
    return df
