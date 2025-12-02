"""
Simple CSV loader using pandas.
"""
from typing import List, Dict
import pandas as pd
from .config import DATA_FILE


def load_reports(path: str = None) -> List[Dict]:
    """Load the sample CSV and return a list of records (dicts).

    Expects CSV with columns: id, title, report_text
    """
    csv_path = path or str(DATA_FILE)
    df = pd.read_csv(csv_path)
    # Fill NaNs and make sure report_text exists
    df["report_text"] = df["report_text"].fillna("")
    records = df.to_dict(orient="records")
    return records
