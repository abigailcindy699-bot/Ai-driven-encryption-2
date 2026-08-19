"""
Encryption Log Manager
Handles storage and retrieval of encryption activity logs using a CSV file.
"""

import os
import csv
import datetime
import pandas as pd

LOG_PATH = os.path.join(os.path.dirname(__file__), "..", "logs", "encryption_log.csv")

COLUMNS = [
    "log_id", "timestamp", "data_type", "sensitivity_score",
    "threat_level", "failed_attempts", "encryption_type",
    "key_length_bits", "security_score", "gdpr_compliant",
    "hipaa_compliant", "status"
]


def _ensure_log_file():
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    if not os.path.exists(LOG_PATH):
        with open(LOG_PATH, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=COLUMNS)
            writer.writeheader()


def append_log(entry: dict):
    """Append a new encryption log entry."""
    _ensure_log_file()
    existing = load_logs()
    log_id = len(existing) + 1

    row = {
        "log_id": log_id,
        "timestamp": entry.get("timestamp", datetime.datetime.now().isoformat()),
        "data_type": entry.get("data_type", ""),
        "sensitivity_score": entry.get("sensitivity_score", 0),
        "threat_level": entry.get("threat_level", ""),
        "failed_attempts": entry.get("failed_attempts", 0),
        "encryption_type": entry.get("encryption_type", ""),
        "key_length_bits": entry.get("key_length_bits", 0),
        "security_score": entry.get("security_score", 0),
        "gdpr_compliant": entry.get("gdpr_compliant", False),
        "hipaa_compliant": entry.get("hipaa_compliant", False),
        "status": entry.get("status", "success"),
    }

    with open(LOG_PATH, 'a', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writerow(row)
    return log_id


def load_logs() -> pd.DataFrame:
    """Load all encryption logs as a DataFrame."""
    _ensure_log_file()
    try:
        df = pd.read_csv(LOG_PATH)
        return df
    except Exception:
        return pd.DataFrame(columns=COLUMNS)


def clear_logs():
    """Clear all logs."""
    _ensure_log_file()
    with open(LOG_PATH, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()


def get_summary_stats(df: pd.DataFrame) -> dict:
    """Get summary statistics from the log."""
    if df.empty:
        return {}
    return {
        "total_encryptions": len(df),
        "aes_128_count": (df['encryption_type'] == 'AES-128').sum(),
        "aes_192_count": (df['encryption_type'] == 'AES-192').sum(),
        "aes_256_count": (df['encryption_type'] == 'AES-256').sum(),
        "gdpr_compliant_pct": round(df['gdpr_compliant'].astype(bool).mean() * 100, 1),
        "hipaa_compliant_pct": round(df['hipaa_compliant'].astype(bool).mean() * 100, 1),
        "avg_security_score": round(df['security_score'].mean(), 1),
    }
