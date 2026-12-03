import csv
from datetime import datetime

FIELDS = ["ip", "verdict", "malicious", "suspicious", "harmless",
          "country", "owner", "processes", "ports", "source"]


def save_report(rows):
    """Rows (list of dict) ko timestamp wali CSV file me save karta hai"""
    filename = datetime.now().strftime("report_%Y%m%d_%H%M%S.csv")

    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in FIELDS})

    return filename