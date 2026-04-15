"""
inspect_csv.py — Inspect a large CSV file without loading it fully into memory.
Usage: python inspect_csv.py <path_to_csv>
"""

import sys
import os
import pandas as pd

def inspect_csv(filepath):
    print("=" * 70)
    print(f"FILE: {filepath}")
    print(f"SIZE: {os.path.getsize(filepath) / (1024**3):.2f} GB")
    print("=" * 70)

    # --- Row count (fast, no pandas needed) ---
    print("\n[1] Counting rows (newline count)...")
    with open(filepath, "rb") as f:
        row_count = sum(1 for _ in f)
    print(f"    Total lines (including header): {row_count:,}")
    print(f"    Data rows (approx):             {row_count - 1:,}")

    # --- Header + first 5 rows ---
    print("\n[2] Columns and first 5 rows (pandas, low_memory)...")
    df_head = pd.read_csv(filepath, nrows=5)
    print(f"    Column count: {len(df_head.columns)}")
    print(f"\n    Columns:\n    {list(df_head.columns)}\n")
    print("    First 5 rows:")
    print(df_head.to_string(index=False))

    # --- Dtypes ---
    print("\n[3] Inferred dtypes (from first 5 rows):")
    for col, dtype in df_head.dtypes.items():
        print(f"    {col:<40} {dtype}")

    # --- Last 5 rows ---
    print("\n[4] Last 5 rows (to check if output was cut off)...")
    df_tail = pd.read_csv(filepath, skiprows=range(1, max(1, row_count - 5)))
    print(df_tail.to_string(index=False))

    # --- Null check on a sample (first 10k rows) ---
    print("\n[5] Null/NaN counts in first 10,000 rows...")
    df_sample = pd.read_csv(filepath, nrows=10000)
    null_counts = df_sample.isnull().sum()
    null_cols = null_counts[null_counts > 0]
    if null_cols.empty:
        print("    No nulls found in first 10,000 rows.")
    else:
        print("    Columns with nulls:")
        for col, cnt in null_cols.items():
            print(f"    {col:<40} {cnt} nulls")

    # --- Basic stats on numeric columns (sample) ---
    print("\n[6] Numeric column stats (first 10,000 rows)...")
    num_df = df_sample.select_dtypes(include="number")
    if num_df.empty:
        print("    No numeric columns detected in sample.")
    else:
        print(num_df.describe().to_string())

    # --- Label column check (looks for 'label' column) ---
    print("\n[7] Label distribution (first 10,000 rows)...")
    label_col = next(
        (c for c in df_sample.columns if "label" in c.lower()), None
    )
    if label_col:
        print(f"    Found label column: '{label_col}'")
        print(df_sample[label_col].value_counts().to_string())
    else:
        print("    No column with 'label' in its name found.")

    # --- Chunk-based full label distribution (optional, slow) ---
    print("\n[8] Full label distribution across entire file (chunked, may take a while)...")
    if label_col:
        from collections import Counter
        counts = Counter()
        chunk_size = 100_000
        for chunk in pd.read_csv(filepath, usecols=[label_col], chunksize=chunk_size):
            counts.update(chunk[label_col].value_counts().to_dict())
        print(f"    Label distribution (full file):")
        for label, cnt in sorted(counts.items(), key=lambda x: -x[1]):
            print(f"    {str(label):<40} {cnt:>12,}")
    else:
        print("    Skipped — no label column found.")

    print("\n" + "=" * 70)
    print("Inspection complete.")
    print("=" * 70)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python inspect_csv.py <path_to_your_csv>")
        print("Example: python inspect_csv.py C:\\Users\\you\\output.csv")
        sys.exit(1)
    inspect_csv(sys.argv[1])