# Antigravity — Network Intrusion Feature Extraction Pipeline

A **pure-Haskell** feature-extraction and stealthy-attack enrichment pipeline built for the **CIC-IoT-2023** intrusion detection dataset. The tool reads pre-extracted flow-level CSV files, computes five novel **stealthy attack scores** per flow, and writes a single enriched CSV ready for downstream machine-learning classifiers.

---

## Table of Contents

- [Overview](#overview)
- [Project Structure](#project-structure)
- [Architecture](#architecture)
- [Module Reference](#module-reference)
  - [Main.hs](#mainhs)
  - [CSVReader.hs](#csvreaderhs)
  - [CSVWriter.hs](#csvwriterhs)
  - [Features/Stealthy.hs](#featuresstealthyhs)
- [Dataset](#dataset)
  - [Supported Attack Categories](#supported-attack-categories)
  - [Input CSV Schema (39 columns)](#input-csv-schema-39-columns)
- [Output CSV Schema (45 columns)](#output-csv-schema-45-columns)
- [Stealthy Feature Engineering](#stealthy-feature-engineering)
  - [1. Beaconing Score](#1-beaconing-score)
  - [2. Low-Rate Score](#2-low-rate-score)
  - [3. DNS Tunnel Score](#3-dns-tunnel-score)
  - [4. Payload Anomaly Score](#4-payload-anomaly-score)
  - [5. Composite Score](#5-composite-score)
- [Prerequisites](#prerequisites)
- [Build & Run](#build--run)
- [Analyzing the Output CSV](#analyzing-the-output-csv)
  - [Using the Python Inspector](#using-the-python-inspector)
  - [Quick Manual Inspection](#quick-manual-inspection)
- [Performance Notes](#performance-notes)
- [License](#license)

---

## Overview

Traditional network intrusion detection systems (NIDS) rely on well-known flow features (packet counts, flag distributions, protocol ratios) that detect volumetric attacks effectively but often **miss stealthy, low-and-slow attack patterns**. This pipeline addresses that gap by:

1. **Parsing** the CIC-IoT-2023 flow-level CSV files (39 base features per flow).
2. **Computing** five stealthy-attack indicator scores per flow (beaconing, low-rate, DNS tunnelling, payload anomaly, and a weighted composite).
3. **Writing** an enriched 45-column CSV (`39 base features + 5 stealthy scores + 1 label`) for each dataset folder.

The entire pipeline is written in **pure Haskell** with **no C-dependent FFI libraries**, making it fully portable across Windows, Linux, and macOS without administrative privileges.

---

## Project Structure

```
feature-extraction-haskell/
├── antigravity.cabal          # Cabal build configuration
├── .gitignore
├── README.md                  # This file
│
├── src/
│   ├── Main.hs                # Entry point — orchestrates the pipeline
│   ├── CSVReader.hs           # ByteString-based CSV parser
│   ├── CSVWriter.hs           # Enriched CSV output writer
│   └── Features/
│       └── Stealthy.hs        # Stealthy-attack feature computation
│
├── datasets/
│   └── CIC-2023/              # Input: raw .pcap.csv files (not tracked in git)
│       ├── BenignTraffic.pcap.csv
│       ├── DDoS-ICMP_Flood.pcap.csv
│       ├── SqlInjection.pcap.csv
│       └── ...                # 300+ files across 34 attack categories
│
├── output/
│   └── output_CIC-2023.csv   # Output: enriched CSV (~11 GB for full dataset)
│
└── tools/
    └── inspect_csv.py         # Python utility for post-hoc CSV analysis
```

---

## Architecture

```
                ┌─────────────────────────────────┐
                │           datasets/             │
                │  CIC-2023/                      │
                │    ├── BenignTraffic.pcap.csv   │
                │    ├── DDoS-SYN_Flood.pcap.csv  │
                │    └── ...                      │
                └────────────┬────────────────────┘
                             │
                        (1) readCSVFile
                        ByteString → [FlowRow]
                             │
                             ▼
                ┌────────────────────────────┐
                │        CSVReader.hs        │
                │  • Reads raw bytes         │
                │  • Splits on commas        │
                │  • Parses 39 doubles       │
                │  • Skips malformed rows    │
                └────────────┬───────────────┘
                             │
                        (2) computeStealthy
                        FlowRow → StealthyScores
                             │
                             ▼
                ┌────────────────────────────┐
                │    Features/Stealthy.hs    │
                │  • Beaconing score         │
                │  • Low-rate score          │
                │  • DNS tunnel score        │
                │  • Payload anomaly score   │
                │  • Composite score         │
                └────────────┬───────────────┘
                             │
                        (3) writeCSVRows
                        (FlowRow, StealthyScores, Label) → CSV line
                             │
                             ▼
                ┌────────────────────────────┐
                │       CSVWriter.hs         │
                │  • Writes header once      │
                │  • Streams rows to file    │
                │  • Buffered I/O (64 KB)    │
                └────────────┬───────────────┘
                             │
                             ▼
                ┌─────────────────────────────────┐
                │         output/                 │
                │   output_CIC-2023.csv           │
                │   (45 columns per row)          │
                └─────────────────────────────────┘
```

---

## Module Reference

### Main.hs

**Role:** Entry point and pipeline orchestrator.

| Function | Signature | Description |
|---|---|---|
| `main` | `IO ()` | Scans the `datasets/` directory for sub-folders. For each sub-folder it calls `processDatasetFolder`. |
| `processDatasetFolder` | `FilePath → FilePath → IO ()` | Discovers all `*.pcap.csv` files inside a dataset folder, opens a single output handle, writes the CSV header, then processes each file sequentially. |
| `normalizeLabel` | `String → String` | Strips trailing digits and hyphens from filenames to produce a clean attack label (e.g. `DDoS-ICMP_Flood26` → `DDoS-ICMP_Flood`). |
| `foldIO` | `a → [b] → (a → b → IO a) → IO a` | Strict left fold in `IO` — ensures accumulated row counts are evaluated eagerly to prevent space leaks. |

**Key design decisions:**
- **Streaming I/O:** Each input file is read, processed, and flushed before the next file begins. This keeps memory usage constant regardless of total dataset size.
- **Block buffering:** The output handle uses 64 KB block buffering (`BlockBuffering (Just 65536)`) for high throughput on spinning and SSD storage.
- **Label normalization:** The label is derived from the filename (minus the `.pcap.csv` extension), with trailing digits stripped so that split files like `DDoS-ICMP_Flood1` through `DDoS-ICMP_Flood26` all receive the same label `DDoS-ICMP_Flood`.

---

### CSVReader.hs

**Role:** High-performance CSV parser using `ByteString` for zero-copy I/O.

| Function | Signature | Description |
|---|---|---|
| `readCSVFile` | `FilePath → IO [FlowRow]` | Reads the entire file as a `ByteString`, splits into lines, skips the header, parses each line into a `FlowRow`, and silently discards malformed rows. |
| `parseFlowRow` | `[String] → Maybe FlowRow` | Expects exactly **39** comma-separated fields. Returns `Nothing` if the field count is wrong. |
| `parseDouble` | `String → Double` | Safe numeric parser — returns `0.0` for unparseable values instead of crashing. |

**Data type:**

```haskell
data FlowRow = FlowRow
    { frHeaderLen, frProtoType, frTTL, frRate          :: Double
    , frFinFlag, frSynFlag, frRstFlag, frPshFlag       :: Double
    , frAckFlag, frEceFlag, frCwrFlag                  :: Double
    , frAckCount, frSynCount, frFinCount, frRstCount   :: Double
    , frHTTP, frHTTPS, frDNS, frTelnet, frSMTP         :: Double
    , frSSH, frIRC                                     :: Double
    , frTCP, frUDP, frDHCP, frARP, frICMP, frIGMP      :: Double
    , frIPv, frLLC                                     :: Double
    , frTotSum, frMin, frMax, frAvg, frStd             :: Double
    , frTotSize, frIAT, frNumber, frVariance           :: Double
    }
```

---

### CSVWriter.hs

**Role:** Writes the enriched CSV output (base features + stealthy scores + label).

| Function | Signature | Description |
|---|---|---|
| `writeCSVHeader` | `Handle → IO ()` | Writes the 45-column header line to an open file handle. |
| `writeCSVRows` | `Handle → [(FlowRow, StealthyScores, String)] → IO ()` | Writes each `(flow, scores, label)` triple as a comma-separated line. |
| `writeEnrichedCSV` | `FilePath → [(FlowRow, StealthyScores, String)] → IO ()` | Convenience function — opens a file, writes header + all rows, and closes. (Used for small one-shot outputs.) |

Labels containing commas are automatically quoted with double-quotes.

---

### Features/Stealthy.hs

**Role:** Computes five stealthy-attack indicator scores from a single `FlowRow`.

```haskell
data StealthyScores = StealthyScores
    { ssBeaconing      :: Double   -- [0.0, 1.0]
    , ssLowRate        :: Double   -- {0.0, 0.5, 1.0}
    , ssDNSTunnel      :: Double   -- {0.0, 0.5, 1.0}
    , ssPayloadAnomaly :: Double   -- [0.0, 1.0]
    , ssComposite      :: Double   -- [0.0, 1.0]
    }
```

All scores are clamped to the range **[0.0, 1.0]**. See [Stealthy Feature Engineering](#stealthy-feature-engineering) for the formulas.

---

## Dataset

This project is designed for the **CIC-IoT-2023** dataset published by the Canadian Institute for Cybersecurity. The dataset consists of flow-level features pre-extracted from pcap captures using CICFlowMeter.

### Supported Attack Categories

The following **34 attack types** (plus benign traffic) are present in the dataset:

| Category | Attack Types |
|---|---|
| **DDoS** | ACK Fragmentation, HTTP Flood, ICMP Flood, ICMP Fragmentation, PSHACK Flood, RSTFINFlood, SYN Flood, SlowLoris, SynonymousIP Flood, TCP Flood, UDP Flood, UDP Fragmentation |
| **DoS** | HTTP Flood, SYN Flood, TCP Flood, UDP Flood |
| **Mirai Botnet** | greeth_flood, greip_flood, udpplain |
| **Reconnaissance** | HostDiscovery, OSScan, PingSweep, PortScan |
| **Web Attacks** | BrowserHijacking, CommandInjection, SqlInjection, XSS, Uploading Attack |
| **Spoofing** | DNS Spoofing, MITM-ArpSpoofing |
| **Brute Force** | DictionaryBruteForce |
| **Malware** | Backdoor Malware |
| **Other** | VulnerabilityScan |
| **Benign** | BenignTraffic |

### Input CSV Schema (39 columns)

Each input `.pcap.csv` file contains a header row followed by data rows. The 39 features per row are:

| # | Column | Description |
|---|---|---|
| 0 | `Header_Length` | IP header length |
| 1 | `Protocol_Type` | Protocol type (numeric) |
| 2 | `Time_To_Live` | TTL value |
| 3 | `Rate` | Packet rate (packets/sec) |
| 4 | `fin_flag_number` | FIN flag count |
| 5 | `syn_flag_number` | SYN flag count |
| 6 | `rst_flag_number` | RST flag count |
| 7 | `psh_flag_number` | PSH flag count |
| 8 | `ack_flag_number` | ACK flag count |
| 9 | `ece_flag_number` | ECE flag count |
| 10 | `cwr_flag_number` | CWR flag count |
| 11 | `ack_count` | ACK packet count |
| 12 | `syn_count` | SYN packet count |
| 13 | `fin_count` | FIN packet count |
| 14 | `rst_count` | RST packet count |
| 15 | `HTTP` | HTTP protocol ratio |
| 16 | `HTTPS` | HTTPS protocol ratio |
| 17 | `DNS` | DNS protocol ratio |
| 18 | `Telnet` | Telnet protocol ratio |
| 19 | `SMTP` | SMTP protocol ratio |
| 20 | `SSH` | SSH protocol ratio |
| 21 | `IRC` | IRC protocol ratio |
| 22 | `TCP` | TCP protocol ratio |
| 23 | `UDP` | UDP protocol ratio |
| 24 | `DHCP` | DHCP protocol ratio |
| 25 | `ARP` | ARP protocol ratio |
| 26 | `ICMP` | ICMP protocol ratio |
| 27 | `IGMP` | IGMP protocol ratio |
| 28 | `IPv` | IP version indicator |
| 29 | `LLC` | LLC protocol ratio |
| 30 | `Tot_sum` | Total byte sum |
| 31 | `Min` | Minimum packet size |
| 32 | `Max` | Maximum packet size |
| 33 | `AVG` | Average packet size |
| 34 | `Std` | Standard deviation of packet sizes |
| 35 | `Tot_size` | Total flow size |
| 36 | `IAT` | Mean inter-arrival time |
| 37 | `Number` | Number of packets in the flow window |
| 38 | `Variance` | Variance of packet sizes |

---

## Output CSV Schema (45 columns)

The output CSV retains all 39 original features and appends 6 new columns:

| # | Column | Source | Description |
|---|---|---|---|
| 0–38 | *(same as input)* | Base features | All 39 original flow-level features |
| 39 | `stealthy_beaconing_score` | Computed | Regularity of inter-arrival times (0–1) |
| 40 | `stealthy_low_rate_score` | Computed | Indicator of slow, persistent flows (0, 0.5, or 1) |
| 41 | `stealthy_dns_tunnel_score` | Computed | DNS tunnelling likelihood (0, 0.5, or 1) |
| 42 | `stealthy_payload_anomaly_score` | Computed | Abnormal payload size variation (0–1) |
| 43 | `stealthy_composite_score` | Computed | Weighted combination of all stealthy scores (0–1) |
| 44 | `label` | Derived | Attack category label derived from filename |

---

## Stealthy Feature Engineering

All scores are **clamped to [0.0, 1.0]** using `clamp x = max 0.0 (min 1.0 x)`.

### 1. Beaconing Score

Detects **C2 beaconing** — malware callbacks with suspiciously regular timing.

```
stdDev   = sqrt(max(0, Variance))
CoV      = stdDev / IAT           (if IAT > 0, else 999.0)
score    = clamp(1.0 − CoV)
```

**Interpretation:** A **low** coefficient of variation (CoV ≈ 0) means near-zero timing jitter → packets arrive at perfectly regular intervals → high beaconing score (≈ 1.0).

### 2. Low-Rate Score

Detects **low-and-slow** attacks that stay under volumetric detection thresholds.

```
score = 1.0   if Rate < 10   AND  Number ≥ 5
        0.5   if Rate < 50   AND  Number ≥ 3
        0.0   otherwise
```

**Interpretation:** Flows with a low packet rate but sustained over multiple packets in a window are flagged as potentially evasive.

### 3. DNS Tunnel Score

Detects **DNS tunnelling** — data exfiltration disguised as DNS queries.

```
score = 1.0   if DNS > 0.3  AND  Variance > 1000  AND  AVG > 200
        0.5   if DNS > 0.1  AND  Variance > 500
        0.0   otherwise
```

**Interpretation:** High DNS protocol ratio combined with large, variable payload sizes suggests covert data being smuggled inside DNS packets.

### 4. Payload Anomaly Score

Detects flows with **abnormally variable packet sizes**, which may indicate data exfiltration or protocol abuse.

```
normalizedStd = Std / AVG         (if AVG > 0, else 0.0)
score         = clamp(normalizedStd / 2.0)
```

**Interpretation:** A high coefficient of variation in payload sizes means packets range from very small to very large, which is atypical for legitimate traffic.

### 5. Composite Score

A **weighted average** of all four scores:

```
composite = 0.3 × beaconing
          + 0.2 × lowRate
          + 0.3 × dnsTunnel
          + 0.2 × payloadAnomaly
```

The weights emphasize beaconing and DNS tunnelling (0.3 each) as these are the most reliable stealthy indicators, while low-rate and payload anomaly contribute 0.2 each.

---

## Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| **GHC** | ≥ 9.6 (tested on 9.10.3) | GHC2021 language extension set is required |
| **Cabal** | ≥ 3.0 | Ships with GHCup |
| **Python** | ≥ 3.8 | Only needed for `inspect_csv.py` analysis tool |
| **pandas** | any recent | `pip install pandas` — only for analysis tool |

**Install GHC + Cabal (recommended):**

```bash
# Using GHCup (works on Windows, Linux, macOS)
curl --proto '=https' --tlsv1.2 -sSf https://get-ghcup.haskell.org | sh
ghcup install ghc 9.10.3
ghcup set ghc 9.10.3
```

---

## Build & Run

### 1. Clone the Repository

```bash
git clone https://github.com/Sridatta-Bharadwaj/feature-extraction-haskell.git
cd feature-extraction-haskell
```

### 2. Place the Dataset

Download the CIC-IoT-2023 dataset CSV files and place them in a sub-folder under `datasets/`:

```
datasets/
└── CIC-2023/
    ├── BenignTraffic.pcap.csv
    ├── DDoS-ICMP_Flood.pcap.csv
    ├── SqlInjection.pcap.csv
    └── ...
```

> **Note:** The `datasets/` and `output/` directories are git-ignored. You need to provide your own copy of the dataset.

### 3. Build the Project

```bash
cabal update
cabal build
```

This compiles with `-O2` optimizations. First build may take a few minutes as dependencies are resolved.

### 4. Run the Pipeline

```bash
cabal run antigravity
```

**Expected console output:**

```
Processing dataset CIC-2023...
  [file] BenignTraffic.pcap.csv -> 546229 rows (label: BenignTraffic)
  [file] DDoS-ICMP_Flood.pcap.csv -> 365217 rows (label: DDoS-ICMP_Flood)
  [file] DDoS-ICMP_Flood1.pcap.csv -> 364252 rows (label: DDoS-ICMP_Flood)
  ...
Processed CIC-2023: XXXXXXX flows -> output/output_CIC-2023.csv
Done.
```

The output file will be written to **`output/output_CIC-2023.csv`**.

> **Processing time:** The full CIC-2023 dataset (300+ files, multi-GB input) takes approximately 15–30 minutes depending on hardware. The output CSV is approximately **11 GB**.

---

## Analyzing the Output CSV

### Using the Python Inspector

A dedicated analysis script is provided at `tools/inspect_csv.py`. It performs 8 comprehensive checks on the output CSV **without** loading the entire file into memory.

#### Install Dependencies

```bash
pip install pandas
```

#### Run the Inspector

```bash
python tools/inspect_csv.py output/output_CIC-2023.csv
```

#### What the Inspector Reports

The script produces 8 sections of analysis:

| Section | Description |
|---|---|
| **[1] Row Count** | Total lines (fast newline count, no pandas). Reports total lines including header and approximate data rows. |
| **[2] Columns & Head** | Column names, column count, and first 5 data rows displayed in a formatted table. |
| **[3] Inferred Dtypes** | Data type of each column as inferred by pandas from the first 5 rows (should be `float64` for all numeric columns, `object` for `label`). |
| **[4] Tail Rows** | Last 5 rows — useful to verify the pipeline ran to completion and the file is not truncated. |
| **[5] Null/NaN Check** | Counts of null or NaN values in the first 10,000 rows per column. Ideally all zeros. |
| **[6] Numeric Stats** | Descriptive statistics (`count`, `mean`, `std`, `min`, `25%`, `50%`, `75%`, `max`) for all numeric columns over the first 10,000 rows. |
| **[7] Label Distribution (sample)** | Value counts of the `label` column from the first 10,000 rows. |
| **[8] Full Label Distribution** | Complete label distribution across the **entire** file using chunked reading (100K rows per chunk). This is the definitive count per attack category. |

#### Example Output

```
======================================================================
FILE: output/output_CIC-2023.csv
SIZE: 11.07 GB
======================================================================

[1] Counting rows (newline count)...
    Total lines (including header): 56,892,479
    Data rows (approx):             56,892,478

[2] Columns and first 5 rows (pandas, low_memory)...
    Column count: 45
    ...

[7] Label distribution (first 10,000 rows)...
    BenignTraffic    10000

[8] Full label distribution across entire file (chunked)...
    DDoS-ICMP_Flood                          10,107,564
    DDoS-SYN_Flood                            8,234,210
    BenignTraffic                             1,652,417
    ...
======================================================================
Inspection complete.
======================================================================
```

### Quick Manual Inspection

If you don't want to use Python, here are some quick command-line checks:

**Check row count (Windows PowerShell):**
```powershell
(Get-Content output\output_CIC-2023.csv | Measure-Object -Line).Lines
```

**Check row count (Linux/macOS):**
```bash
wc -l output/output_CIC-2023.csv
```

**View the header:**
```bash
head -1 output/output_CIC-2023.csv
```

**View first 5 data rows (PowerShell):**
```powershell
Get-Content output\output_CIC-2023.csv -TotalCount 6
```

**View first 5 data rows (Linux/macOS):**
```bash
head -6 output/output_CIC-2023.csv
```

**Check unique labels (requires Python one-liner):**
```bash
python -c "import pandas as pd; print(pd.read_csv('output/output_CIC-2023.csv', usecols=['label'], nrows=100000)['label'].unique())"
```

---

## Performance Notes

| Optimization | Implementation |
|---|---|
| **ByteString I/O** | Input files are read with `Data.ByteString.readFile` for zero-copy reads, avoiding the overhead of Haskell's `String` type during file I/O. |
| **Block Buffering** | Output uses 64 KB block buffering to minimize syscall overhead on large writes. |
| **Streaming Design** | Files are processed one-at-a-time; each file's rows are written and flushed before the next file loads, keeping peak memory proportional to the largest single file rather than the entire dataset. |
| **Strict Evaluation** | `evaluate (length rows)` and `evaluate acc'` force strict evaluation at key points to prevent thunk accumulation and memory leaks. |
| **Compiler Flags** | Built with `-O2` for aggressive GHC optimizations. |
| **No FFI** | Zero C-dependent libraries — the entire pipeline is pure Haskell using only `base`, `bytestring`, `containers`, `directory`, and `filepath`. |

---

## License

This project is developed as a capstone project. See the repository for license details.