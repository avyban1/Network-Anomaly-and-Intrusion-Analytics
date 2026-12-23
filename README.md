# Network Anomaly and Intrusion Analytics

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Status](https://img.shields.io/badge/status-prototype%20(in%20progress)-orange)
![Use](https://img.shields.io/badge/use-authorized%20data%20only-green)

A reproducible workflow for security operations (SecOps) teams to inspect network data: see what it contains, find missing or unusual values, and understand its limits.

The project follows the **P2-091 "Data Profiler"** brief. It profiles schemas, missing values, outliers, trends and segments, and records data limitations without training a predictive model. Statistical checks and readable rules flag traffic for an analyst to review.

![Project brief](preview.webp)

> **Prototype notice:** this is a learning and analysis project, not an IDS/SIEM replacement and not a production monitoring system. See [Prototype vs. production](#prototype-vs-production).

---

## Table of contents

1. [What it does](#what-it-does)
2. [How suspicious activity is identified](#how-suspicious-activity-is-identified)
3. [Project flow](#project-flow)
4. [Tech stack](#tech-stack)
5. [Datasets](#datasets)
6. [Project structure](#project-structure)
7. [Getting started](#getting-started)
8. [Usage](#usage)
9. [Demo results](#demo-results-synthetic-data-not-real-traffic) and [Deliverables](#deliverables-and-status)
10. [Evaluation](#evaluation)
11. [Limitations](#limitations)
12. [Responsible and ethical use](#responsible-and-ethical-use)
13. [Prototype vs. production](#prototype-vs-production)
14. [Roadmap](#roadmap)
15. [Citations and acknowledgements](#citations-and-acknowledgements)
16. [License and author](#license-and-author)

---

## What it does

| Feature | Description |
|---|---|
| Schema profiling | Lists columns, data types, ranges and unique counts, and builds a data dictionary |
| Missing-value analysis | Shows what is missing, how much, and where |
| Reproducible cleaning | Removes duplicates, fixes types and invalid values, and produces the same cleaned output on every run |
| Feature engineering | Packets per second, bytes per packet, time features, per-host statistics |
| Outlier detection | Flags extreme values (for example, huge byte counts) using IQR / z-score rules |
| Rule-based flags | Port-scan, traffic-burst and rare-port rules |
| Trends and segments | Traffic over time, by protocol or port, by host, and by label where labels exist |
| Charts and insight memo | 5 charts and a short summary of findings and limitations |

## How suspicious activity is identified

Detection works in three layers, from simple to specific:

1. **Data-quality signals:** duplicates, impossible values (such as negative durations), missing timestamps.
2. **Statistical outliers:** a flow is flagged when a feature such as bytes, packets or duration is far from typical.
   - IQR rule: a value beyond `Q3 + k × IQR` (computed on a log scale) is an outlier.
   - Z-score: `|z| > 3` marks a value as unusually far from the mean.
3. **Behavioral rules:**
   - **Port scan:** one source IP contacts many distinct destination ports within a short window.
   - **Traffic burst / possible DoS:** unusually many flows or packets per second from one source.
   - **Rare port or protocol:** a destination port seen in only a tiny share of flows.
   - **Off-hours activity:** heavy traffic at unusual times.

Each flow gets a simple score (the number of rules it triggers). Flows that trigger several rules are listed as **leads for human review**, not as proven attacks.

## Project flow

```mermaid
flowchart TD
    A[Raw network data<br/>flows, logs, alerts, asset list] --> B[Data loading<br/>read CSVs, check schema]
    B --> C[Profiling<br/>types, missingness, duplicates]
    C --> D[Cleaning and preprocessing<br/>fix types, handle missing, dedupe]
    D --> E[Feature engineering<br/>rates, ratios, time windows, per-host stats]
    E --> F{Detection layer}
    F --> G[Statistical outliers<br/>z-score and IQR]
    F --> H[Behavior rules<br/>port scan, burst, rare port]
    G --> I[Anomaly flags and scores]
    H --> I
    I --> J[Evaluation<br/>compare with labels, review false positives]
    J --> K[Visualization<br/>5 charts]
    J --> L[Alert table<br/>top suspicious flows and hosts]
    K --> M[Insight memo and dashboard]
    L --> M
    M --> N[Human analyst review<br/>final decision]
```

## Tech stack

| Purpose | Tool |
|---|---|
| Language | Python 3.10+ |
| Data handling | Pandas, NumPy |
| Charts | Matplotlib, Seaborn |
| Optional extension | scikit-learn (for example, an Isolation Forest comparison) |
| Notebook | Jupyter |
| Packaging, logging, tests | `setuptools`, Python `logging`, custom exception class, pytest, GitHub Actions |
| Version control | Git and GitHub |

## Datasets

No full research dataset is included. The repository has small sample files for the demo; download a licensed research dataset into `data/raw/` and record its source, license and download date in `docs/data_lineage.md`.

| Dataset | What it is | Link |
|---|---|---|
| **CTU-13** (recommended) | Real botnet traffic mixed with normal and background traffic, captured at CTU University; flows are manually labeled. CC-BY license. | <https://stratosphereips.org/datasets-ctu13> |
| CIC-IDS2017 | Lab-generated benign and attack flows (port scans, DoS, brute force, web attacks) | <https://www.unb.ca/cic/datasets/ids-2017.html> |
| UNSW-NB15 | Hybrid of real normal activity and synthetic attacks, nine attack families | <https://research.unsw.edu.au/projects/unsw-nb15-dataset> |

Notes:

- Always check each dataset's license and cite the papers it asks for.
- These are research captures from lab or university networks, not live company traffic. Real-world traffic will differ.
- Public labels are imperfect. Treat them as a sanity check, not ground truth.
- Work on a **sample** first (for example, 100,000 rows).

## Project structure

```
Network-Anomaly-and-Intrusion-Analytics/
├── README.md
├── LICENSE
├── .gitignore
├── requirements.txt          # runtime dependencies
├── requirements-dev.txt      # + pytest and Jupyter
├── setup.py
├── preview.webp              # project brief
├── .github/workflows/ci.yml  # runs the tests on every push
├── data/
│   ├── raw/                  # your downloads (git-ignored)
│   ├── processed/            # cleaned export (git-ignored)
│   └── sample/               # tiny raw and cleaned samples you can commit
├── notebooks/
│   └── 01_network_anomaly_analysis.ipynb
├── src/
│   ├── config.py             # paths, thresholds, column aliases
│   ├── logger.py             # timestamped logs under logs/runtime/
│   ├── exception.py          # CustomException with file name and line number
│   ├── load_data.py          # read CSV / .xlsx / .binetflow
│   ├── clean.py              # reproducible cleaning + cleaning report
│   ├── profile.py            # data dictionary and missingness
│   ├── features.py           # rates, ratios, time windows, per-source stats
│   ├── detect.py             # IQR outliers + port-scan / burst / rare-port rules
│   ├── evaluate.py           # precision, recall, false-positive rate
│   ├── visualize.py          # the 5 charts
│   ├── report.py             # generates the insight memo
│   ├── synthetic.py          # messy demo data (NOT real traffic)
│   └── pipeline.py           # command-line entry point
├── tests/                    # pytest unit and end-to-end tests
├── docs/
│   ├── data_dictionary.md / .csv
│   └── data_lineage.md
├── reports/
│   ├── figures/              # 5 PNG charts
│   ├── insight_memo.md
│   ├── top_alerts.csv, top_hosts.csv, evaluation.txt, run_summary.json
└── website/
    ├── index.html            # interactive workflow and results page
    └── server.py             # local server that runs the Python pipeline
```

## Getting started

### Prerequisites

- Python 3.10 or newer
- Git

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/avyban1/Network-Anomaly-and-Intrusion-Analytics.git
cd Network-Anomaly-and-Intrusion-Analytics

# 2. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate          # Windows (PowerShell): .venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt    # add requirements-dev.txt for tests and Jupyter
```

> The virtual environment folder is **not** part of the repository (it is in `.gitignore`). Create your own with the steps above.

### Run the tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

### Add a real dataset (optional)

1. Download a dataset from the [Datasets](#datasets) section.
2. Place the file in `data/raw/`.
3. Fill in `docs/data_lineage.md` (source, license, download date).

## Usage

### Quick demo (no download)

```bash
python -m src.pipeline
```

This creates **synthetic** raw data with deliberate quality issues, a port scan and a traffic burst, then runs the full workflow.

### On a real dataset

```bash
python -m src.pipeline --input data/raw/YOUR_FILE.csv --nrows 100000
```

The loader accepts CSV, Excel `.xlsx`, and CTU-13 (`.binetflow`) files, and recognizes CTU-13 and CIC-IDS2017-style column names automatically (see `COLUMN_ALIASES` in `src/config.py`). Options: `--nrows`, `--synthetic-rows`, `--seed`.

### Notebook

```bash
pip install -r requirements-dev.txt
jupyter lab notebooks/01_network_anomaly_analysis.ipynb
```

### Interactive website

The website explains each pipeline stage and can run the included 600-row Excel sample through the Python workflow. Install the dependencies from `requirements.txt`, then start its local server from the project root:

```bash
python website/server.py
```

Open <http://127.0.0.1:8000/website/> to preview or download the uncleaned workbook. Select **Data Cleaning · Clean this file** to process that Excel file. The page then shows raw and cleaned rows, the cleaning report, rule thresholds, evaluation metrics, host and port tables, data dictionary and charts generated by the run. Stop the server with `Ctrl+C`.

The interactive page needs the Python server because a static GitHub Pages site cannot run the project's Python pipeline. The site remains useful for reading the workflow when the server is not running.

### Outputs

| Output | Location |
|---|---|
| Data dictionary | `docs/data_dictionary.md` and `.csv` |
| Cleaned export | `data/processed/clean_flows.csv` (git-ignored; samples in `data/sample/`) |
| Top alerts and hosts | `reports/top_alerts.csv`, `reports/top_hosts.csv` |
| Evaluation summary | `reports/evaluation.txt` |
| Run summary (all counts) | `reports/run_summary.json` |
| 5 charts | `reports/figures/` |
| Insight memo (generated from each run) | `reports/insight_memo.md` |
| Run logs | `logs/runtime/` |

The pipeline writes the memo from each run. To keep your own edits, remove the `AUTO-GENERATED` line at the top; later runs will write to `reports/insight_memo.auto.md` instead.

### Logging and error handling

```python
import sys
from src.logger import logging
from src.exception import CustomException

try:
    ...  # your code
except Exception as e:
    logging.info("Something went wrong")
    raise CustomException(e, sys)
```

## Demo results (synthetic data, not real traffic)

Running `python -m src.pipeline` on the generated demo data (20,000 raw rows, seed 7):

| Measure | Value |
|---|---|
| Raw rows to clean rows | 19,996 to 18,386 |
| Duplicates removed | 764 |
| Flows flagged | 3,099 |
| Precision / recall | 0.9955 / 0.999 |
| False-positive rate | 0.0009 |

These numbers look near-perfect **because the attacks were injected to be obvious**. They show that the workflow runs end to end and that the rules do what they claim. They say nothing about real-world accuracy. Re-run on a real dataset before drawing any conclusion.

## Deliverables and status

Based on the P2-091 brief.

- [x] Logging and custom exception handling
- [x] Packaging, dependency files and CI
- [x] Data loading and schema profiling
- [x] Data dictionary (auto-generated; refine the descriptions in `src/profile.py`)
- [x] Reproducible cleaning and **cleaned export**
- [x] Feature engineering
- [x] Outlier and rule-based detection
- [x] Evaluation (precision, recall, false-positive rate when labels exist)
- [x] **5 charts**
- [x] **One notebook** that runs top to bottom
- [x] **Insight memo** (generated with caveats and a risk review)
- [x] Unit and end-to-end tests
- [ ] **Run on a real dataset** (for example CTU-13), tune thresholds, and finalize the memo by hand
- [ ] Advanced extension: second dataset or time period, compared side by side

> Tested on synthetic data and on a small CTU-13-format sample in the unit tests. It has not yet been run on full real captures, so expect to adjust thresholds and column handling.

## Evaluation

The project is judged against the brief's success metrics:

| Metric | How it is checked |
|---|---|
| Completeness | Percentage of missing values before and after cleaning |
| Duplicate / error reduction | Row counts before and after cleaning, with reasons for removals |
| Freshness | Capture dates of the dataset, stated in the data lineage note |
| Reproducibility | A clean clone plus the documented steps gives the same outputs |
| Insight validity | If labels exist: precision, recall and false-positive rate; otherwise manual review of a sample of flags |

## Limitations

- Rules and thresholds are simple and hand-tuned. They will miss attacks that look like normal traffic.
- Public datasets are old or lab-generated, and their labels can be wrong.
- Background traffic in some datasets is unlabeled and may contain malicious flows, which affects false-positive numbers.
- Flags are leads for review, not proof of an attack.
- Attackers can deliberately mimic normal behavior (**adversarial evasion**), so these rules can be bypassed.

## Responsible and ethical use

- Use this project **only on data you own, have explicit permission to analyze, or that is published for research**.
- Do not use it to monitor people's network traffic without authorization. Network data can expose personal information.
- Record permission, data lineage and known failure modes. Have an analyst review every flag.
- This repository is **defensive**: it analyzes and flags. It contains no attack tools or exploit code.
- Never commit real logs, packet captures, IP inventories, credentials or API keys.

## Prototype vs. production

| Aspect | This prototype | Production-ready system |
|---|---|---|
| Data | Static public dataset | Continuous live feeds (flow collectors, SIEM) |
| Processing | Notebook and batch scripts | Automated pipelines and streaming |
| Detection | Rules and statistics | Tuned, tested models plus threat intelligence |
| Testing | Manual checks | Unit tests, monitoring, drift detection |
| Alerts | Table in a report | Ticketing, paging, on-call workflow |
| Security | Local files | Access control, encryption, audit logs |
| Compliance | Public data only | Privacy review, retention policy, legal sign-off |

## Roadmap

- [ ] Run on a real dataset and finalize `reports/insight_memo.md`
- [ ] **Advanced extension:** add a second dataset or time period and compare results across two populations
- [ ] Optional: compare the rules with an Isolation Forest (scikit-learn is already in `requirements.txt`)
- [ ] Optional: small Streamlit dashboard
- [ ] Publish `website/index.html` with GitHub Pages

## Citations and acknowledgements

If you use the datasets above, cite their original papers and follow their license terms:

- **CTU-13:** García, S., Grill, M., Stiborek, J., Zunino, A. "An empirical comparison of botnet detection methods." *Computers & Security*, 2014. Dataset by the Stratosphere Laboratory, CTU in Prague.
- **CIC-IDS2017:** Canadian Institute for Cybersecurity, University of New Brunswick.
- **UNSW-NB15:** UNSW Canberra Cyber.

Project brief: **P2-091, Data Profiler: Network Anomaly and Intrusion Analytics** (Mini, Network Security, Foundation).

## License and author

License: [MIT](LICENSE)

Author: Avipsha Banerjee ([@avyban1](https://github.com/avyban1))
