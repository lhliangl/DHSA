# DHSA: Detecting Access Control Vulnerabilities in Web Applications via Joint HTTP and SQL Analysis

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Unit Tests](https://img.shields.io/badge/Tests-142%20passing-brightgreen.svg)](#quick-start-offline-verification)

**DHSA** is a dynamic black-box framework for detecting **Broken Access Control (BAC)** vulnerabilities—including both **Vertical Privilege Escalation (VPEV)** and **Horizontal Privilege Escalation (HPEV)**—in web applications by jointly analyzing **HTTP traffic** and **backend MySQL wire-protocol execution outcomes**.

Unlike prior dynamic approaches that rely solely on HTML response similarity, fragile feedback pages, or static SQL pattern matching, DHSA combines deterministic form-filling crawling with structural URL deduplication, attributes SQL statements to their originating HTTP requests, infers role-based (`RBP`) and user-based (`UBP`) sensitive resources, and validates replayed attacks through **Dual Runtime Validation** (committed database row changes for writes; response-witness matching of non-self protected query values for reads).

---

## Method Overview

<p align="center">
  <img src="docs/figures/overview.png" alt="Overview of the DHSA Framework" width="100%">
</p>

DHSA operates in three stages without modifying target application source code:

1. **Execution Trace Collection**: An authenticated web scanner equipped with deterministic automated form filling and exact-hash structural URL deduplication crawls the target application for each configured role/user. Transparent HTTP (`env/proxies/http_proxy.py`) and MySQL wire-protocol (`env/proxies/mysql_proxy.py`) proxies record requests, responses, SQL statements, transaction boundaries (`COMMIT`/`ROLLBACK`), affected/changed row counts, and sampled query result rows, which are attributed per request (`dhsa/matcher.py`).
2. **Sensitive Resource Inference & Targeted Attack Vector Generation**: Using attributed traces (`dhsa/resource_inference.py`), DHSA infers role-exclusive database-backed pages (**RBP**) across roles and parameter-to-column ownership bindings (**UBP**) across users within the same role, then synthesizes targeted VPEV and HPEV attack vectors (`dhsa/live.py`).
3. **Dual Runtime Validation**: Before each replay, DHSA restores the clean database snapshot, re-authenticates the test user in an isolated session (refreshing session-bound CSRF tokens when configured), and validates replayed outcomes jointly across HTTP and MySQL (`dhsa/oracle.py`):

<p align="center">
  <img src="docs/figures/detect.png" alt="Dual Runtime Validation Workflow" width="95%">
</p>

- **Write Validation (`INSERT` / `UPDATE` / `DELETE`)**: Confirms a vulnerability only when the transaction commits (autocommit or `COMMIT`), modifies at least one row (`affected_rows >= 1`, and `changed_rows >= 1` for `UPDATE`), and targets a protected record not owned by the test user.
- **Read Validation (`SELECT`)**: Excludes denied responses (`HTTP 401/403` or explicit access-denied pages) and confirms a vulnerability only when at least one protected field value retrieved from a non-self database row (excluding public values, attacker-owned values, and echoed request inputs) appears in the replayed HTTP response body.

---

## Key Evaluation Results

All stored results in this repository correspond to the full uncapped live evaluation across **13 open-source PHP/Java web applications** (8 classic + 5 modern, **55** independently verified BAC vulnerabilities: 46 VPEV and 9 HPEV) and the **60-scenario CorpPortal** stress-test benchmark.

### 1. End-to-End Detection & Paradigm Comparison on Identical Traces (RQ1)

| Method | Classic (8 Apps, 40 Vulns) TP / FP / FN | Modern (5 Apps, 15 Vulns) TP / FP / FN | Overall (13 Apps, 55 Vulns) TP / FP / FN |
| --- | :---: | :---: | :---: |
| RespSim | 38 / 20 / 2 | 10 / 49 / 5 | 48 / 69 / 7 |
| Feedback | 28 / 16 / 12 | 9 / 43 / 6 | 37 / 59 / 18 |
| SQL-Text | 37 / 19 / 3 | 15 / 81 / 0 | 52 / 100 / 3 |
| **DHSA** | **40 / 0 / 0** | **15 / 0 / 0** | **55 / 0 / 0** |

### 2. Ablation Study across 13 Applications (RQ5)

| Variant | Avg Crawl (s) | Avg Attack (s) | Code Coverage (%) | Avg URLs | Attack Vectors | TP | FP | FN |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Full DHSA** | **78.92** | **1,108.75** | **62.86** | **183.23** | **1,884** | **55** | **0** | **0** |
| w/o Structural URL Deduplication | 86.83 | 1,138.94 | 62.69 | 225.31 | 2,159 | 48 | 2 | 7 |
| w/o Automated Form Filling | 40.26 | 1,028.05 | 53.77 | 130.46 | 1,584 | 37 | 3 | 18 |
| w/o Sensitive Resource Inference | 78.92 | 3,524.27 | 62.86 | 183.23 | 5,198 | 49 | 45 | 6 |
| w/o Dual Validation (RespSim) | 78.92 | 1,108.75 | 62.86 | 183.23 | 1,884 | 48 | 69 | 7 |

### 3. Additional Experiments (RQ2–RQ4)

- **RQ2 (`CorpPortal`, 60 scenarios)** — Transaction rollbacks (1/1), zero-row/no-op writes (5/5), post-query business-logic validations (6/6), and positive controls (18/18): **30 TP / 0 FP / 0 FN** ([report](evaluation/dataset_c/live_results/dhsa_report.md)).
- **RQ3 (Crawler Coverage & Efficiency)** — Across all 13 apps, DHSA achieved **62.86%** mean code coverage in **78.92 s** (183.2 URLs), compared to OWASP ZAP (`61.96%`, `124.33 s`, `1,057.4` URLs) and Burp Suite Professional (`60.49%`, `619.76 s`, `215.2` URLs) ([report](evaluation/crawler_coverage/results/comparison_report.md)).
- **RQ4 (HTTP–SQL Attribution Accuracy)** — Micro-averaged precision across all 13 apps: **100.00%** (`T=1`), **71.38%** (`T=2`), **48.29%** (`T=4`), **39.02%** (`T=8`) ([report](evaluation/matching_eval/results/concurrency_report.md)).

---

## Repository Structure

```text
dhsa/
├── README.md                          # Project overview & reproduction guide
├── requirements.txt                   # Pip requirements for Anaconda / Python 3.10+
├── environment.yml                    # Conda environment specification
├── LICENSE                            # MIT License
├── docs/figures/                      # Paper architecture & validation diagrams
│   ├── overview.png
│   └── detect.png
├── dhsa/                              # Core DHSA Python package (python -m dhsa)
│   ├── __main__.py                    # CLI entry point (match, dedup, rbp, ubp, evaluate, run)
│   ├── live.py                        # End-to-end live crawler, attack planner & replayer
│   ├── matcher.py                     # HTTP-SQL attribution engine
│   ├── resource_inference.py          # RBP & UBP inference
│   ├── url_dedup.py                   # Exact-hash structural URL deduplication
│   ├── oracle.py                      # Dual Runtime Validation (O5) & evaluation metrics
│   ├── oracles.py                     # Oracle & baseline registries
│   ├── pipeline.py                    # Unified offline/live pipeline & report renderer
│   ├── ground_truth.py                # Declarative ground truth (dhsa-gt-v2) resolver
│   ├── sql_utils.py, mysql_wire.py    # SQL parser & MySQL wire-protocol utilities
│   ├── channels.py, replay.py         # Request channel parser & offline replay fixture
│   ├── baselines/                     # Reimplemented comparison baselines
│   │   ├── resp_sim.py                #   RespSim (response similarity)
│   │   ├── feedback.py                #   Feedback (page-feedback verification)
│   │   └── sql_text.py                #   SQL-Text (SQL query template matching)
│   └── tests/                         # 142 unit tests (core, live, proxies, ground truth)
├── configs/
│   ├── dataset_a/                     # 8 classic apps: live targets & dhsa-gt-v2 ground truth
│   ├── dataset_b/                     # 5 modern apps: live targets & dhsa-gt-v2 ground truth
│   ├── dataset_c/                     # CorpPortal (60 scenarios): target & ground truth
│   ├── templates/                     # Reusable JSON config templates for new web apps
│   └── uploads/                       # Deterministic sample files for file-upload forms
├── env/
│   ├── proxies/
│   │   ├── http_proxy.py              # Transparent HTTP capture proxy (port 8888)
│   │   └── mysql_proxy.py             # Transparent MySQL wire proxy (3306 -> 3307)
│   ├── ctl.sh                         # Service lifecycle controller (start|stop|status)
│   └── my.cnf, nginx.conf             # Reference MySQL & Nginx service configs
└── evaluation/
    ├── ablation_live/                 # RQ1 & RQ5: 13-app live runner, aggregator & latest results
    │   ├── run.py, report.py
    │   └── results/                   #   ablation_report.md
    ├── dataset_a/, dataset_b/         # Database seeders & comparison report scripts
    ├── dataset_c/                     # RQ2: CorpPortal PHP/MySQL benchmark app & results
    │   ├── app/, dataset.py, build_live_target.py
    │   └── live_results/              #   dhsa_report.md
    ├── crawler_coverage/              # RQ3: Xdebug/JaCoCo coverage harness (DHSA/ZAP/Burp)
    └── matching_eval/                 # RQ4: Concurrent HTTP-SQL attribution harness & results
```

---

## Installation

### 1. Python / Anaconda Environment (Required)

We recommend using **Anaconda / Miniconda** with **Python 3.10**:

```bash
# Option A: Create directly from environment.yml
conda env create -f environment.yml
conda activate dhsa

# Option B: Create manually and install requirements.txt
conda create -n dhsa python=3.10 -y
conda activate dhsa
pip install -r requirements.txt
```

Core Python dependencies (`requirements.txt`):
- `beautifulsoup4` — HTML form and link extraction during crawling
- `Brotli` — Brotli response body decompression in the HTTP capture proxy
- `PyMySQL` — database seeding and snapshot helpers
- `requests` — isolated HTTP session handling and attack replay
- `sqlparse` — SQL tokenization and template normalization
- `lxml` — fast HTML/XML parser backend

### 2. System Prerequisites (Only for Live Target Reproduction)

Offline analysis, unit tests, and report verification require **only Python 3.10+** and `requirements.txt`.  
To reproduce full live experiments against the 13 web applications and CorpPortal, deploy the local web/database runtime stack:
- **MySQL 8.0** (listening on `127.0.0.1:3307`, proxied via `env/proxies/mysql_proxy.py` on `127.0.0.1:3306`)
- **Nginx** (reverse-proxying target applications)
- **PHP 5.6 FPM** (with Xdebug 2.5.5 for classic PHP benchmarks) and **PHP 8.2 FPM** (with Xdebug 3.5.3 for modern Laravel/MVC benchmarks)
- **OpenJDK 11 + Apache Tomcat 9** (with JaCoCo 0.8.10 agent for Java/JSP/Spring Boot benchmarks)

---

## Quick Start (Offline Verification)

Verify your installation immediately without starting any web servers or databases:

```bash
# 1. Run all 142 unit tests (core matcher, RBP/UBP, dual validator, proxies, live crawler, GT v2)
python -m unittest discover -s dhsa/tests -v

# 2. Inspect the DHSA command-line interface
python -m dhsa --help

# 3. Run individual pipeline stages offline
python -m dhsa match <http.jsonl> <mysql.jsonl> [--truth <pairs.json>]
python -m dhsa dedup <urls.txt>
python -m dhsa rbp <roles.json> --filter-zero-sql
python -m dhsa ubp <user1_matched.json> <user2_matched.json>
python -m dhsa evaluate <cases.jsonl> --oracle O5

# 4. Inspect the published experiment summaries
cat evaluation/ablation_live/results/ablation_report.md
cat evaluation/dataset_c/live_results/dhsa_report.md
cat evaluation/crawler_coverage/results/comparison_report.md
cat evaluation/matching_eval/results/concurrency_report.md
```

---

## Reproducing Our Method & Experiments

### 1. Target Benchmark Applications

Because third-party benchmark applications and runtime binaries are large and governed by their own licenses, they are excluded from this repository (see `.gitignore`). Deploy the target applications below under `applications/` and `modern_apps/` using their upstream releases; **CorpPortal** (`evaluation/dataset_c/app/`) is self-contained and included directly in this repository.

| Group | Application | Version | Stack | Roles | Ground-Truth Vulns | Target Config |
| --- | --- | --- | --- | ---: | ---: | --- |
| Classic (Dataset A) | Events_Lister | 2.03 | PHP 5.6 | 2 | 2 | `configs/dataset_a/targets/events_lister.json` |
| Classic (Dataset A) | JsForum | 0.1 | Java / Servlet, JSP | 3 | 6 | `configs/dataset_a/targets/jsforum.json` |
| Classic (Dataset A) | JspBlog | 0.2 | Java / JSP | 2 | 9 | `configs/dataset_a/targets/jspblog.json` |
| Classic (Dataset A) | PHP-Calendar | 2.0.1 | PHP 5.6 | 3 | 9 | `configs/dataset_a/targets/phpcalendar.json` |
| Classic (Dataset A) | Phpns | 2.1.1alpha2 | PHP 5.6 | 4 | 7 | `configs/dataset_a/targets/phpns.json` |
| Classic (Dataset A) | PHPoll | 0.97 | PHP 5.6 | 2 | 3 | `configs/dataset_a/targets/phpoll.json` |
| Classic (Dataset A) | Scarf | Beta | PHP 5.6 | 3 | 2 | `configs/dataset_a/targets/scarf.json` |
| Classic (Dataset A) | WackoPicko | Beta | PHP 5.6 | 2 | 2 | `configs/dataset_a/targets/wackopicko.json` |
| Modern (Dataset B) | FreeScout | 1.8.178 | PHP 8.2 / Laravel | 3 | 3 | `configs/dataset_b/targets/freescout.json` |
| Modern (Dataset B) | Kanboard | 1.2.29 | PHP 8.2 / MVC, ORM | 2 | 1 | `configs/dataset_b/targets/kanboard.json` |
| Modern (Dataset B) | RuoYi | 4.8.0 | Java 11 / Spring Boot | 3 | 2 | `configs/dataset_b/targets/ruoyi.json` |
| Modern (Dataset B) | Snipe-IT | 8.0.0 | PHP 8.2 / Laravel | 2 | 8 | `configs/templates/snipe.json` (template) |
| Modern (Dataset B) | WordPress | 3.5 | PHP 5.6 / CMS | 2 | 1 | `configs/dataset_b/targets/wordpress.json` |
| Stress Test (Dataset C) | **CorpPortal** *(included)* | 1.0 | PHP / MySQL | 3 | 30 (of 60 scenarios) | `configs/dataset_c/targets/dataset_c.json` |

The example configurations use local test accounts and machine-specific paths. Before using them, review the paths for the project, Conda environment, and external tools. Use only isolated systems you own or are authorized to test.

The Snipe-IT template contains placeholders for two test tokens. Keep the local configuration in `configs/dataset_b/targets/snipe.json`, which Git ignores. Never commit real credentials.

### 2. Start Transparent Proxies & Services

Start the MySQL server, DHSA MySQL wire proxy (`127.0.0.1:3306 -> 3307`), DHSA HTTP capture proxy (`127.0.0.1:8888`), Nginx, and the required language runtime stack:

```bash
# Start full local stack (adjust paths in env/ctl.sh for your host)
bash env/ctl.sh start
bash env/ctl.sh status

# Or launch the two transparent DHSA proxies standalone for any custom web app:
python env/proxies/mysql_proxy.py \
  --listen-host 127.0.0.1 --listen-port 3306 \
  --backend-host 127.0.0.1 --backend-port 3307 \
  --log env/logs/mysql_proxy.log \
  --jsonl env/logs/mysql_proxy.jsonl

python env/proxies/http_proxy.py \
  --host 127.0.0.1 --port 8888 \
  --out-dir env/logs/http_capture \
  --jsonl env/logs/http_proxy.jsonl
```

### 3. Run DHSA on a Single Web Application (Target-Agnostic)

DHSA is entirely JSON-driven—no target-specific Python code is required to test a new web application. Point the target application's DB connection to the MySQL proxy (`127.0.0.1:3306`), configure roles/credentials/login rules following `configs/templates/live_target.json`, and run:

```bash
python -m dhsa run configs/dataset_b/targets/freescout.json
```

Each run automatically executes: (1) database snapshot backup, (2) authenticated crawling with deterministic form filling and structural URL deduplication, (3) HTTP–SQL attribution, (4) RBP/UBP inference, (5) targeted VPEV/HPEV attack generation and isolated replay with CSRF refresh, and (6) Dual Runtime Validation + baseline comparison, outputting `dhsa_report.json` and `dhsa_report.md`.

### 4. Reproduce All Paper Research Questions (RQ1–RQ5)

```bash
# RQ1 & RQ5: Full 13-app live detection, paradigm comparison (Table 2, 3, 5) & 4-component ablation (Table 9)
# Runs in staged low-memory mode (Coverage Crawl -> Attack Replay) per runtime stack:
python -m evaluation.ablation_live.run --stage php56
python -m evaluation.ablation_live.run --stage php82
python -m evaluation.ablation_live.run --stage java
python -m evaluation.ablation_live.run --stage report

# RQ2: CorpPortal 60-scenario complex backend semantics benchmark (Table 6)
python -m evaluation.dataset_c.build_live_target
python -m dhsa run configs/dataset_c/targets/dataset_c.json

# RQ3: Crawler code coverage & efficiency comparison (Table 7)
python -m evaluation.crawler_coverage.run

# RQ4: HTTP-SQL attribution accuracy under T = 1, 2, 4, 8 concurrent threads (Table 8)
python -m evaluation.matching_eval.concurrency

# Stop all services cleanly when finished
bash env/ctl.sh stop
```

---

## Declarative Ground Truth (`dhsa-gt-v2`)

All 55 real-world vulnerabilities (`configs/dataset_{a,b}/ground_truth/*.json`) and 60 CorpPortal scenarios (`configs/dataset_c/ground_truth/dataset_c.json`) are stored independently from DHSA using a declarative signature schema (`dhsa-gt-v2`):

- Each unit specifies `id`, `label`, `attack_type` (`VPEV`/`HPEV`), and `match` clauses (`attacker`, `method`, `path` regex, query/form/json parameter constraints).
- Scoring (`dhsa/ground_truth.py`, `dhsa/pipeline.py`) deduplicates alerts per unique ground-truth unit (`TP`/`FN`) and per unique logical endpoint (`FP`); any ground-truth vulnerability not reached by the crawler is strictly counted as a false negative (`FN`).

---

## Citation

If you use DHSA, our declarative ground-truth dataset, or the CorpPortal benchmark in your research, please cite:

```bibtex
@article{ren2026dhsa,
  title   = {Detecting Access Control Vulnerabilities in Web Applications via Joint HTTP and SQL Analysis},
  author  = {Ren, Rong and Liu, Hongliang and Xue, Haoming and Dong, Jun and Zhang, Bing},
  journal = {Information and Software Technology},
  year    = {2026}
}
```

---

## License

This project is released under the [MIT License](LICENSE). Third-party benchmark web applications retain their respective upstream licenses.
