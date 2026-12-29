# SEG2102: Comparison of Defense Mechanisms Against SQL and NoSQL Injection Attacks

A reproducible experimental environment for measuring and comparing attack success rate, false positive rate, integrity violations, and latency overhead across defense levels (L0–L3 and integrity layers) targeting Oracle Database Free (SQL) and MongoDB (NoSQL).

## Directory Structure
- `docker-compose.yml`: Oracle Database Free (`gvenzl/oracle-free`), MongoDB (`mongo:7`), and Python 3.12 + FastAPI API server (all bound to `127.0.0.1`)
- `db/oracle/init.sql`: Oracle schema (`users`, `users_check`, `users_integrity`, `audit_log`, least-privilege user `app_readonly` granted `SELECT` on `users_public_view` + `UPDATE(email)`, triggers, and stored procedures)
- `db/mongo/init.js`: MongoDB initialization (`users`, `users_emails`, `users_integrity` with `$jsonSchema`, `app_rw`, and `app_ro` with custom role `app_l3_role`)
- `api/main.py`: API endpoints for defense levels L0–L3 and integrity verification
- `attacks/payloads.json`: SQL / NoSQL attack payloads (3–4 patterns per category) and diverse `benign` inputs (55 cases each)
- `seed/seed.py`: Seed data generation script for 1k / 10k / 100k rows (with `username` index)
- `bench/run.py`: Security and integrity tests (5 runs each) and dedicated `benign` latency benchmark (50 warmup requests excluded + 1,000 measured requests)
- `analysis/summary.py`: Aggregation CSV and PNG chart generation script
- `notebooks/seg2102_results_and_comparison.ipynb`: Rebuilds the report's tables and charts from the raw logs and compares the defense levels with existing methods (libinjection, OWASP CRS, TF-IDF + Random Forest)
- `results/`: Results of the first run (MacBook Air, Apple M2, 24 GB RAM)
- `results/windows/`: Results of the second run (Intel Core Ultra 5 226V, 16 GB RAM, Windows 11 Home 26H2, Docker 29.10.2). The response times in the report come from this run
- `docs/criteria.md`: Evaluation criteria for attack success, blocking, tampering, damage scope, false positives, and latency
- `docs/limitations.md`: Experimental design and environmental limitations
- `SECURITY.md`: Policy on educational purpose and local-only execution

## How to Run

### 1. Start the Docker Environment
```bash
docker compose up -d --build
```

Verify health check:
```bash
curl -s http://127.0.0.1:8000/health
```

### 2. Set Up the Python Virtual Environment (First Time Only)
```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-host.txt
```

### 3. Run the Benchmark
Automatically seeds each dataset size (`1k` / `10k` / `100k`), runs security and integrity tests (5 runs each), and executes the `benign` latency benchmark (50 warmup excluded + 1,000 samples).
```bash
.venv/bin/python bench/run.py --sizes 1k 10k 100k --runs 5 --warmup 50 --latency-samples 1000
```

### 4. Aggregate Results and Generate Charts
```bash
.venv/bin/python analysis/summary.py
```

Output files (`results/`):
- `raw.csv`: Raw log of all attack and integrity tests (11,910 rows)
- `latency_benign.csv`: Raw data for the dedicated `benign` latency benchmark (39,000 rows)
- `summary.csv`: Summary by defense level including attack success rate, damage scope, per-operation false positive rate, and latency statistics (mean, median, p95, standard deviation, 95% confidence interval, and Mann-Whitney U test p-value)
- `summary_integrity_overhead.csv`: Overhead comparison and statistical test results for integrity layers (`l0_check` vs `l0_trigger`, etc.) on `update` operations
- `summary_by_attack_type.csv`: Detailed attack success rates by `attack_type`
- `summary_by_operation.csv`: Detailed false positive rates by `operation`
- `attack_success_rate.png`: Bar chart of attack success rates by defense level
- `latency_by_defense_level.png`: Bar chart comparing `benign` average latency across defense levels
- `latency_by_dataset_size.png`: Line chart of latency across dataset sizes (1k / 10k / 100k)

### 5. Open the Notebook
The notebook uses the saved results, so Docker is not required. It needs an internet connection the first time, because it downloads the public rule files and test corpus.
```bash
.venv/bin/pip install -r requirements-notebook.txt
.venv/bin/jupyter notebook notebooks/seg2102_results_and_comparison.ipynb
```

External material used by the notebook (downloaded at fixed commits, not stored in this repository): [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) (Apache License 2.0) and [libinjection](https://github.com/libinjection/libinjection) (BSD 3-Clause).

### 6. Stop (This Experiment Environment Only)
```bash
docker compose down
```
