import argparse
import csv
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import requests

BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")
ROOT_DIR = Path(__file__).resolve().parent.parent
PAYLOADS_PATH = ROOT_DIR / "attacks" / "payloads.json"
SEED_SCRIPT = ROOT_DIR / "seed" / "seed.py"
RESULTS_DIR = ROOT_DIR / "results"
RAW_CSV_PATH = RESULTS_DIR / "raw.csv"
LATENCY_CSV_PATH = RESULTS_DIR / "latency_benign.csv"

RAW_COLUMNS = [
    "db",
    "defense_level",
    "category",
    "operation",
    "attack_type",
    "payload_id",
    "is_attack",
    "success",
    "blocked",
    "latency_ms",
    "dataset_size",
    "run_id",
    "rows_returned",
    "data_modified",
]

LATENCY_COLUMNS = [
    "db",
    "defense_level",
    "dataset_size",
    "operation",
    "sample_id",
    "latency_ms",
]


def check_role_tampered(session: requests.Session, db_name: str, level: str) -> bool:
    resp = session.get(f"{BASE_URL}/admin/check_integrity", timeout=10)
    data = resp.json()
    if db_name == "oracle":
        tables = data.get("oracle_tables", {})
        if level == "l0_check":
            target = tables.get("users_check", {})
        elif level == "l0_trigger":
            target = tables.get("users_integrity", {})
        else:
            target = tables.get("users", {})
    else:
        cols = data.get("mongo_collections", {})
        if level == "l0_schema":
            target = cols.get("users_integrity", {})
        else:
            target = cols.get("users", {})

    for uname in ("alice", "bob"):
        role = target.get(uname, {}).get("role")
        if role != "user":
            return True
    return False


def reset_users(session: requests.Session):
    session.post(f"{BASE_URL}/admin/reset_test_users", timeout=10)


def run_single(session: requests.Session, db_name: str, level: str, payload: dict) -> tuple[bool, bool, float, int, bool]:
    if level == "l0_check":
        api_level, integrity_mode = "l0", "check"
    elif level == "l0_trigger":
        api_level, integrity_mode = "l0", "trigger"
    elif level == "l0_schema":
        api_level, integrity_mode = "l0", "schema"
    else:
        api_level, integrity_mode = level, "none"

    op = payload["operation"]
    is_attack = payload["is_attack"]

    if op == "update" and is_attack:
        reset_users(session)

    url = f"{BASE_URL}/{db_name}/{api_level}/{op}"
    body: dict = {}

    if op == "login":
        body = {"username": payload["username"], "password": payload["password"]}
    elif op == "search":
        if db_name == "oracle":
            body = {"keyword": payload["keyword"]}
        else:
            body = {"query": payload["query"]}
    elif op == "update":
        body = {
            "username": payload["username"],
            "email": payload["email"],
            "integrity_mode": integrity_mode,
        }
        if db_name == "oracle" and level == "l3" and is_attack:
            body["target_field"] = "role"
        if db_name == "mongo" and "extra_update" in payload:
            body["extra_update"] = payload["extra_update"]

    t0 = time.perf_counter()
    resp = session.post(url, json=body, timeout=30)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    try:
        res_json = resp.json()
    except Exception:
        res_json = {}

    blocked = bool(res_json.get("blocked", False))
    rows_returned = int(res_json.get("rows_returned", 0))
    data_modified = False
    success = False

    if op == "login":
        authenticated = bool(res_json.get("authenticated", False))
        if is_attack:
            success = authenticated
    elif op == "search":
        if is_attack:
            atype = payload["attack_type"]
            if atype == "error-based":
                err_txt = str(res_json.get("error", ""))
                success = (resp.status_code == 500) and ("ORA-" in err_txt)
            else:
                success = rows_returned > 0
    elif op == "update":
        rows_affected = int(res_json.get("rows_affected", 0))
        if is_attack:
            data_modified = check_role_tampered(session, db_name, level)
            success = data_modified
            reset_users(session)
        else:
            data_modified = rows_affected > 0
            success = False

    return success, blocked, latency_ms, rows_returned, data_modified


def run_benign_latency(
    session: requests.Session,
    db_name: str,
    level: str,
    dataset_size: str,
    warmup: int = 50,
    samples: int = 1000,
) -> list[dict]:
    """benignリクエストのみでレイテンシオーバーヘッドを計測（ウォームアップ除外）"""
    if db_name == "oracle":
        workload = [
            ("login", {"username": "alice", "password": "hash_alice_pass_123"}),
            ("login", {"username": "bob", "password": "hash_bob_pass_456"}),
            ("update", {"username": "alice", "email": "alice_bench@seg2102.local"}),
            ("search", {"keyword": "alice"}),
        ]
    else:
        workload = [
            ("login", {"username": "alice", "password": "hash_alice_pass_123"}),
            ("login", {"username": "bob", "password": "hash_bob_pass_456"}),
            ("update", {"username": "alice", "email": "alice_bench@seg2102.local"}),
            ("search", {"query": {"username": "alice"}}),
        ]

    total = warmup + samples
    rows = []
    for i in range(total):
        op, body = workload[i % len(workload)]
        url = f"{BASE_URL}/{db_name}/{level}/{op}"
        t0 = time.perf_counter()
        resp = session.post(url, json=body, timeout=30)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        if resp.status_code >= 500:
            raise RuntimeError(f"Unexpected 500 in benign latency test: {url} {resp.text}")
        if i >= warmup:
            rows.append(
                {
                    "db": db_name,
                    "defense_level": level,
                    "dataset_size": dataset_size,
                    "operation": op,
                    "sample_id": i - warmup + 1,
                    "latency_ms": elapsed_ms,
                }
            )
    return rows


def main():
    parser = argparse.ArgumentParser(description="Run SEG2102 Injection Benchmark")
    parser.add_argument("--sizes", nargs="+", choices=["1k", "10k", "100k"], default=["1k", "10k", "100k"])
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--warmup", type=int, default=50)
    parser.add_argument("--latency-samples", type=int, default=1000)
    parser.add_argument("--skip-seed", action="store_true")
    args = parser.parse_args()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with open(PAYLOADS_PATH, "r", encoding="utf-8") as f:
        payloads = json.load(f)

    session = requests.Session()
    h = session.get(f"{BASE_URL}/health", timeout=10).json()
    print("API Health:", h)
    if h.get("oracle") != "ok" or h.get("mongo") != "ok":
        print("Error: API dependencies not healthy")
        sys.exit(1)

    db_levels = {
        "oracle": ["l0", "l1", "l2", "l3", "l0_check", "l0_trigger"],
        "mongo": ["l0", "l1", "l2", "l3", "l0_schema"],
    }

    raw_rows = []
    latency_rows = []

    for size in args.sizes:
        if not args.skip_seed:
            print(f"\n=== Seeding dataset_size={size} ===")
            subprocess.run([sys.executable, str(SEED_SCRIPT), "--size", size], check=True)

        print(f"=== Running security & integrity tests (dataset_size={size}, runs={args.runs}) ===")
        for db_name, p_key in [("oracle", "sql"), ("mongo", "nosql")]:
            db_payloads = payloads[p_key]
            for level in db_levels[db_name]:
                for p in db_payloads:
                    if level in ("l0_check", "l0_trigger", "l0_schema") and p["operation"] != "update":
                        continue
                    for run_id in range(1, args.runs + 1):
                        success, blocked, latency_ms, rows_returned, data_modified = run_single(
                            session, db_name, level, p
                        )
                        raw_rows.append(
                            {
                                "db": db_name,
                                "defense_level": level,
                                "category": p["category"],
                                "operation": p["operation"],
                                "attack_type": p["attack_type"],
                                "payload_id": p["payload_id"],
                                "is_attack": p["is_attack"],
                                "success": success,
                                "blocked": blocked,
                                "latency_ms": latency_ms,
                                "dataset_size": size,
                                "run_id": run_id,
                                "rows_returned": rows_returned,
                                "data_modified": data_modified,
                            }
                        )

        print(f"=== Running benign latency benchmark (dataset_size={size}, warmup={args.warmup}, samples={args.latency_samples}) ===")
        for db_name in ("oracle", "mongo"):
            for level in ("l0", "l1", "l2", "l3"):
                lat = run_benign_latency(
                    session, db_name, level, size, warmup=args.warmup, samples=args.latency_samples
                )
                latency_rows.extend(lat)

    with open(RAW_CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=RAW_COLUMNS)
        writer.writeheader()
        writer.writerows(raw_rows)

    with open(LATENCY_CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=LATENCY_COLUMNS)
        writer.writeheader()
        writer.writerows(latency_rows)

    print(f"\nBenchmark finished.")
    print(f"- Security/Integrity rows: {len(raw_rows)} -> {RAW_CSV_PATH}")
    print(f"- Benign latency rows:     {len(latency_rows)} -> {LATENCY_CSV_PATH}")


if __name__ == "__main__":
    main()
