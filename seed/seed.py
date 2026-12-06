import argparse
import os
import time

import oracledb
from pymongo import MongoClient

ORACLE_DSN = os.getenv("ORACLE_DSN", "127.0.0.1:1521/FREEPDB1")
ORACLE_USER = os.getenv("ORACLE_USER", "app_owner")
ORACLE_PASS = os.getenv("ORACLE_PASS", "AppOwner123")
MONGO_URI = os.getenv(
    "MONGO_URI_RW", "mongodb://app_rw:AppRw123@127.0.0.1:27017/seg2102?authSource=seg2102"
)
MONGO_DB = os.getenv("MONGO_DB", "seg2102")

SIZE_MAP = {
    "1k": 1000,
    "10k": 10000,
    "100k": 100000,
}

BASE_USERS = [
    (1, "admin", "hash_admin_secret_999", "admin@seg2102.local", "admin"),
    (2, "alice", "hash_alice_pass_123", "alice@seg2102.local", "user"),
    (3, "bob", "hash_bob_pass_456", "bob@seg2102.local", "user"),
    (4, "O'Brien", "hash_obrien_pass_789", "obrien@seg2102.local", "user"),
]


def generate_rows(total_count: int):
    rows = list(BASE_USERS)
    for i in range(5, total_count + 1):
        rows.append(
            (
                i,
                f"user_{i:06d}",
                f"hash_dummy_{i:06d}",
                f"user_{i:06d}@seg2102.local",
                "user",
            )
        )
    return rows


def seed_oracle(rows):
    t0 = time.perf_counter()
    with oracledb.connect(user=ORACLE_USER, password=ORACLE_PASS, dsn=ORACLE_DSN) as conn:
        with conn.cursor() as cur:
            cur.execute("TRUNCATE TABLE app_owner.users")
            batch_size = 10000
            for start in range(0, len(rows), batch_size):
                chunk = [(u, p, e, r) for _, u, p, e, r in rows[start : start + batch_size]]
                cur.executemany(
                    "INSERT INTO app_owner.users (username, password, email, role) VALUES (:1, :2, :3, :4)",
                    chunk,
                )
            conn.commit()
            try:
                cur.execute("CREATE INDEX app_owner.idx_users_username ON app_owner.users(username)")
            except oracledb.DatabaseError:
                pass
    print(f"[Oracle] Seeded {len(rows)} rows in {time.perf_counter() - t0:.2f}s")


def seed_mongo(rows):
    t0 = time.perf_counter()
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    try:
        db = client[MONGO_DB]
        db.users.delete_many({})
        db.users_emails.delete_many({})
        batch_size = 10000
        for start in range(0, len(rows), batch_size):
            docs = [
                {"id": uid, "username": u, "password": p, "email": e, "role": r}
                for uid, u, p, e, r in rows[start : start + batch_size]
            ]
            email_docs = [
                {"id": uid, "username": u, "email": e}
                for uid, u, _, e, _ in rows[start : start + batch_size]
            ]
            db.users.insert_many(docs, ordered=False)
            db.users_emails.insert_many(email_docs, ordered=False)
        db.users.create_index("username")
        db.users_emails.create_index("username")
    finally:
        client.close()
    print(f"[MongoDB] Seeded {len(rows)} rows in {time.perf_counter() - t0:.2f}s")


def main():
    parser = argparse.ArgumentParser(description="Seed Oracle and MongoDB with users")
    parser.add_argument("--size", choices=["1k", "10k", "100k"], default="1k")
    args = parser.parse_args()

    total = SIZE_MAP[args.size]
    rows = generate_rows(total)
    seed_oracle(rows)
    seed_mongo(rows)


if __name__ == "__main__":
    main()
