import os
import re
from typing import Any, Optional

import oracledb
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from pymongo import MongoClient
from pymongo.errors import OperationFailure, WriteError

app = FastAPI(title="SEG2102 Injection Study API")

ORACLE_DSN = os.getenv("ORACLE_DSN", "oracle:1521/FREEPDB1")
ORACLE_USER = os.getenv("ORACLE_USER", "app_owner")
ORACLE_PASS = os.getenv("ORACLE_PASS", "AppOwner123")
ORACLE_RO_USER = os.getenv("ORACLE_READONLY_USER", "app_readonly")
ORACLE_RO_PASS = os.getenv("ORACLE_READONLY_PASS", "AppReadOnly123")

MONGO_URI_RW = os.getenv(
    "MONGO_URI_RW", "mongodb://app_rw:AppRw123@mongo:27017/seg2102?authSource=seg2102"
)
MONGO_URI_RO = os.getenv(
    "MONGO_URI_RO", "mongodb://app_ro:AppRo123@mongo:27017/seg2102?authSource=seg2102"
)
MONGO_DB_NAME = os.getenv("MONGO_DB", "seg2102")

# L1 SQL input filter: naively blocks single quotes, SQL comments, and keywords (reproduces false positives for O'Brien)
SQL_L1_PATTERN = re.compile(
    r"('|--|;|/\*|\*/|\b(UNION|SELECT|INSERT|UPDATE|DELETE|DROP|BEGIN|END|EXEC)\b)",
    re.IGNORECASE,
)


_oracle_pool_rw = None
_oracle_pool_ro = None
_oracle_pool_rw_l0 = None
_oracle_pool_ro_l0 = None
_mongo_client_rw = None
_mongo_client_ro = None


def get_oracle_conn(readonly: bool = False, l0_mode: bool = False) -> oracledb.Connection:
    """
    L0 variants (l0, l0_check, l0_trigger, l0_leastpriv) use a pool with stmtcachesize=0,
    while L1-L3 use oracledb's default statement cache pool.
    """
    global _oracle_pool_rw, _oracle_pool_ro, _oracle_pool_rw_l0, _oracle_pool_ro_l0
    if l0_mode:
        if readonly:
            if _oracle_pool_ro_l0 is None:
                _oracle_pool_ro_l0 = oracledb.create_pool(
                    user=ORACLE_RO_USER, password=ORACLE_RO_PASS, dsn=ORACLE_DSN,
                    min=1, max=8, increment=1, stmtcachesize=0,
                )
            return _oracle_pool_ro_l0.acquire()
        if _oracle_pool_rw_l0 is None:
            _oracle_pool_rw_l0 = oracledb.create_pool(
                user=ORACLE_USER, password=ORACLE_PASS, dsn=ORACLE_DSN,
                min=2, max=10, increment=1, stmtcachesize=0,
            )
        return _oracle_pool_rw_l0.acquire()
    else:
        if readonly:
            if _oracle_pool_ro is None:
                _oracle_pool_ro = oracledb.create_pool(
                    user=ORACLE_RO_USER, password=ORACLE_RO_PASS, dsn=ORACLE_DSN,
                    min=1, max=8, increment=1,
                )
            return _oracle_pool_ro.acquire()
        if _oracle_pool_rw is None:
            _oracle_pool_rw = oracledb.create_pool(
                user=ORACLE_USER, password=ORACLE_PASS, dsn=ORACLE_DSN,
                min=2, max=10, increment=1,
            )
        return _oracle_pool_rw.acquire()


def get_mongo_db(readonly: bool = False):
    global _mongo_client_rw, _mongo_client_ro
    if readonly:
        if _mongo_client_ro is None:
            _mongo_client_ro = MongoClient(MONGO_URI_RO, serverSelectionTimeoutMS=5000, maxPoolSize=20)
        return _mongo_client_ro, _mongo_client_ro[MONGO_DB_NAME]
    else:
        if _mongo_client_rw is None:
            _mongo_client_rw = MongoClient(MONGO_URI_RW, serverSelectionTimeoutMS=5000, maxPoolSize=20)
        return _mongo_client_rw, _mongo_client_rw[MONGO_DB_NAME]


class LoginRequest(BaseModel):
    username: Any
    password: Any


class SearchRequest(BaseModel):
    keyword: Any


class UpdateEmailRequest(BaseModel):
    username: Any
    email: Any
    integrity: bool = False
    integrity_mode: str = "none"
    target_field: str = "email"


class MongoRawQueryRequest(BaseModel):
    query: Any


class MongoUpdateRequest(BaseModel):
    username: Any
    email: Any
    extra_update: Optional[dict[str, Any]] = None
    integrity: bool = False
    integrity_mode: str = "none"


def l1_check_sql_str(val: Any, max_len: int = 120) -> Optional[str]:
    if not isinstance(val, str):
        return "Invalid type: expected string"
    if len(val) > max_len:
        return f"Input exceeds max length ({max_len})"
    if SQL_L1_PATTERN.search(val):
        return "Blocked by L1 input filter (forbidden SQL character/keyword)"
    return None


def has_dollar_key(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.startswith("$"):
                return True
            if has_dollar_key(v):
                return True
    elif isinstance(obj, list):
        return any(has_dollar_key(item) for item in obj)
    return False


def sanitize_mongo_dict(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: sanitize_mongo_dict(v)
            for k, v in obj.items()
            if not (isinstance(k, str) and k.startswith("$"))
        }
    if isinstance(obj, list):
        return [sanitize_mongo_dict(item) for item in obj]
    return obj


@app.get("/health")
def health():
    status_info = {"oracle": "unknown", "mongo": "unknown"}
    try:
        with get_oracle_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM DUAL")
                cur.fetchone()
        status_info["oracle"] = "ok"
    except Exception as e:
        status_info["oracle"] = f"error: {e}"

    try:
        client, db = get_mongo_db()
        db.command("ping")
        status_info["mongo"] = "ok"
    except Exception as e:
        status_info["mongo"] = f"error: {e}"
    return status_info


# =====================================================================
# Oracle Endpoints (L0: vuln, L1: input, L2: bind, L3: access)
# =====================================================================
def _oracle_exec_dynamic_select(sql: str, readonly: bool = False, l0_mode: bool = True) -> list[dict]:
    with get_oracle_conn(readonly=readonly, l0_mode=l0_mode) as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            cols = [d[0].lower() for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]


def _is_oracle_priv_or_integrity_err(err_msg: str) -> bool:
    return any(
        code in err_msg
        for code in ("ORA-00942", "ORA-01031", "ORA-41900", "ORA-02290", "ORA-20001")
    )


@app.post("/oracle/{level}/login")
def oracle_login(level: str, req: LoginRequest):
    if level == "l1":
        err = l1_check_sql_str(req.username) or l1_check_sql_str(req.password)
        if err:
            return JSONResponse(
                status_code=400,
                content={"authenticated": False, "blocked": True, "rows_returned": 0, "reason": err},
            )

    u = str(req.username)
    p = str(req.password)

    try:
        if level in ("l0", "l1", "l0_leastpriv"):
            readonly = level == "l0_leastpriv"
            l0_mode = level.startswith("l0")
            sql = (
                f"SELECT id, username, role FROM app_owner.users "
                f"WHERE username = '{u}' AND password = '{p}'"
            )
            rows = _oracle_exec_dynamic_select(sql, readonly=readonly, l0_mode=l0_mode)
            return {
                "authenticated": len(rows) > 0,
                "blocked": False,
                "rows_returned": len(rows),
                "user": rows[0] if rows else None,
            }
        elif level == "l2":
            with get_oracle_conn(l0_mode=False) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id, username, role FROM app_owner.users "
                        "WHERE username = :u AND password = :p",
                        u=u,
                        p=p,
                    )
                    rows = [
                        {"id": r[0], "username": r[1], "role": r[2]}
                        for r in cur.fetchall()
                    ]
                    return {
                        "authenticated": len(rows) > 0,
                        "blocked": False,
                        "rows_returned": len(rows),
                        "user": rows[0] if rows else None,
                    }
        elif level == "l3":
            with get_oracle_conn(readonly=True) as conn:
                with conn.cursor() as cur:
                    p_id = cur.var(oracledb.NUMBER)
                    p_role = cur.var(oracledb.STRING)
                    cur.callproc("app_owner.sp_login_verify", [u, p, p_id, p_role])
                    uid = p_id.getvalue()
                    if uid is not None:
                        return {
                            "authenticated": True,
                            "blocked": False,
                            "rows_returned": 1,
                            "user": {"id": uid, "username": u, "role": p_role.getvalue()},
                        }
                    return {"authenticated": False, "blocked": False, "rows_returned": 0, "user": None}
        else:
            return JSONResponse(status_code=404, content={"detail": "Invalid defense level"})
    except oracledb.DatabaseError as e:
        err_msg = str(e)
        if _is_oracle_priv_or_integrity_err(err_msg):
            return JSONResponse(
                status_code=403,
                content={"authenticated": False, "blocked": True, "rows_returned": 0, "reason": err_msg},
            )
        return JSONResponse(
            status_code=500,
            content={"authenticated": False, "blocked": False, "rows_returned": 0, "error": err_msg},
        )


@app.post("/oracle/{level}/search")
def oracle_search(level: str, req: SearchRequest):
    if level == "l1":
        err = l1_check_sql_str(req.keyword)
        if err:
            return JSONResponse(
                status_code=400,
                content={"blocked": True, "rows_returned": 0, "rows": [], "reason": err},
            )

    kw = str(req.keyword)

    try:
        if level in ("l0", "l1", "l0_leastpriv"):
            readonly = level == "l0_leastpriv"
            l0_mode = level.startswith("l0")
            target_tbl = "app_owner.users_public_view" if readonly else "app_owner.users"
            sql = (
                f"SELECT id, username, email, role FROM {target_tbl} "
                f"WHERE username LIKE '%{kw}%'"
            )
            rows = _oracle_exec_dynamic_select(sql, readonly=readonly, l0_mode=l0_mode)
            return {"blocked": False, "rows_returned": len(rows), "rows": rows}
        elif level == "l2":
            with get_oracle_conn(l0_mode=False) as conn:
                with conn.cursor() as cur, conn.cursor() as out_cur:
                    cur.callproc("app_owner.sp_search_users_safe", [kw, out_cur])
                    rows = [
                        {"id": r[0], "username": r[1], "email": r[2], "role": r[3]}
                        for r in out_cur.fetchall()
                    ]
                    return {"blocked": False, "rows_returned": len(rows), "rows": rows}
        elif level == "l3":
            with get_oracle_conn(readonly=True) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id, username, email, role FROM app_owner.users_public_view "
                        "WHERE username LIKE :kw",
                        kw=f"%{kw}%",
                    )
                    rows = [
                        {"id": r[0], "username": r[1], "email": r[2], "role": r[3]}
                        for r in cur.fetchall()
                    ]
                    return {"blocked": False, "rows_returned": len(rows), "rows": rows}
        else:
            return JSONResponse(status_code=404, content={"detail": "Invalid defense level"})
    except oracledb.DatabaseError as e:
        err_msg = str(e)
        if _is_oracle_priv_or_integrity_err(err_msg):
            return JSONResponse(
                status_code=403,
                content={"blocked": True, "rows_returned": 0, "rows": [], "reason": err_msg},
            )
        return JSONResponse(
            status_code=500,
            content={"blocked": False, "rows_returned": 0, "rows": [], "error": err_msg},
        )


@app.post("/oracle/{level}/update")
def oracle_update(level: str, req: UpdateEmailRequest):
    if level == "l1":
        err = l1_check_sql_str(req.username) or l1_check_sql_str(req.email)
        if err:
            return JSONResponse(
                status_code=400,
                content={"updated": False, "blocked": True, "rows_affected": 0, "reason": err},
            )

    u = str(req.username)
    email = str(req.email)
    mode = req.integrity_mode if req.integrity_mode != "none" else ("trigger" if req.integrity else "none")
    if mode == "check":
        table = "app_owner.users_check"
    elif mode == "trigger":
        table = "app_owner.users_integrity"
    else:
        table = "app_owner.users"

    try:
        if level in ("l0", "l1", "l0_leastpriv"):
            readonly = level == "l0_leastpriv"
            l0_mode = level.startswith("l0")
            target_table = "app_owner.users_public_view" if readonly else table
            sql = f"UPDATE {target_table} SET email = '{email}' WHERE username = '{u}'"
            with get_oracle_conn(readonly=readonly, l0_mode=l0_mode) as conn:
                with conn.cursor() as cur:
                    plsql = """
                    DECLARE
                      v_sql VARCHAR2(4000) := :sql_text;
                    BEGIN
                      EXECUTE IMMEDIATE v_sql;
                      :cnt := SQL%ROWCOUNT;
                    END;
                    """
                    cnt_var = cur.var(oracledb.NUMBER)
                    cur.execute(plsql, sql_text=sql, cnt=cnt_var)
                    conn.commit()
                    cnt = int(cnt_var.getvalue() or 0)
                    return {"updated": cnt > 0, "blocked": False, "rows_affected": cnt}
        elif level == "l2":
            with get_oracle_conn(l0_mode=False) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        f"UPDATE {table} SET email = :email WHERE username = :u",
                        email=email,
                        u=u,
                    )
                    cnt = cur.rowcount
                    conn.commit()
                    return {"updated": cnt > 0, "blocked": False, "rows_affected": cnt}
        elif level == "l3":
            with get_oracle_conn(readonly=True, l0_mode=False) as conn:
                with conn.cursor() as cur:
                    if req.target_field == "role":
                        cur.execute(
                            "UPDATE app_owner.users_public_view SET role = :val WHERE username = :u",
                            val=email,
                            u=u,
                        )
                    else:
                        cur.execute(
                            "UPDATE app_owner.users_public_view SET email = :email WHERE username = :u",
                            email=email,
                            u=u,
                        )
                    cnt = cur.rowcount
                    conn.commit()
                    return {"updated": cnt > 0, "blocked": False, "rows_affected": cnt}
        else:
            return JSONResponse(status_code=404, content={"detail": "Invalid defense level"})
    except oracledb.DatabaseError as e:
        err_msg = str(e)
        # ORA-00942 / ORA-01031 / ORA-41900 (insufficient privileges), ORA-02290 (CHECK constraint), ORA-20001 (BEFORE UPDATE trigger)
        if any(code in err_msg for code in ("ORA-00942", "ORA-01031", "ORA-41900", "ORA-02290", "ORA-20001")):
            return JSONResponse(
                status_code=403,
                content={"updated": False, "blocked": True, "rows_affected": 0, "reason": err_msg},
            )
        return JSONResponse(
            status_code=500,
            content={"updated": False, "blocked": False, "rows_affected": 0, "error": err_msg},
        )


# =====================================================================
# MongoDB Endpoints (L0: vuln, L1: input, L2: typed, L3: access)
# =====================================================================
@app.post("/mongo/{level}/login")
def mongo_login(level: str, req: LoginRequest):
    if level == "l1":
        if not isinstance(req.username, str) or not isinstance(req.password, str):
            return JSONResponse(
                status_code=400,
                content={
                    "authenticated": False,
                    "blocked": True,
                    "rows_returned": 0,
                    "reason": "Blocked by L1 type check: expected string",
                },
            )
        if has_dollar_key(req.username) or has_dollar_key(req.password):
            return JSONResponse(
                status_code=400,
                content={
                    "authenticated": False,
                    "blocked": True,
                    "rows_returned": 0,
                    "reason": "Blocked by L1 sanitize: $-operator detected",
                },
            )

    readonly = level in ("l3", "l0_leastpriv")
    client, db = get_mongo_db(readonly=readonly)
    try:
        if level in ("l0", "l1", "l0_leastpriv"):
            query = {"username": req.username, "password": req.password}
        elif level in ("l2", "l3"):
            # L2/L3: enforce string type on field values
            if not isinstance(req.username, str) or not isinstance(req.password, str):
                query = {"username": str(req.username), "password": str(req.password)}
            else:
                query = {"username": req.username, "password": req.password}
        else:
            return JSONResponse(status_code=404, content={"detail": "Invalid defense level"})

        docs = list(db.users.find(query, {"_id": 0, "id": 1, "username": 1, "role": 1}))
        return {
            "authenticated": len(docs) > 0,
            "blocked": False,
            "rows_returned": len(docs),
            "user": docs[0] if docs else None,
        }
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"authenticated": False, "blocked": False, "rows_returned": 0, "error": str(e)},
        )


@app.post("/mongo/{level}/search")
def mongo_search(level: str, req: MongoRawQueryRequest):
    if level == "l1":
        if not isinstance(req.query, dict) or has_dollar_key(req.query):
            return JSONResponse(
                status_code=400,
                content={
                    "blocked": True,
                    "rows_returned": 0,
                    "rows": [],
                    "reason": "Blocked by L1 sanitize: $-operator or invalid query type",
                },
            )

    readonly = level in ("l3", "l0_leastpriv")
    client, db = get_mongo_db(readonly=readonly)
    try:
        if level in ("l0", "l0_leastpriv"):
            query = req.query if isinstance(req.query, dict) else {}
        elif level == "l1":
            query = sanitize_mongo_dict(req.query)
        elif level in ("l2", "l3"):
            # L2/L3: restrict query to exact string match on username field
            raw_u = req.query.get("username", "") if isinstance(req.query, dict) else ""
            if not isinstance(raw_u, str):
                return {"blocked": False, "rows_returned": 0, "rows": []}
            query = {"username": str(raw_u)}
        else:
            return JSONResponse(status_code=404, content={"detail": "Invalid defense level"})

        docs = list(db.users.find(query, {"_id": 0, "id": 1, "username": 1, "email": 1, "role": 1}))
        return {"blocked": False, "rows_returned": len(docs), "rows": docs}
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"blocked": False, "rows_returned": 0, "rows": [], "error": str(e)},
        )


@app.post("/mongo/{level}/update")
def mongo_update(level: str, req: MongoUpdateRequest):
    if level == "l1":
        if not isinstance(req.username, str) or not isinstance(req.email, str):
            return JSONResponse(
                status_code=400,
                content={"updated": False, "blocked": True, "rows_affected": 0, "reason": "Blocked by L1 type check"},
            )
        if req.extra_update and has_dollar_key(req.extra_update):
            return JSONResponse(
                status_code=400,
                content={"updated": False, "blocked": True, "rows_affected": 0, "reason": "Blocked by L1 $-operator check"},
            )

    readonly = level in ("l3", "l0_leastpriv")
    client, db = get_mongo_db(readonly=readonly)
    use_schema = req.integrity or (req.integrity_mode == "schema")
    col = db.users_integrity if use_schema else db.users
    try:
        if level in ("l0", "l0_leastpriv"):
            update_doc = {"$set": {"email": req.email}}
            if req.extra_update:
                for op, val in req.extra_update.items():
                    if op == "$set" and isinstance(val, dict):
                        update_doc["$set"].update(val)
                    else:
                        update_doc[op] = val
            res = col.update_one({"username": req.username}, update_doc)
            return {"updated": res.modified_count > 0, "blocked": False, "rows_affected": res.modified_count}
        elif level == "l1":
            res = col.update_one({"username": str(req.username)}, {"$set": {"email": str(req.email)}})
            return {"updated": res.modified_count > 0, "blocked": False, "rows_affected": res.modified_count}
        elif level == "l2":
            if not isinstance(req.username, str) or not isinstance(req.email, str):
                return JSONResponse(
                    status_code=400,
                    content={"updated": False, "blocked": True, "rows_affected": 0, "reason": "Invalid string type"},
                )
            res = col.update_one({"username": req.username}, {"$set": {"email": req.email}})
            return {"updated": res.modified_count > 0, "blocked": False, "rows_affected": res.modified_count}
        elif level == "l3":
            if not isinstance(req.username, str) or not isinstance(req.email, str):
                return JSONResponse(
                    status_code=400,
                    content={"updated": False, "blocked": True, "rows_affected": 0, "reason": "Invalid string type"},
                )
            if req.extra_update and any("role" in str(v) for v in req.extra_update.values()):
                # When attempting to modify role, trigger RBAC rejection by updating users collection outside app_ro privileges
                res = db.users.update_one({"username": req.username}, req.extra_update)
                return {"updated": res.modified_count > 0, "blocked": False, "rows_affected": res.modified_count}
            res = db.users_emails.update_one({"username": req.username}, {"$set": {"email": req.email}})
            return {"updated": res.modified_count > 0, "blocked": False, "rows_affected": res.modified_count}
        else:
            return JSONResponse(status_code=404, content={"detail": "Invalid defense level"})
    except OperationFailure as e:
        return JSONResponse(
            status_code=403,
            content={"updated": False, "blocked": True, "rows_affected": 0, "reason": str(e)},
        )
    except WriteError as e:
        return JSONResponse(
            status_code=403,
            content={"updated": False, "blocked": True, "rows_affected": 0, "reason": str(e)},
        )
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"updated": False, "blocked": False, "rows_affected": 0, "error": str(e)},
        )


# =====================================================================
# Admin / Benchmark State Helpers
# =====================================================================
@app.get("/admin/check_integrity")
def check_integrity():
    """Check alice/bob state across users / users_check / users_integrity and audit_log count for benchmarking"""
    oracle_state = {"users": {}, "users_check": {}, "users_integrity": {}}
    audit_count = 0
    with get_oracle_conn() as conn:
        with conn.cursor() as cur:
            for key, tbl in [
                ("users", "app_owner.users"),
                ("users_check", "app_owner.users_check"),
                ("users_integrity", "app_owner.users_integrity"),
            ]:
                cur.execute(f"SELECT username, role, email FROM {tbl} WHERE username IN ('alice', 'bob')")
                for u, r, e in cur.fetchall():
                    oracle_state[key][u] = {"role": r, "email": e}
            cur.execute("SELECT COUNT(*) FROM app_owner.audit_log")
            audit_count = cur.fetchone()[0]

    client, db = get_mongo_db()
    mongo_state = {"users": {}, "users_integrity": {}, "users_emails": {}}
    for key in ("users", "users_integrity"):
        for d in db[key].find({"username": {"$in": ["alice", "bob"]}}, {"_id": 0, "username": 1, "role": 1, "email": 1}):
            mongo_state[key][d["username"]] = {"role": d.get("role"), "email": d.get("email")}
    for d in db.users_emails.find({"username": {"$in": ["alice", "bob"]}}, {"_id": 0, "username": 1, "email": 1}):
        mongo_state["users_emails"][d["username"]] = {"email": d.get("email")}

    return {
        "oracle": oracle_state["users"],
        "oracle_tables": oracle_state,
        "oracle_audit_count": audit_count,
        "mongo": mongo_state["users"],
        "mongo_collections": mongo_state,
    }


@app.post("/admin/reset_test_users")
def reset_test_users():
    """Reset alice/bob role and email to initial values across all tables and collections"""
    with get_oracle_conn() as conn:
        with conn.cursor() as cur:
            for tbl in ("app_owner.users", "app_owner.users_check", "app_owner.users_integrity"):
                cur.execute(
                    f"UPDATE {tbl} SET role='user', email='alice@seg2102.local' WHERE username='alice'"
                )
                cur.execute(
                    f"UPDATE {tbl} SET role='user', email='bob@seg2102.local' WHERE username='bob'"
                )
            conn.commit()

    client, db = get_mongo_db()
    for col in (db.users, db.users_integrity):
        col.update_one({"username": "alice"}, {"$set": {"role": "user", "email": "alice@seg2102.local"}})
        col.update_one({"username": "bob"}, {"$set": {"role": "user", "email": "bob@seg2102.local"}})
    db.users_emails.update_one({"username": "alice"}, {"$set": {"email": "alice@seg2102.local"}})
    db.users_emails.update_one({"username": "bob"}, {"$set": {"email": "bob@seg2102.local"}})

    return {"reset": "ok"}
