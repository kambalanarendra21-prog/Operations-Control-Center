import os
import io
import csv
import hmac
import html
import json
import re
import time
import zipfile
import hashlib
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
import gzip
from typing import Optional, Tuple
import urllib.parse
from urllib.parse import urlencode, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

import boto3
from botocore.config import Config as BotoConfig
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from fastapi import FastAPI, Request, Form, UploadFile, File
from fastapi.responses import HTMLResponse, StreamingResponse, JSONResponse, FileResponse
from fastapi.templating import Jinja2Templates

app = FastAPI(title="Operations Control Center")
templates = Jinja2Templates(directory="templates")


@app.middleware("http")
async def json_to_form_bridge(request: Request, call_next):
    ctype = (request.headers.get("content-type") or "").lower()
    json_native_paths = {
        "/api/bulk-auto-renew",
        "/api/s3-deploy",
        "/api/ai-status",
        "/api/s3-preview-generate",
        "/api/s3-ai-chat",
        "/api/bulk-site-check",
        "/api/bulk-blocklist-age",
        "/api/bulk-ip-blocklist",
        "/api/senderscore/status",
        "/api/domain-site-text",
        "/api/saved-accounts/sync",
        "/api/jobs/save",
        "/api/gws/check-token",
        "/api/gws/fetch-users",
        "/api/gws/delete-users",
        "/api/ses/inventory",
        "/api/ses/delete-selected",
        "/api/bulk-gws",
    }
    path = request.url.path
    json_only = (path in json_native_paths and path not in ("/api/bulk-site-check", "/api/bulk-blocklist-age")) or (
        path.startswith("/api/ses-reports/")
    )
    if request.method == "POST" and json_only and "multipart/form-data" not in ctype:
        # These endpoints read a JSON body: answer a clear 400 instead of crashing with a 500.
        raw_body = await request.body()
        try:
            parsed = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else None
        except Exception:
            parsed = None
        if not isinstance(parsed, (dict, list)):
            return JSONResponse(
                {"ok": False, "error": "Invalid request: the body must be JSON (send it with Content-Type: application/json)."},
                status_code=400,
            )
    if (
        request.method == "POST"
        and "application/json" in ctype
        and request.url.path not in json_native_paths
        and not request.url.path.startswith("/api/ses-reports/")
    ):
        raw_body = await request.body()
        try:
            payload = json.loads(raw_body.decode("utf-8") or "{}")
            if isinstance(payload, dict):
                flat = {}
                for k, v in payload.items():
                    if isinstance(v, list):
                        flat[k] = "\n".join(str(x) for x in v) if k in ("domains", "domains_text") else json.dumps(v)
                    elif isinstance(v, bool):
                        flat[k] = "true" if v else ""
                    elif v is not None:
                        flat[k] = str(v)
                if "domains" in flat and "domains_text" not in flat:
                    flat["domains_text"] = flat["domains"]
                if not flat.get("api_token") and payload.get("cf_tokens"):
                    toks = payload["cf_tokens"]
                    flat["api_token"] = toks[0] if isinstance(toks, list) and toks else str(toks)
                encoded = urlencode(flat).encode("utf-8")
                new_headers = [
                    (h_k, b"application/x-www-form-urlencoded" if h_k.lower() == b"content-type" else h_v)
                    for h_k, h_v in request.scope["headers"]
                    if h_k.lower() != b"content-length"
                ] + [(b"content-length", str(len(encoded)).encode("ascii"))]
                request.scope["headers"] = new_headers
                request._body = encoded
        except Exception:
            pass
    return await call_next(request)


# Environment variable fallbacks
DEFAULT_TOKEN = os.environ.get("CF_API_TOKEN", "").strip()
DEFAULT_DYNADOT_KEY = os.environ.get("DYNADOT_API_KEY", "").strip()
DEFAULT_AWS_KEY = os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
DEFAULT_AWS_SECRET = os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
DEFAULT_GOOGLE_TOKEN = os.environ.get("GOOGLE_OAUTH_TOKEN", "").strip()
DEFAULT_YAHOO_COOKIE = os.environ.get("YAHOO_SENDERHUB_COOKIE", "").strip()
DEFAULT_LLM_KEY = os.environ.get("OPENAI_API_KEY", "").strip()

AUTH_SECRET_KEY = os.environ.get("AUTH_SECRET_KEY", "occ-super-secret-signing-key-change-me").strip()
DEFAULT_SUPER_ADMIN_USER = os.environ.get("SUPER_ADMIN_USER", "admin").strip()
DEFAULT_SUPER_ADMIN_PASS = os.environ.get("SUPER_ADMIN_PASS", "Admin@12345").strip()
SESSION_COOKIE_NAME = "occ_session"

ALL_WORKSPACE_TABS = [
    "dns", "csv", "ssl", "redir", "prov", "audit",
    "dyna", "s3", "pm", "ysh", "ses", "jobs", "guide", "convert",
    "renew", "sitecheck", "sesreports", "gws", "blcheck",
]

DEFAULT_ADMIN_USER = {
    "id": 1,
    "username": DEFAULT_SUPER_ADMIN_USER.lower() or "admin",
    "display_name": "Super Admin",
    "role": "super_admin",
    "allowed_tabs": list(ALL_WORKSPACE_TABS),
    "tab_levels": {t: "full" for t in ALL_WORKSPACE_TABS},
    "is_active": True,
}

TIMEOUT = 25
DB_PATH = "jobs.db"


# ==========================================
# PASSWORD HASHING & SIGNED SESSION HELPERS
# ==========================================
def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120_000)
    return f"{salt_hex}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, expected_hex = stored_hash.split("$", 1)
        candidate = hash_password(password, salt_hex)
        return hmac.compare_digest(candidate, f"{salt_hex}${expected_hex}")
    except Exception:
        return False


def create_session_token(user_id: int, username: str, role: str) -> str:
    exp = int(time.time()) + (7 * 24 * 3600)
    payload = f"{user_id}:{username}:{role}:{exp}"
    sig = hmac.new(AUTH_SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_session_token(token: str) -> Optional[dict]:
    if not token:
        return None
    try:
        parts = token.split(":")
        if len(parts) != 5:
            return None
        uid_s, username, role, exp_s, sig = parts
        payload = f"{uid_s}:{username}:{role}:{exp_s}"
        expected_sig = hmac.new(AUTH_SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        if int(exp_s) < int(time.time()):
            return None
        return {"id": int(uid_s), "username": username, "role": role}
    except Exception:
        return None


# ==========================================
# SQLITE PERSISTENT JOB QUEUE, RBAC & KEYS
# ==========================================
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            tab_id TEXT NOT NULL DEFAULT 'dns',
            endpoint TEXT NOT NULL,
            label TEXT NOT NULL,
            total INTEGER NOT NULL,
            ok INTEGER NOT NULL,
            fail INTEGER NOT NULL,
            results_json TEXT NOT NULL
        )
    """)
    try:
        conn.execute("ALTER TABLE jobs ADD COLUMN tab_id TEXT NOT NULL DEFAULT 'dns'")
    except Exception:
        pass

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'sub_account',
            allowed_tabs_json TEXT NOT NULL DEFAULT '[]',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS saved_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            label TEXT NOT NULL,
            service TEXT NOT NULL,
            secret_json TEXT NOT NULL,
            assigned_users_json TEXT NOT NULL DEFAULT '[]',
            created_by INTEGER,
            created_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            actor_username TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            action TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id TEXT NOT NULL,
            details TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS ses_event_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dedup_key TEXT NOT NULL UNIQUE,
            event_date TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            bounce_type TEXT NOT NULL DEFAULT '',
            bounce_subtype TEXT NOT NULL DEFAULT '',
            message_id TEXT NOT NULL,
            source_arn TEXT NOT NULL DEFAULT '',
            sending_account_id TEXT NOT NULL DEFAULT '',
            from_address TEXT NOT NULL DEFAULT '',
            recipient TEXT NOT NULL DEFAULT '',
            subject TEXT NOT NULL DEFAULT '',
            smtp_response TEXT NOT NULL DEFAULT '',
            remote_mta_ip TEXT NOT NULL DEFAULT '',
            reporting_mta TEXT NOT NULL DEFAULT '',
            diagnostic_code TEXT NOT NULL DEFAULT '',
            user_agent TEXT NOT NULL DEFAULT '',
            link_url TEXT NOT NULL DEFAULT '',
            region TEXT NOT NULL DEFAULT 'us-east-1',
            configuration_set TEXT NOT NULL DEFAULT ''
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS ses_report_downloads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            report_date TEXT NOT NULL,
            filename TEXT NOT NULL,
            categories_json TEXT NOT NULL,
            record_count INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'Completed',
            error_message TEXT NOT NULL DEFAULT ''
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS ses_auto_schedule (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            enabled INTEGER NOT NULL DEFAULT 0,
            run_time_ist TEXT NOT NULL DEFAULT '00:15',
            categories_json TEXT NOT NULL DEFAULT '["Send","Delivery","Bounce","Complaint","Transient Bounce","Reject","Open","Click"]',
            region TEXT NOT NULL DEFAULT 'us-east-1',
            last_run_at TEXT NOT NULL DEFAULT '',
            last_status TEXT NOT NULL DEFAULT 'Idle'
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS ses_generated_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            dedup_signature TEXT NOT NULL UNIQUE,
            ses_account_label TEXT NOT NULL,
            ses_original_account TEXT NOT NULL,
            dashboard_account_name TEXT NOT NULL,
            region TEXT NOT NULL DEFAULT 'us-east-1',
            from_date TEXT NOT NULL,
            to_date TEXT NOT NULL,
            report_type TEXT NOT NULL,
            categories_json TEXT NOT NULL,
            filename TEXT NOT NULL,
            csv_content TEXT NOT NULL,
            record_count INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'Pending',
            error_message TEXT NOT NULL DEFAULT ''
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS ses_report_schedules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            accounts_json TEXT NOT NULL,
            dashboard_account_name TEXT NOT NULL DEFAULT 'Operations_Control_Center',
            from_date TEXT NOT NULL,
            to_date TEXT NOT NULL,
            schedule_date TEXT NOT NULL,
            time_12h TEXT NOT NULL DEFAULT '12:15 AM',
            frequency TEXT NOT NULL DEFAULT 'Daily',
            categories_json TEXT NOT NULL,
            recipient_emails TEXT NOT NULL DEFAULT '',
            auto_email INTEGER NOT NULL DEFAULT 1,
            paused INTEGER NOT NULL DEFAULT 0,
            last_run_at TEXT NOT NULL DEFAULT '',
            last_status TEXT NOT NULL DEFAULT 'Pending',
            report_scope TEXT NOT NULL DEFAULT 'vdm_insights'
        )
    """)
    try:
        conn.execute("ALTER TABLE ses_report_schedules ADD COLUMN report_scope TEXT NOT NULL DEFAULT 'vdm_insights'")
    except Exception:
        pass

    conn.execute("""
        CREATE TABLE IF NOT EXISTS ses_aws_metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dedup_key TEXT NOT NULL UNIQUE,
            account_id TEXT NOT NULL DEFAULT '',
            account_label TEXT NOT NULL DEFAULT '',
            region TEXT NOT NULL DEFAULT 'us-east-1',
            metric_date TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT 'ses_api',
            sends INTEGER NOT NULL DEFAULT 0,
            deliveries INTEGER NOT NULL DEFAULT 0,
            bounces INTEGER NOT NULL DEFAULT 0,
            transient_bounces INTEGER NOT NULL DEFAULT 0,
            complaints INTEGER NOT NULL DEFAULT 0,
            rejects INTEGER NOT NULL DEFAULT 0,
            opens INTEGER NOT NULL DEFAULT 0,
            clicks INTEGER NOT NULL DEFAULT 0,
            bounce_rate REAL NOT NULL DEFAULT 0.0,
            complaint_rate REAL NOT NULL DEFAULT 0.0
        )
    """)
    for _col in ("delivery_opens", "delivery_clicks", "delivery_complaints"):
        try:
            conn.execute(f"ALTER TABLE ses_aws_metrics ADD COLUMN {_col} INTEGER NOT NULL DEFAULT 0")
        except Exception:
            pass

    conn.execute("""
        CREATE TABLE IF NOT EXISTS ses_vdm_insights (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dedup_key TEXT NOT NULL UNIQUE,
            account_id TEXT NOT NULL DEFAULT '',
            account_label TEXT NOT NULL DEFAULT '',
            region TEXT NOT NULL DEFAULT 'us-east-1',
            event_date TEXT NOT NULL DEFAULT '',
            messageid TEXT NOT NULL DEFAULT '',
            sendtimestamp TEXT NOT NULL DEFAULT '',
            isp TEXT NOT NULL DEFAULT '',
            fromaddress TEXT NOT NULL DEFAULT '',
            destination TEXT NOT NULL DEFAULT '',
            subject TEXT NOT NULL DEFAULT '',
            last_delivery_event TEXT NOT NULL DEFAULT '',
            last_engagement_event TEXT NOT NULL DEFAULT '',
            last_delivery_event_timestamp TEXT NOT NULL DEFAULT '',
            last_engagement_event_timestamp TEXT NOT NULL DEFAULT '',
            bounce_sub_type TEXT NOT NULL DEFAULT '',
            diagnostic_code TEXT NOT NULL DEFAULT '',
            opened TEXT NOT NULL DEFAULT '',
            clicked TEXT NOT NULL DEFAULT '',
            delivered TEXT NOT NULL DEFAULT '',
            bounced TEXT NOT NULL DEFAULT '',
            complained TEXT NOT NULL DEFAULT '',
            source_ip TEXT NOT NULL DEFAULT '',
            remote_mta_ip TEXT NOT NULL DEFAULT '',
            outgoing_ip TEXT NOT NULL DEFAULT '',
            configuration_set TEXT NOT NULL DEFAULT ''
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS ses_vdm_dimensions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dedup_key TEXT NOT NULL UNIQUE,
            account_id TEXT NOT NULL DEFAULT '',
            account_label TEXT NOT NULL DEFAULT '',
            region TEXT NOT NULL DEFAULT 'us-east-1',
            metric_date TEXT NOT NULL DEFAULT '',
            dim_type TEXT NOT NULL DEFAULT '',
            dim_value TEXT NOT NULL DEFAULT '',
            sends INTEGER NOT NULL DEFAULT 0,
            deliveries INTEGER NOT NULL DEFAULT 0,
            permanent_bounces INTEGER NOT NULL DEFAULT 0,
            transient_bounces INTEGER NOT NULL DEFAULT 0,
            complaints INTEGER NOT NULL DEFAULT 0,
            opens INTEGER NOT NULL DEFAULT 0,
            clicks INTEGER NOT NULL DEFAULT 0
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS ses_email_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            mode TEXT NOT NULL DEFAULT 'auto',
            from_email TEXT NOT NULL DEFAULT '',
            smtp_host TEXT NOT NULL DEFAULT '',
            smtp_port INTEGER NOT NULL DEFAULT 587,
            smtp_user TEXT NOT NULL DEFAULT '',
            smtp_pass TEXT NOT NULL DEFAULT '',
            use_ssl INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT ''
        )
    """)

    existing_super = conn.execute("SELECT id FROM users WHERE role = 'super_admin' LIMIT 1").fetchone()
    if not existing_super:
        conn.execute(
            "INSERT INTO users (username, display_name, password_hash, role, allowed_tabs_json, is_active, created_at) VALUES (?, ?, ?, 'super_admin', ?, 1, ?)",
            (
                DEFAULT_SUPER_ADMIN_USER.lower(),
                "Super Admin",
                hash_password(DEFAULT_SUPER_ADMIN_PASS),
                json.dumps({t: "full" for t in ALL_WORKSPACE_TABS}),
                datetime.now().strftime("%Y-%m-%d %I:%M:%S %p"),
            ),
        )

    conn.commit()
    conn.close()


init_db()


def log_activity(user: Optional[dict], action: str, target_type: str = "system", target_id: str = "-", details: str = ""):
    actor_u = (user or {}).get("username") or DEFAULT_ADMIN_USER["username"]
    actor_r = (user or {}).get("role") or "super_admin"
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            "INSERT INTO activity_logs (created_at, actor_username, actor_role, action, target_type, target_id, details) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                datetime.now().strftime("%Y-%m-%d %I:%M:%S %p"),
                actor_u,
                actor_r,
                action,
                target_type,
                str(target_id),
                str(details)[:300],
            ),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


def get_current_user(request: Request) -> Optional[dict]:
    return dict(DEFAULT_ADMIN_USER)


def check_tab_permission(
    request: Request,
    required_tab: Optional[str] = None,
    super_only: bool = False,
    require_write: bool = False,
) -> Tuple[Optional[dict], Optional[str]]:
    return dict(DEFAULT_ADMIN_USER), None


def resolve_saved_key_secret(user: dict, service: str, key_id: str, fallback_fields: dict) -> Tuple[dict, Optional[str]]:
    kid = (key_id or "").strip()
    if not kid:
        return fallback_fields, None
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT id, label, service, secret_json FROM saved_keys WHERE id = ?", (int(kid),)).fetchone()
    conn.close()
    if not row:
        return fallback_fields, None
    return json.loads(row["secret_json"] or "{}"), None


def unauthorized_sse(message: str, status_code: int = 403):
    async def err_stream():
        yield f"data: {json.dumps({'error': message})}\n\n"
    return StreamingResponse(
        err_stream(),
        status_code=status_code,
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ==========================================
# RESILIENT HTTP & PARALLEL STREAM HELPERS
# ==========================================
def build_resilient_session(headers: Optional[dict] = None) -> requests.Session:
    s = requests.Session()
    retry_strategy = Retry(
        total=4,
        backoff_factor=1.2,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["HEAD", "GET", "PUT", "DELETE", "OPTIONS", "POST", "PATCH"],
        respect_retry_after_header=True,
    )
    adapter = HTTPAdapter(max_retries=retry_strategy, pool_connections=24, pool_maxsize=24)
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    if headers:
        s.headers.update(headers)
    return s


SHARED_HTTP = build_resilient_session()


def _extract_cf_auth_headers(cred: str) -> dict:
    tok = (cred or "").strip()
    if ":" in tok and "@" in tok.split(":", 1)[0]:
        email, gkey = tok.split(":", 1)
        return {
            "X-Auth-Email": email.strip(),
            "X-Auth-Key": gkey.strip(),
            "Content-Type": "application/json",
        }
    return {
        "Authorization": f"Bearer {tok}",
        "Content-Type": "application/json",
    }


def create_session(api_token: str) -> requests.Session:
    return build_resilient_session(_extract_cf_auth_headers(api_token))


def sse_response(generator):
    return StreamingResponse(
        generator,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


async def run_parallel_stream(request: Request, items: list, worker_fn, concurrency: int = 6):
    total = len(items)
    if total == 0:
        yield f"data: {json.dumps({'done': True})}\n\n"
        return

    max_workers = max(1, min(int(concurrency or 6), 12, total))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_to_idx = {
            pool.submit(worker_fn, idx, total, item): idx
            for idx, item in enumerate(items, 1)
        }
        for fut in as_completed(future_to_idx):
            if await request.is_disconnected():
                pool.shutdown(wait=False, cancel_futures=True)
                break
            idx = future_to_idx[fut]
            try:
                res = fut.result()
            except Exception as exc:
                res = {
                    "index": idx,
                    "total": total,
                    "domain": str(items[idx - 1]),
                    "account": "-",
                    "target": "Worker",
                    "result": str(exc).strip() or type(exc).__name__,
                    "extra": "-",
                    "ok": False,
                }
            if isinstance(res, dict):
                res.setdefault("index", idx)
                res.setdefault("total", total)
                yield f"data: {json.dumps(res)}\n\n"

    yield f"data: {json.dumps({'done': True})}\n\n"


def extract_root_and_sub(hostname: str) -> Tuple[str, str]:
    h = hostname.strip().rstrip(".").lower()
    if h.startswith("http://"):
        h = h[7:]
    elif h.startswith("https://"):
        h = h[8:]
    h = h.split("/")[0].split(":")[0].strip()
    if not h:
        return "", ""

    parts = h.split(".")
    if len(parts) <= 2:
        return h, "@"

    multi_tlds = ("co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.in", "org.in", "com.br", "co.jp")
    if len(parts) >= 3 and ".".join(parts[-2:]) in multi_tlds:
        root = ".".join(parts[-3:])
        sub = ".".join(parts[:-3]) or "@"
        return root, sub

    root = ".".join(parts[-2:])
    sub = ".".join(parts[:-2]) or "@"
    return root, sub


_CF_GLOBAL_KEY_RE = re.compile(r"^(cfk_[A-Za-z0-9_\-]+|[0-9a-f]{37})$")


def _looks_like_cf_global_key(value: str) -> bool:
    return bool(_CF_GLOBAL_KEY_RE.match((value or "").strip()))


def _cf_login_hint(session: requests.Session, msg: str) -> str:
    """Turn a failed Cloudflare call into a readable login error with the likely fix."""
    auth = str(session.headers.get("Authorization") or "")
    bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if bearer and _looks_like_cf_global_key(bearer):
        return ("Cloudflare login failed: this is a Global API Key, which only works with your Cloudflare login email. "
                "Save it as email:GlobalAPIKey (e.g. you@example.com:cfk_...)")
    if session.headers.get("X-Auth-Key"):
        return f"Cloudflare login failed ({msg}): check the login email and Global API Key"
    return f"Cloudflare login failed ({msg}): check the API token and its permissions"


def _zone_missing_msg(*caches: dict) -> str:
    """'CF Zone Not Found', or the Cloudflare login error if every lookup was refused."""
    for c in caches:
        if isinstance(c, dict) and c.get("__auth_error__"):
            return c["__auth_error__"]
    return "CF Zone Not Found"


def get_zone_cached(session: requests.Session, domain: str, cache: dict) -> Tuple[Optional[str], str]:
    clean = domain.strip().rstrip(".").lower()
    if clean in cache:
        return cache[clean]

    try:
        resp = session.get(
            "https://api.cloudflare.com/client/v4/zones",
            params={"name": clean, "per_page": 50},
            timeout=TIMEOUT,
        )
        r = resp.json()
        if not r.get("success"):
            # A login problem (bad token / key) fails every lookup: remember it so callers can show the
            # real reason instead of "CF Zone Not Found".
            errs = [e for e in (r.get("errors") or []) if isinstance(e, dict)]
            codes = {int(e.get("code") or 0) for e in errs if str(e.get("code") or "").isdigit()}
            auth_codes = {1000, 6003, 6100, 6101, 6102, 6103, 6111, 9103, 9106, 9109, 10000, 10001}
            if resp.status_code in (400, 401, 403) and (codes & auth_codes or resp.status_code in (401, 403)):
                msg = "; ".join(f"{e.get('message', '')} ({e.get('code')})" for e in errs)[:160] or f"HTTP {resp.status_code}"
                cache["__auth_error__"] = _cf_login_hint(session, msg)
            return None, "-"
        if r.get("success") and r.get("result"):
            zones = r["result"]
            active_zones = [z for z in zones if z.get("status") == "active"]
            z = active_zones[0] if active_zones else zones[0]
            acc_name = z.get("account", {}).get("name", "Default Account")
            if z.get("status") != "active":
                acc_name = f"{acc_name} [CF:{z.get('status')}]"
            cache[clean] = (z["id"], acc_name)
            return cache[clean]
    except Exception:
        pass

    cache[clean] = (None, "-")
    return None, "-"


def format_cf_txt(val: str) -> str:
    clean = val.strip().strip('"').strip()
    return f'"{clean}"'


def _normalize_txt_content(raw: str) -> str:
    s = (raw or "").strip()
    s = re.sub(r'"\s+"', " ", s)
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        s = s[1:-1]
    s = s.replace('\\"', '"').strip()
    return re.sub(r"\s+", " ", s)


def dns_content_matches(record_content: str, wanted: str) -> bool:
    """Blank = match all. Trailing '*' = case-insensitive prefix match (e.g. 'v=spf1*'). Otherwise exact (normalized)."""
    want = (wanted or "").strip()
    if not want:
        return True
    have_n = _normalize_txt_content(record_content or "")
    if want.endswith("*"):
        prefix = _normalize_txt_content(want[:-1])
        return have_n.lower().startswith(prefix.lower())
    return have_n == _normalize_txt_content(want)


def dns_relative_name(fqdn: str, root: str) -> str:
    f = (fqdn or "").strip().rstrip(".").lower()
    r = (root or "").strip().rstrip(".").lower()
    if not f or f == r:
        return "@"
    if f.endswith("." + r):
        return f[: -(len(r) + 1)]
    return f


def describe_dns_record(rec: dict, root: str, max_len: int = 70) -> str:
    """Human-readable 'TYPE host → content' summary for results and previews."""
    rtype = str(rec.get("type") or "").upper()
    host = dns_relative_name(rec.get("name", ""), root)
    content = _normalize_txt_content(str(rec.get("content") or ""))
    if len(content) > max_len:
        content = content[: max_len - 1] + "…"
    prio = rec.get("priority")
    prio_txt = f" [prio {prio}]" if rtype in ("MX", "SRV", "URI") and prio is not None else ""
    return f"{rtype} {host}{prio_txt} → {content}"


def find_dns_delete_matches(session: requests.Session, zone_id: str, root_domain: str, rtype: str, name: str, content: str = "") -> Tuple[list, list]:
    """Return (all records of that type+host, records that a delete would remove)."""
    clean_root = root_domain.strip().rstrip(".").lower()
    clean_name = (name or "").strip().rstrip(".").lower()
    if clean_name in ("@", "", clean_root):
        fqdn = clean_root
    elif clean_name.endswith(f".{clean_root}"):
        fqdn = clean_name
    else:
        fqdn = f"{clean_name}.{clean_root}"
    r = session.get(
        f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records",
        params={"type": rtype.strip().upper(), "name": fqdn, "per_page": 100},
        timeout=TIMEOUT,
    ).json()
    existing = r.get("result", []) if r.get("success") else []
    return existing, [rec for rec in existing if dns_content_matches(rec.get("content", ""), content)]


def manage_dns_record(
    session: requests.Session,
    zone_id: str,
    root_domain: str,
    action: str,
    rtype: str,
    name: str,
    content: str = "",
    proxied: bool = False,
    priority: Optional[int] = None,
    ttl: int = 1,
) -> Tuple[bool, str]:
    clean_root = root_domain.strip().rstrip(".").lower()
    clean_name = name.strip().rstrip(".").lower()
    if clean_name in ("@", "", clean_root):
        fqdn = clean_root
    elif clean_name.endswith(f".{clean_root}"):
        fqdn = clean_name
    else:
        fqdn = f"{clean_name}.{clean_root}"

    rtype_up = rtype.strip().upper()
    url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"

    try:
        r = session.get(url, params={"type": rtype_up, "name": fqdn, "per_page": 100}, timeout=TIMEOUT).json()
        existing = r.get("result", []) if r.get("success") else []

        if action == "delete":
            if not existing:
                return True, f"No {rtype_up} record found on {name}"
            matches = [rec for rec in existing if dns_content_matches(rec.get("content", ""), content)]
            if not matches:
                return True, f"No {rtype_up} ({name}) matched content '{content}' ({len(existing)} other {rtype_up} kept)"
            deleted_desc = []
            failed = 0
            for rec in matches:
                dr = session.delete(f"{url}/{rec['id']}", timeout=TIMEOUT).json()
                if dr.get("success"):
                    deleted_desc.append(describe_dns_record(rec, clean_root))
                else:
                    failed += 1
            msg = f"Deleted {len(deleted_desc)} {rtype_up} ({name})"
            if deleted_desc:
                msg += ": " + "; ".join(deleted_desc)
            if failed:
                msg += f" | {failed} delete call(s) failed"
            return failed == 0, msg

        if action == "add_if_missing":
            for rec in existing:
                if not content or _normalize_txt_content(rec.get("content", "")) == _normalize_txt_content(content):
                    return True, f"Exists ({rtype_up} {name})"

        payload = {
            "type": rtype_up,
            "name": fqdn,
            "content": content.strip(),
            "ttl": int(ttl) if ttl else 1,
            "proxied": bool(proxied) if rtype_up in ("A", "AAAA", "CNAME") else False,
        }
        if rtype_up in ("MX", "SRV", "URI") and priority is not None and str(priority).strip() != "":
            payload["priority"] = int(priority)

        if action == "replace" and existing:
            rec_id = existing[0]["id"]
            for extra in existing[1:]:
                try:
                    session.delete(f"{url}/{extra['id']}", timeout=TIMEOUT)
                except Exception:
                    pass
            ur = session.put(f"{url}/{rec_id}", json=payload, timeout=TIMEOUT).json()
            if ur.get("success"):
                return True, f"Updated {rtype_up} ({name})"
            err = (ur.get("errors") or [{}])[0].get("message", "Update failed")
            return False, err

        cr = session.post(url, json=payload, timeout=TIMEOUT).json()
        if cr.get("success"):
            return True, f"Added {rtype_up} ({name})"
        err = (cr.get("errors") or [{}])[0].get("message", "Create failed")
        return False, err
    except Exception as e:
        return False, str(e)[:80]


def smart_merge_spf_record(
    cf_session: requests.Session,
    zone_id: str,
    root_domain: str,
    rel_name: str,
    spf_input: str,
    ttl: int = 1,
) -> Tuple[bool, str]:
    clean_root = root_domain.strip().rstrip(".").lower()
    clean_rel = (rel_name or "@").strip().rstrip(".").lower()
    if clean_rel in ("@", "", clean_root):
        fqdn = clean_root
    elif clean_rel.endswith(f".{clean_root}"):
        fqdn = clean_rel
    else:
        fqdn = f"{clean_rel}.{clean_root}"

    raw_spf = _normalize_txt_content(spf_input)
    if not raw_spf:
        return False, "Empty SPF content"

    qualifiers = ("-all", "~all", "?all", "+all", "all")
    incoming_tokens = [t for t in raw_spf.split() if t.lower() != "v=spf1"]
    incoming_qual = next((t for t in reversed(incoming_tokens) if t.lower() in qualifiers), None)
    incoming_terms = [t for t in incoming_tokens if t.lower() not in qualifiers]

    url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"
    try:
        r = cf_session.get(url, params={"type": "TXT", "name": fqdn, "per_page": 100}, timeout=TIMEOUT).json()
        all_txt = r.get("result", []) if r.get("success") else []

        spf_records = []
        for rec in all_txt:
            rec_fqdn = rec.get("name", "").strip().rstrip(".").lower()
            norm_c = _normalize_txt_content(rec.get("content", ""))
            if rec_fqdn == fqdn and ("v=spf1" in norm_c.lower() or norm_c.lower().startswith("spf1")):
                spf_records.append((rec, norm_c))

        if not spf_records:
            final_qual = incoming_qual or "~all"
            new_val = " ".join(["v=spf1"] + incoming_terms + [final_qual])
            cr = cf_session.post(
                url,
                json={
                    "type": "TXT",
                    "name": fqdn,
                    "content": format_cf_txt(new_val),
                    "ttl": int(ttl) if ttl else 1,
                    "proxied": False,
                },
                timeout=TIMEOUT,
            ).json()
            if cr.get("success"):
                return True, f"SPF Created ({fqdn}): {new_val}"
            return False, (cr.get("errors") or [{}])[0].get("message", "SPF create failed")

        merged_terms = []
        seen_lower = set()
        existing_qual = None

        for _, ex_val in spf_records:
            parts = ex_val.split()
            for tok in parts:
                low = tok.lower()
                if low == "v=spf1":
                    continue
                if low in qualifiers:
                    if not existing_qual:
                        existing_qual = tok
                    continue
                if low not in seen_lower:
                    seen_lower.add(low)
                    merged_terms.append(tok)

        added_new = False
        for term in incoming_terms:
            low = term.lower()
            if low not in seen_lower:
                seen_lower.add(low)
                merged_terms.append(term)
                added_new = True

        final_qual = existing_qual or incoming_qual or "~all"
        merged_val = " ".join(["v=spf1"] + merged_terms + [final_qual])

        primary_rec, first_existing_val = spf_records[0]
        duplicates_removed = 0
        for extra_rec, _ in spf_records[1:]:
            try:
                dr = cf_session.delete(f"{url}/{extra_rec['id']}", timeout=TIMEOUT).json()
                if dr.get("success"):
                    duplicates_removed += 1
            except Exception:
                pass

        if not added_new and duplicates_removed == 0 and merged_val == first_existing_val:
            return True, f"SPF Already Merged ({fqdn}): {merged_val}"

        upd = cf_session.put(
            f"{url}/{primary_rec['id']}",
            json={
                "type": "TXT",
                "name": fqdn,
                "content": format_cf_txt(merged_val),
                "ttl": primary_rec.get("ttl", int(ttl) if ttl else 1),
                "proxied": False,
            },
            timeout=TIMEOUT,
        ).json()
        if upd.get("success"):
            dup_note = f" + Removed {duplicates_removed} Dup SPF" if duplicates_removed else ""
            return True, f"SPF Merged ({fqdn}){dup_note}: {merged_val}"
        return False, (upd.get("errors") or [{}])[0].get("message", "SPF merge failed")
    except Exception as e:
        return False, str(e)[:80]


def _apply_optional_csv_ssl(cf_session: requests.Session, zone_id: str, ssl_raw: str) -> str:
    ssl_v = (ssl_raw or "").strip().lower()
    if not ssl_v or ssl_v not in ("off", "flexible", "full", "strict"):
        return "-"
    try:
        sr = cf_session.patch(
            f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/ssl",
            json={"value": ssl_v},
            timeout=TIMEOUT,
        ).json()
        if sr.get("success"):
            return f"SSL: {ssl_v}"
        err_msg = (sr.get("errors") or [{}])[0].get("message", "SSL patch skipped")
        return f"SSL Note: {err_msg[:45]}"
    except Exception as e:
        return f"SSL Note: {str(e)[:45]}"


# ==========================================
# DASHBOARD UI & UTILITY ENDPOINTS
# ==========================================
@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    user = dict(DEFAULT_ADMIN_USER)
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "has_env_token": bool(DEFAULT_TOKEN),
            "has_env_dynadot": bool(DEFAULT_DYNADOT_KEY),
            "has_env_aws": bool(DEFAULT_AWS_KEY and DEFAULT_AWS_SECRET),
            "has_env_google": bool(DEFAULT_GOOGLE_TOKEN),
            "has_env_yahoo": bool(DEFAULT_YAHOO_COOKIE),
            "has_env_llm": bool(DEFAULT_LLM_KEY),
            "is_authenticated": True,
            "current_user_json": json.dumps(user),
        },
    )


@app.get("/sample-csv")
async def sample_csv():
    content = (
        "domain,action,type,name,content,proxied,priority,ttl,ssl_mode\n"
        "example1.com,replace,A,@,3.23.10.37,true,,1,\n"
        "example1.com,merge_spf,TXT,@,v=spf1 include:amazonses.com ~all,false,,1,\n"
        "example1.com,add_if_missing,TXT,_dmarc,v=DMARC1; p=none;,false,,1,\n"
    )
    return StreamingResponse(
        io.BytesIO(content.encode("utf-8")),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sample_bulk_dns.csv"},
    )


@app.get("/sample-yahoo-csv")
async def sample_yahoo_csv():
    content = (
        "domain,verification_token\n"
        "example1.com,yahoo-verification-key=abc123xyz\n"
        "example2.com,yahoo-verification-key=def456uvw\n"
    )
    return StreamingResponse(
        io.BytesIO(content.encode("utf-8")),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sample_yahoo_tokens.csv"},
    )


@app.post("/api/google-token-info")
async def google_token_info(request: Request, google_oauth_token: str = Form(""), google_key_id: str = Form("")):
    user, _ = check_tab_permission(request, required_tab="pm")
    sec, _ = resolve_saved_key_secret(user, "google", google_key_id, {"token": google_oauth_token})
    tok = (sec.get("token") or google_oauth_token or "").strip() or DEFAULT_GOOGLE_TOKEN
    if not tok:
        return {"ok": False, "error": "Missing Google OAuth token"}
    try:
        r = SHARED_HTTP.get(
            "https://oauth2.googleapis.com/tokeninfo",
            params={"access_token": tok},
            timeout=10,
        )
        data = r.json() if r.text else {}
        if r.status_code != 200 or "error" in data:
            return {"ok": False, "error": data.get("error_description") or data.get("error") or "Token expired or invalid"}
        expires_in = int(data.get("expires_in", 0))
        return {
            "ok": expires_in > 0,
            "server_build": "gws-v3",
            "expires_in": expires_in,
            "email": data.get("email", ""),
            "scope": data.get("scope", ""),
        }
    except Exception as e:
        return {"ok": False, "error": str(e)[:80]}


ALLOWED_SAVED_ACCOUNT_SERVICES = {
    "cf",
    "dynadot",
    "s3",
    "postmaster",
    "yahoo",
    "ses",
    "godaddy",
    "namecheap",
    "gemini",
    "gws",
    "ai",
}


def _load_saved_accounts_grouped() -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {svc: [] for svc in ALLOWED_SAVED_ACCOUNT_SERVICES}
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, label, service, secret_json, created_at FROM saved_keys ORDER BY id ASC"
    ).fetchall()
    conn.close()
    for r in rows:
        svc = (r["service"] or "").strip().lower()
        if svc not in ALLOWED_SAVED_ACCOUNT_SERVICES:
            continue
        try:
            payload = json.loads(r["secret_json"] or "{}")
            if not isinstance(payload, dict):
                payload = {}
        except Exception:
            payload = {}
        payload["label"] = (payload.get("label") or r["label"] or f"{svc.upper()} Account").strip()
        grouped[svc].append(payload)
    return grouped


def _replace_service_saved_accounts(service: str, accounts: list[dict]) -> list[dict]:
    svc = (service or "").strip().lower()
    if svc not in ALLOWED_SAVED_ACCOUNT_SERVICES:
        raise ValueError(f"Unsupported account service: {service}")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cleaned: list[dict] = []
    for idx, raw in enumerate(accounts or []):
        if not isinstance(raw, dict):
            continue
        item = {str(k): ("" if v is None else str(v).strip()) for k, v in raw.items() if k is not None}
        if not item.get("label"):
            item["label"] = f"{svc.upper()} #{idx + 1}"
        if svc == "ses":
            item["region"] = _normalize_aws_region(item.get("region") or "us-east-1")
        cleaned.append(item)

    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM saved_keys WHERE service = ?", (svc,))
    for item in cleaned:
        conn.execute(
            """
            INSERT INTO saved_keys (label, service, secret_json, assigned_users_json, created_by, created_at)
            VALUES (?, ?, ?, '[]', 1, ?)
            """,
            (item["label"], svc, json.dumps(item), now_str),
        )
    conn.commit()
    conn.close()
    return cleaned


@app.get("/api/saved-accounts")
async def get_saved_accounts():
    return {"ok": True, "accounts": _load_saved_accounts_grouped()}


@app.post("/api/saved-accounts/sync")
async def sync_saved_accounts(request: Request):
    try:
        data = await request.json()
        services_map = data.get("services")
        if isinstance(services_map, dict):
            for svc, acc_list in services_map.items():
                if str(svc).strip().lower() in ALLOWED_SAVED_ACCOUNT_SERVICES and isinstance(acc_list, list):
                    _replace_service_saved_accounts(str(svc), acc_list)
        elif data.get("service") is not None:
            svc = str(data.get("service") or "").strip().lower()
            acc_list = data.get("accounts") if isinstance(data.get("accounts"), list) else []
            _replace_service_saved_accounts(svc, acc_list)
        else:
            return JSONResponse({"ok": False, "error": "Provide 'service' and 'accounts', or 'services' map."}, status_code=400)
        return {"ok": True, "accounts": _load_saved_accounts_grouped()}
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)


@app.post("/api/accounts")
async def list_cf_accounts(request: Request, api_token: str = Form(""), api_tokens: str = Form("[]"), tokens_json: str = Form("[]"), cf_key_id: str = Form("")):
    user, _ = check_tab_permission(request)
    body_tokens: list[str] = []
    if "application/json" in (request.headers.get("content-type") or "").lower():
        try:
            j = await request.json()
            if isinstance(j, dict):
                if j.get("api_token"):
                    api_token = str(j.get("api_token") or "")
                if j.get("cf_key_id"):
                    cf_key_id = str(j.get("cf_key_id") or "")
                if isinstance(j.get("api_tokens"), list):
                    body_tokens = [str(t or "").strip() for t in j["api_tokens"] if str(t or "").strip()]
        except Exception:
            pass
    for raw_list_str in (api_tokens, tokens_json):
        if raw_list_str and raw_list_str != "[]":
            try:
                arr = json.loads(raw_list_str)
                if isinstance(arr, list):
                    for t in arr:
                        ts = str(t or "").strip()
                        if ts and ts not in body_tokens:
                            body_tokens.append(ts)
            except Exception:
                pass

    sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    primary_tok = (sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN

    candidate_tokens: list[str] = []
    for tok in [primary_tok, *body_tokens]:
        t = (tok or "").strip()
        if t and t not in candidate_tokens:
            candidate_tokens.append(t)

    if not candidate_tokens:
        try:
            for item in _load_saved_accounts_grouped().get("cf", []):
                t = str(item.get("token") or "").strip()
                if t and t not in candidate_tokens:
                    candidate_tokens.append(t)
        except Exception:
            pass

    if not candidate_tokens:
        return {"success": False, "error": "Missing Cloudflare API Token"}

    accounts_by_id: dict[str, str] = {}
    errors: list[str] = []
    for tok in candidate_tokens[:10]:
        try:
            s = create_session(tok)
            r = s.get("https://api.cloudflare.com/client/v4/accounts", params={"per_page": 50}, timeout=TIMEOUT).json()
            if r.get("success") and isinstance(r.get("result"), list) and r["result"]:
                for a in r["result"]:
                    aid = str(a.get("id") or "").strip()
                    if aid and aid not in accounts_by_id:
                        accounts_by_id[aid] = str(a.get("name") or aid).strip()
                continue

            # Fallback for Zone-scoped tokens lacking Account:Read permission
            zr = s.get("https://api.cloudflare.com/client/v4/zones", params={"per_page": 50}, timeout=TIMEOUT).json()
            if zr.get("success") and isinstance(zr.get("result"), list) and zr["result"]:
                for z in zr["result"]:
                    acc = z.get("account") or {}
                    aid = str(acc.get("id") or "").strip()
                    if aid and aid not in accounts_by_id:
                        accounts_by_id[aid] = str(acc.get("name") or aid).strip()
                continue

            err_msg = (
                (r.get("errors") or [{}])[0].get("message")
                or (zr.get("errors") or [{}])[0].get("message")
                or "Failed to load accounts"
            )
            if err_msg not in errors:
                errors.append(str(err_msg))
        except Exception as e:
            errors.append(str(e))

    accounts = [{"id": aid, "name": name} for aid, name in accounts_by_id.items()]
    if accounts:
        return {"success": True, "accounts": accounts}
    return {"success": False, "error": errors[0] if errors else "No accounts found"}


# ==========================================
# TAB 1: BULK DNS (UNLIMITED + DELETE SPECIFIED RECORDS)
# ==========================================
def _collect_cf_token_pool(user, cf_key_id: str, api_token: str, *raw_lists) -> list[str]:
    """Build a deduplicated CF token/email:key pool from form inputs, JSON arrays, and saved server keys."""
    sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    pool: list[str] = []

    def _add(val: str):
        ts = str(val or "").strip()
        if ts and ts != "cfut_dummy" and ts not in pool:
            pool.append(ts)

    _add(sec.get("token") or "")
    _add(api_token)
    for raw in raw_lists:
        if isinstance(raw, list):
            for t in raw:
                _add(str(t or ""))
        elif isinstance(raw, str) and raw.strip():
            s = raw.strip()
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    for t in parsed:
                        _add(str(t or ""))
                    continue
            except Exception:
                pass
            for line in s.splitlines():
                _add(line)
    _add(DEFAULT_TOKEN)
    try:
        for item in _load_saved_accounts_grouped().get("cf", []):
            _add(str(item.get("token") or ""))
    except Exception:
        pass
    return pool


@app.post("/api/bulk-dns")
async def bulk_dns(
    request: Request,
    domains_text: str = Form(""),
    action: str = Form("replace"),
    rtype: str = Form("A"),
    name: str = Form("@"),
    content: str = Form(""),
    priority: str = Form(""),
    ttl: int = Form(1),
    ssl_mode: str = Form(""),
    proxied: str = Form(""),
    dry_run: str = Form(""),
    request_delay_ms: int = Form(0),
    specified_delete_json: str = Form("[]"),
    delete_csv_json: str = Form("[]"),
    api_token: str = Form(""),
    tokens_json: str = Form("[]"),
    tokens: str = Form("[]"),
    cf_tokens: str = Form("[]"),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="dns", require_write=(dry_run != "true"))
    token_pool = _collect_cf_token_pool(user, cf_key_id, api_token, tokens_json, tokens, cf_tokens)

    if not token_pool:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare API Token'})}\n\n"
        return sse_response(err_stream())

    seen_doms = set()
    domains = []
    for raw_line in domains_text.replace(",", "\n").splitlines():
        d = (
            raw_line.strip()
            .lower()
            .removeprefix("https://")
            .removeprefix("http://")
            .split("/")[0]
            .split(":")[0]
            .rstrip(".")
        )
        if d and "." in d and d not in seen_doms:
            seen_doms.add(d)
            domains.append(d)

    is_proxied = proxied == "true"
    is_dry_run = dry_run == "true"
    prio_val = int(priority) if priority.strip().isdigit() else None
    delay_sec = max(0, min(int(request_delay_ms or 0), 5000)) / 1000.0
    try:
        spec_rules = [r for r in json.loads(specified_delete_json or "[]") if (r.get("type") or "").strip()]
    except Exception:
        spec_rules = []
    try:
        csv_del_rules = [r for r in json.loads(delete_csv_json or "[]") if isinstance(r, dict) and (r.get("type") or "").strip()]
    except Exception:
        csv_del_rules = []

    grouped_csv_rules: Optional[dict[str, list[dict]]] = None
    if action == "delete_csv":
        if not csv_del_rules:
            async def err_csv_del():
                yield f"data: {json.dumps({'error': 'Upload a CSV file with at least one DNS record to delete.'})}\n\n"
            return sse_response(err_csv_del())
        if any((r.get("domain") or "").strip() for r in csv_del_rules):
            grouped_csv_rules = {}
            for r in csv_del_rules:
                raw_dom = str(r.get("domain") or "").strip().lower()
                d = raw_dom.removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0].rstrip(".")
                if d and "." in d:
                    grouped_csv_rules.setdefault(d, []).append(r)
            domains = list(grouped_csv_rules.keys())
            if not domains:
                async def err_csv_doms():
                    yield f"data: {json.dumps({'error': 'No valid domains found in the uploaded CSV.'})}\n\n"
                return sse_response(err_csv_doms())

    if not domains:
        async def err_doms():
            yield f"data: {json.dumps({'error': 'Enter at least one valid domain.'})}\n\n"
        return sse_response(err_doms())

    if action in ("delete_specified", "replace_specified", "add_specified") and not spec_rules:
        verb = "delete" if action == "delete_specified" else "apply"
        async def err_spec():
            yield f"data: {json.dumps({'error': f'Add at least one DNS record specification to {verb}.'})}\n\n"
        return sse_response(err_spec())

    import threading as _dns_threading

    sessions_and_caches = [(create_session(tok), {}) for tok in token_pool]
    cache_lock = _dns_threading.Lock()
    log_activity(user, "bulk_dns_run", "domains", str(len(domains)), f"action={action}, type={rtype}, name={name}")

    def _expand_dom_vars(val: str, root: str) -> str:
        if not val:
            return ""
        return re.sub(r"\{(?:domain|root)\}|\[(?:domain|root)\]", root, val, flags=re.I)

    def _spec_rule_parts(rule: dict, root: str) -> Tuple[str, str, str]:
        r_t = (rule.get("type") or "TXT").strip().upper()
        r_n = _expand_dom_vars((rule.get("name") or "@").strip(), root)
        r_c = _expand_dom_vars((rule.get("content") or "").strip(), root)
        if r_t == "SPF":
            r_t = "TXT"
            if not r_c or r_c.lower() == "v=spf1":
                r_c = "v=spf1*"
        return r_t, r_n, r_c

    def _find_zone_for_root(root: str):
        with cache_lock:
            for sess, cache_map in sessions_and_caches:
                zid, acc_name = get_zone_cached(sess, root, cache_map)
                if zid:
                    return sess, zid, acc_name
        return None, None, "-"

    def work(idx: int, total: int, dom: str) -> dict:
        root, _ = extract_root_and_sub(dom)
        rtype_up = (rtype or "A").strip().upper()
        try:
            dom_session, zone_id, acc = _find_zone_for_root(root)
            if not zone_id or dom_session is None:
                return {"index": idx, "total": total, "domain": dom, "account": "-", "target": f"{rtype_up} ({name})", "result": _zone_missing_msg(*[c for _, c in sessions_and_caches]), "extra": "-", "ok": False}

            if action in ("delete_specified", "delete_csv"):
                rules_for_dom = (
                    grouped_csv_rules.get(dom, [])
                    if (action == "delete_csv" and grouped_csv_rules is not None)
                    else (csv_del_rules if action == "delete_csv" else spec_rules)
                )
                target_label = ", ".join(f"{r.get('type','').upper()} {_expand_dom_vars(r.get('name') or '@', root)}" for r in rules_for_dom)
                if is_dry_run:
                    preview_lines = []
                    match_total = 0
                    for rule in rules_for_dom:
                        r_t, r_n, r_c = _spec_rule_parts(rule, root)
                        try:
                            all_recs, matches = find_dns_delete_matches(dom_session, zone_id, root, r_t, r_n, r_c)
                        except Exception as exc:
                            preview_lines.append(f"{r_t} {r_n}: lookup error ({str(exc)[:60]})")
                            continue
                        match_total += len(matches)
                        if matches:
                            preview_lines.append("WOULD DELETE " + "; ".join(describe_dns_record(m, root) for m in matches))
                        else:
                            kept = f" ({len(all_recs)} {r_t} with other content kept)" if all_recs else ""
                            preview_lines.append(f"No match for {r_t} {r_n}{(' = ' + r_c) if r_c else ''}{kept}")
                    return {
                        "index": idx, "total": total, "domain": dom, "account": acc,
                        "target": target_label,
                        "result": f"[DRY-RUN] {match_total} record(s) would be deleted | " + " | ".join(preview_lines),
                        "extra": "Preview Only", "ok": True,
                    }

                results_msgs = []
                all_ok = True
                for rule in rules_for_dom:
                    r_t, r_n, r_c = _spec_rule_parts(rule, root)
                    ok_r, msg_r = manage_dns_record(dom_session, zone_id, root, "delete", r_t, r_n, r_c)
                    results_msgs.append(msg_r)
                    all_ok = all_ok and ok_r

                if delay_sec > 0:
                    time.sleep(delay_sec)
                return {
                    "index": idx, "total": total, "domain": dom, "account": acc,
                    "target": target_label,
                    "result": " | ".join(results_msgs),
                    "extra": f"{len(rules_for_dom)} rule(s)",
                    "ok": all_ok,
                }

            if action in ("replace_specified", "add_specified"):
                sub_action = "add_if_missing" if action == "add_specified" else "replace"
                target_label = ", ".join(f"{r.get('type','').upper()} {_expand_dom_vars(r.get('name') or '@', root)}" for r in spec_rules)
                if is_dry_run:
                    preview_lines = []
                    for rule in spec_rules:
                        r_t = (rule.get("type") or "A").strip().upper()
                        r_n = _expand_dom_vars((rule.get("name") or "@").strip(), root)
                        r_c = _expand_dom_vars((rule.get("content") or "").strip(), root)
                        r_prox = bool(rule.get("proxied")) if "proxied" in rule else is_proxied
                        p_tag = "Proxied" if (r_prox and r_t in ("A", "AAAA", "CNAME")) else "DNS Only"
                        act_tag = "merge SPF" if r_t == "SPF" else sub_action
                        preview_lines.append(f"WOULD {act_tag.upper()} {r_t} {r_n} → {r_c} ({p_tag})")
                    return {
                        "index": idx, "total": total, "domain": dom, "account": acc,
                        "target": target_label,
                        "result": "[DRY-RUN] " + " | ".join(preview_lines),
                        "extra": f"{len(spec_rules)} rule(s) • Preview", "ok": True,
                    }

                results_msgs = []
                all_ok = True
                for rule in spec_rules:
                    r_t = (rule.get("type") or "A").strip().upper()
                    r_n = _expand_dom_vars((rule.get("name") or "@").strip(), root)
                    r_c = _expand_dom_vars((rule.get("content") or "").strip(), root)
                    if not r_c:
                        results_msgs.append(f"{r_t} ({r_n}): empty content skipped")
                        all_ok = False
                        continue
                    r_prox = bool(rule.get("proxied")) if "proxied" in rule else is_proxied
                    r_prio_raw = str(rule.get("priority") if rule.get("priority") is not None else "").strip()
                    r_prio = int(r_prio_raw) if r_prio_raw.isdigit() else prio_val
                    if r_t == "SPF":
                        ok_r, msg_r = smart_merge_spf_record(dom_session, zone_id, root, r_n, r_c, ttl)
                    else:
                        ok_r, msg_r = manage_dns_record(dom_session, zone_id, root, sub_action, r_t, r_n, r_c, r_prox, r_prio, ttl)
                    results_msgs.append(msg_r)
                    all_ok = all_ok and ok_r

                extra = f"{len(spec_rules)} rule(s)"
                if all_ok and ssl_mode:
                    sr = dom_session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/ssl", json={"value": ssl_mode}, timeout=TIMEOUT).json()
                    extra += f" • SSL: {ssl_mode}" if sr.get("success") else " • SSL Failed"
                if delay_sec > 0:
                    time.sleep(delay_sec)
                return {
                    "index": idx, "total": total, "domain": dom, "account": acc,
                    "target": target_label,
                    "result": " | ".join(results_msgs),
                    "extra": extra,
                    "ok": all_ok,
                }

            eff_name = _expand_dom_vars((name or "@").strip(), root)
            eff_content = _expand_dom_vars((content or "").strip(), root)

            if is_dry_run and action == "delete":
                del_type = "TXT" if rtype_up == "SPF" else rtype_up
                del_content = eff_content
                if rtype_up == "SPF" and (not del_content or del_content.lower() == "v=spf1"):
                    del_content = "v=spf1*"
                all_recs, matches = find_dns_delete_matches(dom_session, zone_id, root, del_type, eff_name, del_content)
                if matches:
                    res_txt = f"[DRY-RUN] Would delete {len(matches)}: " + "; ".join(describe_dns_record(m, root) for m in matches)
                else:
                    kept = f" ({len(all_recs)} {del_type} with other content kept)" if all_recs else ""
                    res_txt = f"[DRY-RUN] No {del_type} ({eff_name}) record matches — nothing would be deleted{kept}"
                return {
                    "index": idx, "total": total, "domain": dom, "account": acc,
                    "target": f"{del_type} ({eff_name}) → {del_content or 'ALL'}",
                    "result": res_txt, "extra": "Preview Only", "ok": True,
                }

            if is_dry_run:
                dry_action = "merge SPF into TXT" if (rtype_up == "SPF" and action != "delete") else action
                proxy_tag = "Proxied" if (is_proxied and rtype_up in ("A", "AAAA", "CNAME")) else "DNS Only"
                return {
                    "index": idx, "total": total, "domain": dom, "account": acc,
                    "target": f"{rtype_up} ({eff_name}) → {eff_content or 'ALL'}",
                    "result": f"[DRY-RUN] Would {dry_action} on {root}",
                    "extra": f"{proxy_tag} • TTL {ttl} • SSL: {ssl_mode or 'unchanged'}", "ok": True,
                }

            if rtype_up == "SPF":
                if action == "delete":
                    spf_c = eff_content if (eff_content and eff_content.lower() != "v=spf1") else "v=spf1*"
                    ok, msg = manage_dns_record(dom_session, zone_id, root, "delete", "TXT", eff_name, spf_c)
                else:
                    ok, msg = smart_merge_spf_record(dom_session, zone_id, root, eff_name, eff_content, ttl)
            else:
                ok, msg = manage_dns_record(dom_session, zone_id, root, action, rtype_up, eff_name, eff_content, is_proxied, prio_val, ttl)

            extra = "-"
            if ok and ssl_mode:
                sr = dom_session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/ssl", json={"value": ssl_mode}, timeout=TIMEOUT).json()
                extra = f"SSL: {ssl_mode}" if sr.get("success") else "SSL Failed"

            if delay_sec > 0:
                time.sleep(delay_sec)

            return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"{rtype_up} ({eff_name})", "result": msg, "extra": extra, "ok": ok}
        except Exception as exc:
            return {"index": idx, "total": total, "domain": dom, "account": "-", "target": f"{rtype_up} ({name})", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, domains, work, concurrency=6))


@app.post("/api/dns/scan-records")
def scan_dns_records(
    request: Request,
    domains_text: str = Form(""),
    api_token: str = Form(""),
    tokens_json: str = Form("[]"),
    tokens: str = Form("[]"),
    cf_tokens: str = Form("[]"),
    cf_key_id: str = Form(""),
):
    """Read-only: list existing DNS records per domain so the user can see which type/host to delete."""
    from concurrent.futures import ThreadPoolExecutor

    user, _ = check_tab_permission(request, required_tab="dns", require_write=False)
    token_pool = _collect_cf_token_pool(user, cf_key_id, api_token, tokens_json, tokens, cf_tokens)
    if not token_pool:
        return JSONResponse({"ok": False, "error": "Missing Cloudflare API Token"}, status_code=400)

    domains: list[str] = []
    for raw_line in domains_text.replace(",", "\n").splitlines():
        d = raw_line.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0].rstrip(".")
        if d and "." in d and d not in domains:
            domains.append(d)
    if not domains:
        return JSONResponse({"ok": False, "error": "Enter at least one valid domain first."}, status_code=400)
    max_scan = 100
    truncated = len(domains) > max_scan
    domains = domains[:max_scan]

    sessions = [(create_session(tok), {}) for tok in token_pool]
    import threading as _scan_threading
    zone_lock = _scan_threading.Lock()

    def scan_one(dom: str) -> dict:
        root, _sub = extract_root_and_sub(dom)
        try:
            sess = zone_id = None
            acc = "-"
            with zone_lock:
                for s, cache_map in sessions:
                    zid, acc_name = get_zone_cached(s, root, cache_map)
                    if zid:
                        sess, zone_id, acc = s, zid, acc_name
                        break
            if not zone_id or sess is None:
                return {"domain": dom, "root": root, "account": "-", "ok": False, "error": _zone_missing_msg(*[c for _, c in sessions]), "records": []}
            records = []
            page = 1
            while page <= 50:
                r = sess.get(
                    f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records",
                    params={"per_page": 100, "page": page},
                    timeout=TIMEOUT,
                ).json()
                if not r.get("success"):
                    err = (r.get("errors") or [{}])[0].get("message", "List failed")
                    return {"domain": dom, "root": root, "account": acc, "ok": False, "error": err, "records": records}
                for rec in r.get("result") or []:
                    rec_name = str(rec.get("name") or "").lower()
                    # When a subdomain was entered, only show records at or below it.
                    if dom != root and not (rec_name == dom or rec_name.endswith("." + dom)):
                        continue
                    records.append({
                        "type": str(rec.get("type") or "").upper(),
                        "name": dns_relative_name(rec_name, root),
                        "content": _normalize_txt_content(str(rec.get("content") or "")),
                        "priority": rec.get("priority"),
                        "proxied": bool(rec.get("proxied")),
                        "ttl": rec.get("ttl"),
                    })
                info = r.get("result_info") or {}
                if page >= int(info.get("total_pages") or 1):
                    break
                page += 1
            type_order = {"A": 0, "AAAA": 1, "CNAME": 2, "MX": 3, "TXT": 4}
            records.sort(key=lambda x: (type_order.get(x["type"], 9), x["type"], x["name"] != "@", x["name"], x["content"]))
            return {"domain": dom, "root": root, "account": acc, "ok": True, "error": "", "records": records}
        except Exception as exc:
            return {"domain": dom, "root": root, "account": "-", "ok": False, "error": f"{type(exc).__name__}: {str(exc)[:120]}", "records": []}

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(scan_one, domains))
    log_activity(user, "dns_scan_records", "domains", str(len(domains)), "read-only scan")
    return {"ok": True, "truncated": truncated, "max_scan": max_scan, "results": results}


# ==========================================
# TAB 2: CSV MULTI-RECORD UPLOAD (UNLIMITED + SMART SPF MERGE)
# ==========================================
@app.post("/api/bulk-csv")
async def bulk_csv(
    request: Request,
    csv_file: Optional[UploadFile] = File(None),
    csv_text: str = Form(""),
    dry_run: str = Form(""),
    api_token: str = Form(""),
    tokens_json: str = Form("[]"),
    cf_key_id: str = Form(""),
):
    is_dry_run = dry_run == "true"
    user, _ = check_tab_permission(request, required_tab="csv", require_write=(not is_dry_run))
    sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    cf_token = (sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN

    token_pool: list[str] = []
    if cf_token:
        token_pool.append(cf_token)
    try:
        extra_toks = json.loads(tokens_json or "[]")
        if isinstance(extra_toks, list):
            for t in extra_toks:
                ts = str(t or "").strip()
                if ts and ts not in token_pool:
                    token_pool.append(ts)
    except Exception:
        pass

    if not token_pool:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare API Token'})}\n\n"
        return sse_response(err_stream())

    if csv_file is not None and getattr(csv_file, "filename", ""):
        raw = (await csv_file.read()).decode("utf-8-sig", errors="replace")
        source_label = csv_file.filename or "upload.csv"
    else:
        raw = (csv_text or "").lstrip("\ufeff")
        source_label = "pasted_csv"

    reader = csv.DictReader(io.StringIO(raw))
    rows = [
        {str(k or "").strip().lower(): v for k, v in r.items()}
        for r in reader
        if (r.get("domain") or r.get("Domain") or "").strip()
    ]
    if not rows:
        async def err_empty():
            err_obj = {"error": "No CSV rows with a valid 'domain' column found."}
            yield f"data: {json.dumps(err_obj)}\n\n"
        return sse_response(err_empty())

    import threading as _csv_threading
    sessions_and_caches = [(create_session(tok), {}) for tok in token_pool]
    cache_lock = _csv_threading.Lock()
    log_activity(user, "bulk_csv_run", "csv_rows", str(len(rows)), source_label)

    def _expand_csv_vars(val: str, root: str) -> str:
        if not val:
            return ""
        return re.sub(r"\{(?:domain|root)\}|\[(?:domain|root)\]", root, val, flags=re.I)

    def _find_csv_zone(root: str):
        with cache_lock:
            for sess, cache_map in sessions_and_caches:
                zid, acc_name = get_zone_cached(sess, root, cache_map)
                if zid:
                    return sess, zid, acc_name
        return None, None, "-"

    def work(idx: int, total: int, row: dict) -> dict:
        raw_dom = (row.get("domain") or "").strip().lower()
        dom = raw_dom.removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0].rstrip(".")
        root, _ = extract_root_and_sub(dom)
        try:
            dom_session, zone_id, acc = _find_csv_zone(root)
            if not zone_id or dom_session is None:
                return {"index": idx, "total": total, "domain": dom, "account": "-", "target": "CSV Row", "result": _zone_missing_msg(*[c for _, c in sessions_and_caches]), "extra": "-", "ok": False}

            act = (row.get("action") or "replace").strip().lower()
            rt = (row.get("type") or "A").strip().upper()
            nm = _expand_csv_vars((row.get("name") or "@").strip(), root)
            cnt = _expand_csv_vars((row.get("content") or "").strip(), root)
            prx = str(row.get("proxied") or "").strip().lower() in ("true", "1", "yes")
            prio = int(row["priority"]) if str(row.get("priority") or "").strip().isdigit() else None
            ttl_v = int(row["ttl"]) if str(row.get("ttl") or "").strip().isdigit() else 1
            ssl_v = (row.get("ssl_mode") or "").strip().lower()

            norm_cnt_low = _normalize_txt_content(cnt).lower()
            is_spf_row = (
                rt == "SPF"
                or act in ("merge_spf", "spf_merge")
                or (rt == "TXT" and (norm_cnt_low.startswith("v=spf1") or "v=spf1" in norm_cnt_low))
            )

            if is_dry_run:
                dry_act = "merge SPF into TXT" if (is_spf_row and act != "delete") else act
                disp_rt = "TXT (SPF)" if is_spf_row else rt
                return {
                    "index": idx,
                    "total": total,
                    "domain": dom,
                    "account": acc,
                    "target": f"{disp_rt} ({nm})",
                    "result": f"[DRY-RUN] Would {dry_act}: {cnt or 'ALL'}",
                    "extra": f"Proxied: {prx} • TTL: {ttl_v}" + (f" • SSL: {ssl_v}" if ssl_v else ""),
                    "ok": True,
                }

            if is_spf_row and act != "delete":
                ok, msg = smart_merge_spf_record(dom_session, zone_id, root, nm, cnt, ttl_v)
                display_type = "TXT (SPF)"
            else:
                exec_rt = "TXT" if rt == "SPF" else rt
                ok, msg = manage_dns_record(dom_session, zone_id, root, act, exec_rt, nm, cnt, prx, prio, ttl_v)
                display_type = exec_rt

            extra = _apply_optional_csv_ssl(dom_session, zone_id, ssl_v) if ok else "-"

            return {
                "index": idx,
                "total": total,
                "domain": dom,
                "account": acc,
                "target": f"{display_type} ({nm})",
                "result": msg,
                "extra": extra,
                "ok": ok,
            }
        except Exception as exc:
            return {"index": idx, "total": total, "domain": dom, "account": "-", "target": "CSV Row", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, rows, work, concurrency=6))


# ==========================================
# TAB 3: SSL & CACHE PURGE (UNLIMITED)
# ==========================================
@app.post("/api/bulk-zone-settings")
async def bulk_zone_settings(
    request: Request,
    domains_text: str = Form(""),
    ssl_mode: str = Form(""),
    always_https: str = Form(""),
    auto_https_rewrites: str = Form(""),
    purge_cache: str = Form(""),
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="ssl", require_write=True)
    sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    cf_token = (sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    if not cf_token:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare API Token'})}\n\n"
        return sse_response(err_stream())

    domains = [d.strip().lower() for d in domains_text.splitlines() if d.strip()]
    session = create_session(cf_token)
    cache = {}
    log_activity(user, "bulk_ssl_cache_run", "domains", str(len(domains)), f"ssl={ssl_mode}, purge={purge_cache}")

    def _cf_call(method: str, url: str, payload: dict) -> tuple[bool, str]:
        """Run one Cloudflare call; on failure return Cloudflare's own reason (code + message) plus a fix hint."""
        try:
            resp = session.request(method, url, json=payload, timeout=TIMEOUT)
        except Exception as exc:
            return False, f"network error: {str(exc)[:80]}"
        try:
            body = resp.json()
        except Exception:
            body = {}
        if body.get("success"):
            return True, ""
        errs = body.get("errors") or []
        codes = {int(e.get("code") or 0) for e in errs if isinstance(e, dict)}
        msg = "; ".join(f"{e.get('message', '')} ({e.get('code')})" for e in errs if isinstance(e, dict))[:160]
        if not msg:
            msg = f"HTTP {resp.status_code}"
        if resp.status_code == 403 or codes & {9109, 10000, 10001, 9106}:
            hint = "token lacks Zone Settings: Edit" if "purge_cache" not in url else "token lacks Cache Purge: Purge"
            msg = f"{msg} → {hint}"
        elif resp.status_code == 429 or 10429 in codes or 971 in codes:
            msg = f"{msg} → Cloudflare rate limit, retry in a few minutes"
        return False, msg

    def work(idx: int, total: int, dom: str) -> dict:
        root, _ = extract_root_and_sub(dom)
        try:
            zone_id, acc = get_zone_cached(session, root, cache)
            if not zone_id:
                return {"index": idx, "total": total, "domain": dom, "account": "-", "target": "SSL/Cache", "result": _zone_missing_msg(cache), "extra": "-", "ok": False}

            base = f"https://api.cloudflare.com/client/v4/zones/{zone_id}"
            steps = []
            if ssl_mode:
                steps.append(("SSL", ssl_mode, "PATCH", f"{base}/settings/ssl", {"value": ssl_mode}))
            if always_https:
                steps.append(("HTTPS", always_https, "PATCH", f"{base}/settings/always_use_https", {"value": always_https}))
            if auto_https_rewrites:
                steps.append(("Rewrites", auto_https_rewrites, "PATCH", f"{base}/settings/automatic_https_rewrites", {"value": auto_https_rewrites}))
            if purge_cache == "true":
                steps.append(("Purge", "", "POST", f"{base}/purge_cache", {"purge_everything": True}))

            updates, reasons = [], []
            ok_all = True
            for label, val, method, url, payload in steps:
                ok, why = _cf_call(method, url, payload)
                if ok:
                    updates.append("Cache Purged" if label == "Purge" else f"{label}={val}")
                else:
                    updates.append(f"{label} Err")
                    if why not in reasons:
                        reasons.append(why)
                    if label == "SSL":
                        ok_all = False
            result = ", ".join(updates) or "No Changes Selected"
            if reasons:
                result += " • " + " | ".join(reasons)
            return {"index": idx, "total": total, "domain": dom, "account": acc, "target": "Zone SSL/Cache", "result": result, "extra": "-", "ok": ok_all}
        except Exception as exc:
            return {"index": idx, "total": total, "domain": dom, "account": "-", "target": "SSL/Cache", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, domains, work, concurrency=6))


# ==========================================
# TAB 4: BULK REDIRECTS (UNLIMITED)
# ==========================================
@app.post("/api/bulk-redirect")
async def bulk_redirect(
    request: Request,
    domains_text: str = Form(""),
    redirect_preset: str = Form("root_to_subdomain"),
    subdomain_prefix: str = Form("www"),
    target_url: str = Form(""),
    status_code: int = Form(301),
    preserve_path: str = Form(""),
    ensure_proxied_root: str = Form(""),
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="redir", require_write=True)
    sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    cf_token = (sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    if not cf_token:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare API Token'})}\n\n"
        return sse_response(err_stream())

    domains = [d.strip().lower() for d in domains_text.splitlines() if d.strip()]
    session = create_session(cf_token)
    cache = {}
    log_activity(user, "bulk_redirect_run", "domains", str(len(domains)), f"preset={redirect_preset}, code={status_code}")

    def work(idx: int, total: int, dom: str) -> dict:
        root, _ = extract_root_and_sub(dom)
        try:
            zone_id, acc = get_zone_cached(session, root, cache)
            if not zone_id:
                return {"index": idx, "total": total, "domain": root, "account": "-", "target": "Redirect", "result": _zone_missing_msg(cache), "extra": "-", "ok": False}

            if ensure_proxied_root == "true":
                manage_dns_record(session, zone_id, root, "add_if_missing", "A", "@", "192.0.2.1", proxied=True)

            if redirect_preset == "root_to_subdomain":
                sub = subdomain_prefix.strip().strip(".") or "www"
                src_pattern = f"{root}/*"
                dest = f"https://{sub}.{root}/$1" if preserve_path == "true" else f"https://{sub}.{root}/"
            else:
                src_pattern = f"*{root}/*"
                raw_dest = target_url.strip().replace("{domain}", root)
                if not raw_dest.startswith("http"):
                    raw_dest = f"https://{raw_dest}"
                dest = f"{raw_dest.rstrip('/')}/$2" if (preserve_path == "true" and "$2" not in raw_dest) else raw_dest

            pr_payload = {
                "targets": [{"target": "url", "constraint": {"operator": "matches", "value": src_pattern}}],
                "actions": [{"id": "forwarding_url", "value": {"url": dest, "status_code": int(status_code)}}],
                "priority": 1,
                "status": "active",
            }
            r = session.post(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/pagerules", json=pr_payload, timeout=TIMEOUT).json()
            ok = r.get("success", False)
            msg = f"{status_code} → {dest}" if ok else (r.get("errors") or [{}])[0].get("message", "Page Rule Failed")
            return {"index": idx, "total": total, "domain": root, "account": acc, "target": src_pattern, "result": msg, "extra": "-", "ok": ok}
        except Exception as exc:
            return {"index": idx, "total": total, "domain": dom, "account": "-", "target": "Redirect", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, domains, work, concurrency=6))


# ==========================================
# TAB 5: ZONE PROVISIONING & NS FETCHER (UNLIMITED)
# ==========================================
@app.post("/api/bulk-provision")
async def bulk_provision(
    request: Request,
    domains_text: str = Form(""),
    account_id: str = Form(""),
    mode: str = Form("create_and_fetch"),
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="prov", require_write=(mode != "fetch_only"))
    sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    cf_token = (sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    if not cf_token:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare API Token'})}\n\n"
        return sse_response(err_stream())

    domains = [d.strip().lower() for d in domains_text.splitlines() if d.strip()]
    session = create_session(cf_token)
    log_activity(user, "bulk_provision_run", "domains", str(len(domains)), f"mode={mode}")

    def work(idx: int, total: int, dom: str) -> dict:
        root, _ = extract_root_and_sub(dom)
        try:
            r = session.get("https://api.cloudflare.com/client/v4/zones", params={"name": root}, timeout=TIMEOUT).json()
            zones = r.get("result", []) if r.get("success") else []
            if zones:
                active_zones = [z for z in zones if z.get("status") == "active"]
                z = active_zones[0] if active_zones else zones[0]
                ns = ", ".join(z.get("name_servers", []))
                acc = z.get("account", {}).get("name", "-")
                return {"index": idx, "total": total, "domain": root, "account": acc, "target": "Existing Zone", "result": ns or "No NS", "extra": z.get("status", "-"), "ok": True}

            if mode == "fetch_only":
                return {"index": idx, "total": total, "domain": root, "account": "-", "target": "Fetch NS", "result": "Zone Not Found", "extra": "-", "ok": False}

            if not account_id:
                return {"index": idx, "total": total, "domain": root, "account": "-", "target": "Create Zone", "result": "Select Target Account First", "extra": "-", "ok": False}

            cr = session.post(
                "https://api.cloudflare.com/client/v4/zones",
                json={"name": root, "account": {"id": account_id}, "jump_start": False, "type": "full"},
                timeout=TIMEOUT,
            ).json()
            if cr.get("success"):
                z = cr["result"]
                ns = ", ".join(z.get("name_servers", []))
                acc = z.get("account", {}).get("name", "-")
                return {"index": idx, "total": total, "domain": root, "account": acc, "target": "Created Zone", "result": ns, "extra": "Pending NS", "ok": True}

            err_msg = (cr.get("errors") or [{}])[0].get("message", "Create Zone Failed")
            return {"index": idx, "total": total, "domain": root, "account": "-", "target": "Create Zone", "result": err_msg, "extra": "-", "ok": False}
        except Exception as exc:
            return {"index": idx, "total": total, "domain": dom, "account": "-", "target": "Provision", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, domains, work, concurrency=6))


# ==========================================
# TAB 6: DNS AUDITOR & BACKUP (UNLIMITED)
# ==========================================
@app.post("/api/bulk-audit")
async def bulk_audit(
    request: Request,
    domains_text: str = Form(""),
    filter_type: str = Form(""),
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="audit")
    sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    cf_token = (sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    if not cf_token:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare API Token'})}\n\n"
        return sse_response(err_stream())

    domains = [d.strip().lower() for d in domains_text.splitlines() if d.strip()]
    session = create_session(cf_token)
    cache = {}
    log_activity(user, "bulk_audit_run", "domains", str(len(domains)), f"filter={filter_type or 'ALL'}")

    def work(idx: int, total: int, dom: str) -> dict:
        root, _ = extract_root_and_sub(dom)
        try:
            zone_id, acc = get_zone_cached(session, root, cache)
            if not zone_id:
                return {"index": idx, "total": total, "domain": root, "account": "-", "target": "DNS Audit", "result": _zone_missing_msg(cache), "extra": "-", "ok": False}

            params = {"per_page": 200}
            if filter_type:
                params["type"] = filter_type
            r = session.get(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records", params=params, timeout=TIMEOUT).json()
            recs = r.get("result", []) if r.get("success") else []
            summary = " | ".join(
                f"{rec['type']} {rec['name']}→{rec['content']}{'(P)' if rec.get('proxied') else ''}"
                for rec in recs
            ) or "No matching records"

            return {"index": idx, "total": total, "domain": root, "account": acc, "target": f"{len(recs)} Records", "result": summary, "extra": filter_type or "ALL", "ok": True}
        except Exception as exc:
            return {"index": idx, "total": total, "domain": dom, "account": "-", "target": "DNS Audit", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, domains, work, concurrency=6))


# ==========================================
# TAB 7: DYNADOT -> CLOUDFLARE MIGRATION (UNLIMITED)
# ==========================================
@app.post("/api/dynadot-sync")
async def dynadot_sync(
    request: Request,
    domains_text: str = Form(""),
    account_id: str = Form(""),
    ns_mode: str = Form("auto_dynadot"),
    manual_nameservers: str = Form(""),
    dynadot_key: str = Form(""),
    dyna_key_id: str = Form(""),
    ssl_mode: str = Form("flexible"),
    always_https: str = Form("on"),
    auto_https_rewrites: str = Form(""),
    security_level: str = Form(""),
    dyna_renew: str = Form(""),
    import_dynadot_dns: str = Form(""),
    trigger_activation_check: str = Form(""),
    add_custom_records: str = Form(""),
    custom_records_json: str = Form("[]"),
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="dyna", require_write=True)
    cf_sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    d_sec, _ = resolve_saved_key_secret(user, "dynadot", dyna_key_id, {"key": dynadot_key})
    cf_token = (cf_sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    d_key = (d_sec.get("key") or dynadot_key or "").strip() or DEFAULT_DYNADOT_KEY

    mode = (ns_mode or "auto_dynadot").strip().lower()
    if mode not in ("auto_dynadot", "cf_only_manual_ns", "manual_ns_to_dynadot"):
        mode = "auto_dynadot"
    manual_ns_list = [x.strip().lower() for x in re.split(r"[\s,;]+", manual_nameservers or "") if x.strip()]

    session = create_session(cf_token) if cf_token else None

    if session and not account_id and mode in ("auto_dynadot", "cf_only_manual_ns"):
        try:
            ar = session.get("https://api.cloudflare.com/client/v4/accounts", params={"per_page": 10}, timeout=TIMEOUT).json()
            if ar.get("success") and ar.get("result"):
                account_id = str(ar["result"][0].get("id") or "").strip()
            if not account_id:
                zr0 = session.get("https://api.cloudflare.com/client/v4/zones", params={"per_page": 20}, timeout=TIMEOUT).json()
                for z0 in (zr0.get("result") or []):
                    aid0 = str((z0.get("account") or {}).get("id") or "").strip()
                    if aid0:
                        account_id = aid0
                        break
        except Exception:
            pass

    if mode == "cf_only_manual_ns":
        if not cf_token or not account_id:
            async def err_stream():
                yield f"data: {json.dumps({'error': 'Missing Cloudflare Token or Target CF Account'})}\n\n"
            return sse_response(err_stream())
    elif mode == "manual_ns_to_dynadot":
        if not d_key:
            async def err_stream():
                yield f"data: {json.dumps({'error': 'Missing Dynadot API Key for pushing manual nameservers'})}\n\n"
            return sse_response(err_stream())
        if len(manual_ns_list) < 2:
            async def err_stream():
                yield f"data: {json.dumps({'error': 'Enter at least 2 Manual Nameservers (e.g. ns1..., ns2...)'})}\n\n"
            return sse_response(err_stream())
    else:
        if not cf_token or not d_key or not account_id:
            async def err_stream():
                yield f"data: {json.dumps({'error': 'Missing Cloudflare Token, Target Account, or Dynadot API Key'})}\n\n"
            return sse_response(err_stream())

    domains = [d.strip().lower() for d in domains_text.splitlines() if d.strip()]
    custom_recs = json.loads(custom_records_json or "[]")
    log_activity(user, "dynadot_sync_run", "domains", str(len(domains)), f"acc={account_id}|mode={mode}")

    def work(idx: int, total: int, dom: str) -> dict:
        root, _ = extract_root_and_sub(dom)
        try:
            zone_id = ""
            acc = "-"
            ns_list: list[str] = []
            zone_created = False

            if session and (mode != "manual_ns_to_dynadot" or account_id):
                zr = session.get("https://api.cloudflare.com/client/v4/zones", params={"name": root}, timeout=TIMEOUT).json()
                if zr.get("success") and zr.get("result"):
                    zones = zr["result"]
                    active_zones = [z for z in zones if z.get("status") == "active"]
                    z = active_zones[0] if active_zones else zones[0]
                else:
                    if not account_id:
                        return {"index": idx, "total": total, "domain": root, "account": "-", "target": "CF Zone", "result": "Missing Target CF Account", "extra": "-", "ok": False}
                    cr = session.post(
                        "https://api.cloudflare.com/client/v4/zones",
                        json={"name": root, "account": {"id": account_id}, "jump_start": False, "type": "full"},
                        timeout=TIMEOUT,
                    ).json()
                    if not cr.get("success"):
                        err_msg = (cr.get("errors") or [{}])[0].get("message", "Zone Create Failed")
                        return {"index": idx, "total": total, "domain": root, "account": "-", "target": "CF Zone", "result": err_msg, "extra": "-", "ok": False}
                    z = cr["result"]
                    zone_created = True

                zone_id = z["id"]
                acc = z.get("account", {}).get("name", "-")
                ns_list = z.get("name_servers", [])

                if import_dynadot_dns == "true" and d_key:
                    dr = SHARED_HTTP.get(
                        "https://api.dynadot.com/api3.json",
                        params={"key": d_key, "command": "get_dns", "domain": root},
                        timeout=TIMEOUT,
                    ).json()
                    main_recs = dr.get("GetDnsResponse", {}).get("GetDns", {}).get("MainDomains", [])
                    for m in main_recs:
                        if str(m.get("RecordType", "")).upper() == "A" and m.get("Value"):
                            manage_dns_record(session, zone_id, root, "add_if_missing", "A", "@", m["Value"], proxied=True)

                if ssl_mode:
                    session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/ssl", json={"value": ssl_mode}, timeout=TIMEOUT)
                if always_https:
                    session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/always_use_https", json={"value": always_https}, timeout=TIMEOUT)
                if auto_https_rewrites:
                    session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/automatic_https_rewrites", json={"value": auto_https_rewrites}, timeout=TIMEOUT)
                if security_level:
                    session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/security_level", json={"value": security_level}, timeout=TIMEOUT)

                if add_custom_records == "true":
                    for rec in custom_recs:
                        cnt = str(rec.get("content", "")).replace("{domain}", root)
                        nm = str(rec.get("name", "@")).replace("{domain}", root)
                        prio = int(rec["priority"]) if str(rec.get("priority", "")).strip().isdigit() else None
                        manage_dns_record(session, zone_id, root, "replace", rec.get("type", "A"), nm, cnt, bool(rec.get("proxied")), prio)

                if trigger_activation_check == "true":
                    session.put(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/activation_check", timeout=TIMEOUT)

            if mode == "cf_only_manual_ns":
                ns_text = ", ".join(ns_list) if ns_list else "(No CF nameservers returned)"
                action_lbl = "Added to CF (Add NS Manually)" if zone_created else "CF Zone Ready (Add NS Manually)"
                return {
                    "index": idx, "total": total, "domain": root, "account": acc,
                    "target": ns_text,
                    "nameservers": ns_list,
                    "ns1": ns_list[0] if len(ns_list) > 0 else "",
                    "ns2": ns_list[1] if len(ns_list) > 1 else "",
                    "result": action_lbl,
                    "extra": f"Manual NS • SSL: {ssl_mode or 'unchanged'}", "ok": bool(ns_list),
                }

            target_ns = manual_ns_list if mode == "manual_ns_to_dynadot" else ns_list
            ns_params = {"key": d_key, "command": "set_ns", "domain": root}
            for i, ns in enumerate(target_ns):
                ns_params[f"ns{i}"] = ns
            ns_resp = SHARED_HTTP.get("https://api.dynadot.com/api3.json", params=ns_params, timeout=TIMEOUT).json()
            ns_ok = ns_resp.get("SetNsResponse", {}).get("Status") == "success"

            if dyna_renew in ("auto", "donot") and d_key:
                SHARED_HTTP.get(
                    "https://api.dynadot.com/api3.json",
                    params={"key": d_key, "command": "set_renew_option", "domain": root, "renew_option": dyna_renew},
                    timeout=TIMEOUT,
                )

            ok_msg = "Manual NS Set in Dynadot" if mode == "manual_ns_to_dynadot" else "Dynadot NS Synced → Cloudflare"
            return {
                "index": idx, "total": total, "domain": root, "account": acc,
                "target": ", ".join(target_ns),
                "nameservers": target_ns,
                "ns1": target_ns[0] if len(target_ns) > 0 else "",
                "ns2": target_ns[1] if len(target_ns) > 1 else "",
                "result": ok_msg if ns_ok else f"Dynadot NS Warning: {ns_resp}",
                "extra": f"SSL: {ssl_mode or 'unchanged'}", "ok": ns_ok,
            }
        except Exception as exc:
            return {"index": idx, "total": total, "domain": root, "account": "-", "target": "Dynadot Sync", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, domains, work, concurrency=6))
    # ==========================================
# S3 WEBSITE GENERATORS (AI PROMPT, REF URL, VERTICAL)
# ==========================================
PALETTES = [
    {"bg": "#0f172a", "surface": "#1e293b", "accent": "#f97316", "text": "#f8fafc", "muted": "#cbd5e1", "hero_grad": "linear-gradient(135deg,#0f172a 0%,#1e293b 100%)"},
    {"bg": "#090d16", "surface": "#131b2e", "accent": "#38bdf8", "text": "#f8fafc", "muted": "#cbd5e1", "hero_grad": "linear-gradient(135deg,#090d16 0%,#0f294a 100%)"},
    {"bg": "#0c1412", "surface": "#152420", "accent": "#10b981", "text": "#f8fafc", "muted": "#d1fae5", "hero_grad": "linear-gradient(135deg,#0c1412 0%,#13382e 100%)"},
    {"bg": "#14110f", "surface": "#26201c", "accent": "#f59e0b", "text": "#fffbeb", "muted": "#fde68a", "hero_grad": "linear-gradient(135deg,#14110f 0%,#362714 100%)"},
    {"bg": "#130f1c", "surface": "#221a33", "accent": "#a855f7", "text": "#faf5ff", "muted": "#e9d5ff", "hero_grad": "linear-gradient(135deg,#130f1c 0%,#2e1b4b 100%)"},
    {"bg": "#f8fafc", "surface": "#ffffff", "accent": "#2563eb", "text": "#0f172a", "muted": "#475569", "hero_grad": "linear-gradient(135deg,#eff6ff 0%,#ffffff 100%)"},
]

VERTICAL_BLUEPRINTS = {
    "finance": {
        "label": "Finance & Lending",
        "tagline": "Structured Capital & Commercial Lending Solutions",
        "lead": "Transparent funding programs, fast underwriting workflows, and dedicated advisory support tailored for growing businesses.",
        "cta": "Explore Funding Options",
        "cards": [
            ("Working Capital Lines", "Flexible revolving credit facilities structured around your operating cash flow and seasonal cycles."),
            ("Equipment & Expansion Financing", "Predictable fixed-term financing to acquire commercial assets without tying up liquid reserves."),
            ("Dedicated Underwriting Desk", "Direct specialist review with clear milestone timelines and straightforward documentation."),
        ],
        "steps": [
            ("1. Initial Assessment", "Share basic operational metrics and funding goals for rapid preliminary sizing."),
            ("2. Structured Terms", "Review transparent rate schedules, repayment terms, and zero-surprise covenants."),
            ("3. Fast Disbursement", "Complete streamlined verification and receive funds directly to your operating account."),
        ],
    },
    "insurance": {
        "label": "Insurance",
        "tagline": "Comprehensive Commercial & Personal Risk Protection",
        "lead": "Tailored policy coverage, proactive risk assessments, and responsive claims advocacy built to protect what matters most.",
        "cta": "Request Coverage Review",
        "cards": [
            ("Commercial Liability & Property", "End-to-end protection for business operations, commercial facilities, and equipment assets."),
            ("Tailored Policy Structuring", "Side-by-side carrier comparisons to eliminate coverage gaps while optimizing annual premiums."),
            ("Responsive Claims Support", "Dedicated policy specialists guiding documentation and resolution from first notice to settlement."),
        ],
        "steps": [
            ("1. Risk Profile Review", "Identify operational exposures, compliance mandates, and existing policy overlaps."),
            ("2. Multi-Carrier Quote", "Compare vetted coverage tiers with transparent deductibles and policy limits."),
            ("3. Active Policy Management", "Instant certificates of insurance and annual renewal optimization."),
        ],
    },
    "tech": {
        "label": "Tech & Software",
        "tagline": "Cloud Infrastructure, Automation & Modern Software Engineering",
        "lead": "Resilient cloud architectures, API integrations, and high-throughput operational software built for modern teams.",
        "cta": "Explore Platform Architecture",
        "cards": [
            ("Cloud-Native Engineering", "Scalable microservices, automated CI/CD pipelines, and fault-tolerant infrastructure deployments."),
            ("Workflow & API Automation", "Connect mission-critical data systems with real-time webhooks, telemetry, and zero-downtime sync."),
            ("Security & Compliance First", "End-to-end encryption, strict access isolation, and continuous observability across environments."),
        ],
        "steps": [
            ("1. Architecture Audit", "Map current system bottlenecks, latency hotspots, and integration requirements."),
            ("2. Modular Deployment", "Ship production-ready components with automated testing and instant rollback safety."),
            ("3. 24/7 Telemetry", "Monitor uptime, throughput, and security posture from a unified operational view."),
        ],
    },
    "healthcare": {
        "label": "Healthcare",
        "tagline": "Patient-Centered Care Coordination & Clinical Services",
        "lead": "Accessible health resources, modern care pathways, and clear patient communication designed for better outcomes.",
        "cta": "View Care Services",
        "cards": [
            ("Preventive & Primary Care", "Comprehensive wellness screenings, chronic condition management, and personalized care plans."),
            ("Streamlined Patient Access", "Clear scheduling, digital intake guidance, and coordinated specialist referrals."),
            ("Evidence-Based Standards", "Clinical protocols grounded in current medical research and compassionate patient support."),
        ],
        "steps": [
            ("1. Care Consultation", "Discuss health history, preventive goals, and diagnostic priorities with our care team."),
            ("2. Personalized Plan", "Receive a structured care roadmap with clear follow-up milestones."),
            ("3. Ongoing Support", "Continuous care coordination and direct portal communication."),
        ],
    },
    "legal": {
        "label": "Legal & Notary",
        "tagline": "Precision Document Execution, Notary & Compliance Services",
        "lead": "Dependable notarization, corporate filings, and structured legal documentation handled with strict confidentiality.",
        "cta": "Schedule Document Review",
        "cards": [
            ("Certified Notary & Apostille", "Accurate verification, witnessing, and authentication for domestic and international documents."),
            ("Corporate & Commercial Filings", "Entity formation records, operating agreements, and regulatory compliance documentation."),
            ("Confidential Handling", "Strict chain-of-custody standards and prompt turnaround for time-sensitive signings."),
        ],
        "steps": [
            ("1. Document Check", "Verify identification requirements, witness rules, and jurisdictional formatting."),
            ("2. Formal Execution", "Complete in-person or scheduled signing with full statutory compliance."),
            ("3. Certified Delivery", "Receive properly sealed originals and digital confirmation records."),
        ],
    },
    "consulting": {
        "label": "Consulting",
        "tagline": "Strategic Operations, Growth & Advisory Consulting",
        "lead": "Actionable operational frameworks, market analysis, and hands-on execution support for measurable business growth.",
        "cta": "Book Strategy Overview",
        "cards": [
            ("Operational Optimization", "Streamline core workflows, reduce overhead, and establish clear KPI accountability."),
            ("Market & Growth Strategy", "Data-backed expansion roadmaps, pricing architecture, and customer acquisition systems."),
            ("Executive Advisory", "Pragmatic guidance from diagnosis through full team implementation."),
        ],
        "steps": [
            ("1. Diagnostic Discovery", "Benchmark current performance, unit economics, and operational bottlenecks."),
            ("2. Roadmap Design", "Prioritize high-leverage initiatives with clear 30-60-90 day milestones."),
            ("3. Guided Execution", "Implement systems alongside your leadership team with measurable tracking."),
        ],
    },
}


def _pick_palette(domain: str) -> dict:
    idx = sum(ord(c) for c in domain.lower()) % len(PALETTES)
    return PALETTES[idx]


def _brand_from_domain(domain: str) -> str:
    root = domain.lower().strip().split(".")[0]
    words = [w.capitalize() for w in re.split(r"[-_]+", root) if w]
    return " ".join(words) if words else domain


def _resolve_vertical_key(domain: str, site_vertical: str) -> str:
    clean_v = (site_vertical or "auto").strip().lower()
    if clean_v in VERTICAL_BLUEPRINTS:
        return clean_v
    d = domain.lower()
    if any(k in d for k in ("fin", "fund", "capital", "wealth", "lend", "loan", "invest", "pay", "bank")):
        return "finance"
    if any(k in d for k in ("insure", "assurance", "cover", "guard", "policy", "shield")):
        return "insurance"
    if any(k in d for k in ("health", "med", "care", "bio", "clinic", "vital", "wellness")):
        return "healthcare"
    if any(k in d for k in ("law", "legal", "notary", "attorney", "advocate", "custody", "trust")):
        return "legal"
    if any(k in d for k in ("tech", "soft", "cloud", "ai", "cyber", "app", "data", "nova", "pulse")):
        return "tech"
    return "consulting"


def _fetch_reference_summary(reference_url: str) -> dict:
    summary = {
        "url": (reference_url or "").strip(),
        "host": "",
        "title": "",
        "description": "",
        "accent_color": "",
        "nav_items": [],
        "headings": [],
        "snippets": [],
    }
    if not summary["url"]:
        return summary
    normalized = summary["url"] if summary["url"].startswith(("http://", "https://")) else f"https://{summary['url']}"
    parsed = urlparse(normalized)
    summary["host"] = parsed.netloc or summary["url"]
    try:
        resp = SHARED_HTTP.get(
            parsed.geturl(),
            timeout=12,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            },
        )
        if resp.ok and resp.text:
            theme_match = re.search(r'<meta[^>]+name=["\']theme-color["\'][^>]+content=["\'](#[0-9a-fA-F]{3,6})["\']', resp.text, flags=re.I)
            if theme_match:
                summary["accent_color"] = theme_match.group(1)
            else:
                hex_colors = re.findall(r"#([0-9a-fA-F]{6})\b", resp.text)
                for hx in hex_colors:
                    if hx.lower() not in ("ffffff", "000000", "f8fafc", "0f172a", "111827", "e2e8f0", "cbd5e1"):
                        summary["accent_color"] = f"#{hx}"
                        break

            raw_html = re.sub(r"<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", resp.text, flags=re.I | re.S)

            title_match = re.search(r"<title[^>]*>(.*?)</title>", raw_html, flags=re.I | re.S)
            if title_match:
                summary["title"] = re.sub(r"\s+", " ", html.unescape(title_match.group(1))).strip()[:120]

            desc_match = re.search(
                r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']',
                raw_html,
                flags=re.I | re.S,
            )
            if desc_match:
                summary["description"] = re.sub(r"\s+", " ", html.unescape(desc_match.group(1))).strip()[:240]

            nav_block = re.search(r"<(nav|header)[^>]*>(.*?)</\1>", raw_html, flags=re.I | re.S)
            if nav_block:
                links = re.findall(r"<a[^>]*>(.*?)</a>", nav_block.group(2), flags=re.I | re.S)
                for l in links:
                    txt = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", html.unescape(l))).strip()
                    if 2 <= len(txt) <= 26 and txt.lower() not in [x.lower() for x in summary["nav_items"]]:
                        summary["nav_items"].append(txt)
                summary["nav_items"] = summary["nav_items"][:5]

            h_matches = re.findall(r"<h[1-3][^>]*>(.*?)</h[1-3]>", raw_html, flags=re.I | re.S)
            for h in h_matches:
                txt = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", html.unescape(h))).strip()
                if len(txt) >= 4 and txt.lower() not in [x.lower() for x in summary["headings"]]:
                    summary["headings"].append(txt[:95])
                if len(summary["headings"]) >= 8:
                    break

            p_matches = re.findall(r"<p[^>]*>(.*?)</p>", raw_html, flags=re.I | re.S)
            for p in p_matches:
                txt = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", html.unescape(p))).strip()
                if len(txt) >= 35 and txt not in summary["snippets"]:
                    summary["snippets"].append(txt[:200])
                if len(summary["snippets"]) >= 6:
                    break
    except Exception:
        pass
    return summary


def _render_rich_responsive_html(
    domain: str,
    brand_name: str,
    vertical_label: str,
    headline: str,
    subheadline: str,
    cta_label: str,
    nav_items: list,
    feature_cards: list,
    process_steps: list,
    palette: dict,
) -> str:
    safe_brand = html.escape(brand_name)
    safe_domain = html.escape(domain)
    safe_vertical = html.escape(vertical_label)
    safe_headline = html.escape(headline)
    safe_subheadline = html.escape(subheadline)
    safe_cta = html.escape(cta_label)
    support_email = html.escape(f"support@{domain}")

    nav_links = nav_items[:4] if nav_items else ["Overview", "Solutions", "Process", "Contact"]
    anchors = ["#overview", "#solutions", "#process", "#contact"]
    nav_html = "".join(
        f'<a href="{anchors[i % len(anchors)]}">{html.escape(label)}</a>'
        for i, label in enumerate(nav_links)
    )

    cards_html = "".join(
        f"""
        <article class="card">
          <div class="card-num">0{i}</div>
          <h3>{html.escape(title)}</h3>
          <p>{html.escape(body)}</p>
        </article>
        """
        for i, (title, body) in enumerate(feature_cards, 1)
    )

    steps_html = "".join(
        f"""
        <div class="step">
          <h4>{html.escape(st_title)}</h4>
          <p>{html.escape(st_body)}</p>
        </div>
        """
        for st_title, st_body in process_steps
    )

    is_light = palette["bg"].lower() == "#f8fafc"
    border_col = "rgba(15,23,42,0.1)" if is_light else "rgba(255,255,255,0.1)"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{safe_brand} — {safe_vertical}</title>
  <style>
    :root {{
      --bg: {palette["bg"]};
      --surface: {palette["surface"]};
      --accent: {palette["accent"]};
      --text: {palette["text"]};
      --muted: {palette["muted"]};
      --border: {border_col};
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    html {{ scroll-behavior: smooth; }}
    body {{
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.65;
    }}
    .wrap {{ max-width: 1140px; margin: 0 auto; padding: 0 1.5rem; }}
    header {{
      border-bottom: 1px solid var(--border);
      padding: 1.15rem 0;
      position: sticky;
      top: 0;
      background: var(--bg);
      z-index: 20;
    }}
    .nav-bar {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
    }}
    .brand {{ font-size: 1.3rem; font-weight: 800; color: var(--accent); letter-spacing: -0.02em; }}
    nav a {{
      color: var(--muted);
      text-decoration: none;
      margin-left: 1.35rem;
      font-size: 0.95rem;
      font-weight: 500;
    }}
    nav a:hover {{ color: var(--accent); }}
    .hero {{
      background: {palette["hero_grad"]};
      border-bottom: 1px solid var(--border);
      padding: 4.5rem 0 4rem;
    }}
    .badge {{
      display: inline-block;
      padding: 0.3rem 0.85rem;
      border-radius: 999px;
      border: 1px solid var(--accent);
      color: var(--accent);
      font-size: 0.78rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      margin-bottom: 1.1rem;
    }}
    h1 {{ font-size: clamp(2.1rem, 4.2vw, 3.4rem); line-height: 1.12; margin-bottom: 1.1rem; max-width: 820px; }}
    .lead {{ max-width: 720px; color: var(--muted); font-size: 1.12rem; margin-bottom: 1.75rem; }}
    .cta-row {{ display: flex; flex-wrap: wrap; gap: 0.85rem; }}
    .btn-primary {{
      background: var(--accent);
      color: #ffffff;
      padding: 0.78rem 1.45rem;
      border-radius: 10px;
      text-decoration: none;
      font-weight: 700;
      font-size: 0.95rem;
    }}
    .btn-secondary {{
      border: 1px solid var(--border);
      color: var(--text);
      padding: 0.78rem 1.35rem;
      border-radius: 10px;
      text-decoration: none;
      font-weight: 600;
      font-size: 0.95rem;
    }}
    section {{ padding: 3.75rem 0; }}
    .sec-title {{ font-size: 1.65rem; font-weight: 700; margin-bottom: 0.45rem; }}
    .sec-sub {{ color: var(--muted); margin-bottom: 2rem; font-size: 0.98rem; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 1.35rem;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 1.75rem;
    }}
    .card-num {{
      font-size: 0.75rem;
      font-weight: 800;
      color: var(--accent);
      margin-bottom: 0.6rem;
      letter-spacing: 0.08em;
    }}
    .card h3 {{ color: var(--text); margin-bottom: 0.55rem; font-size: 1.15rem; }}
    .card p {{ color: var(--muted); font-size: 0.95rem; }}
    .process-band {{
      background: var(--surface);
      border-top: 1px solid var(--border);
      border-bottom: 1px solid var(--border);
    }}
    .step {{
      padding: 1.25rem;
      border-left: 3px solid var(--accent);
      background: var(--bg);
      border-radius: 0 12px 12px 0;
    }}
    .step h4 {{ color: var(--accent); margin-bottom: 0.4rem; font-size: 1.02rem; }}
    .step p {{ color: var(--muted); font-size: 0.92rem; }}
    .contact-box {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 18px;
      padding: 2.25rem;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 1.5rem;
    }}
    footer {{
      border-top: 1px solid var(--border);
      padding: 2rem 0;
      text-align: center;
      color: var(--muted);
      font-size: 0.88rem;
    }}
  </style>
</head>
<body>
  <header>
    <div class="wrap nav-bar">
      <div class="brand">{safe_brand}</div>
      <nav>{nav_html}</nav>
    </div>
  </header>
  <main>
    <div class="hero" id="overview">
      <div class="wrap">
        <span class="badge">{safe_vertical}</span>
        <h1>{safe_headline}</h1>
        <p class="lead">{safe_subheadline}</p>
        <div class="cta-row">
          <a href="#solutions" class="btn-primary">{safe_cta}</a>
          <a href="mailto:{support_email}" class="btn-secondary">Contact {safe_brand}</a>
        </div>
      </div>
    </div>

    <section id="solutions">
      <div class="wrap">
        <h2 class="sec-title">Core Capabilities</h2>
        <p class="sec-sub">Structured services and solutions delivered by {safe_brand} ({safe_domain}).</p>
        <div class="grid">{cards_html}</div>
      </div>
    </section>

    <section class="process-band" id="process">
      <div class="wrap">
        <h2 class="sec-title">How We Work</h2>
        <p class="sec-sub">Clear, transparent steps from initial inquiry to active delivery.</p>
        <div class="grid">{steps_html}</div>
      </div>
    </section>

    <section id="contact">
      <div class="wrap">
        <div class="contact-box">
          <div>
            <h2 class="sec-title" style="margin-bottom:0.35rem;">Connect With {safe_brand}</h2>
            <p style="color:var(--muted);font-size:0.95rem;">Direct inquiries for {safe_domain} are handled by our dedicated desk.</p>
          </div>
          <a href="mailto:{support_email}" class="btn-primary">{support_email}</a>
        </div>
      </div>
    </section>
  </main>
  <footer>
    <div class="wrap">
      <p>&copy; {datetime.now().year} {safe_brand} ({safe_domain}). All rights reserved. • <a href="mailto:{support_email}" style="color:var(--accent);text-decoration:none;">{support_email}</a></p>
    </div>
  </footer>
</body>
</html>
"""


def _generate_ai_html(
    domain: str,
    brand_name: str,
    vertical_label: str,
    instruction_text: str,
    palette: dict,
    llm_api_key: str = "",
) -> Optional[str]:
    api_key = (llm_api_key or "").strip() or DEFAULT_LLM_KEY
    if not api_key or not instruction_text.strip():
        return None
    try:
        resp = SHARED_HTTP.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": os.environ.get("OPENAI_SITE_MODEL", "gpt-4o-mini"),
                "temperature": 0.7,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are a senior frontend web designer. Return ONLY a complete, production-grade, "
                            "self-contained responsive HTML5 page starting with <!DOCTYPE html>. Include rich CSS styling, "
                            "sticky header navigation, hero section, 3-4 feature cards, process/highlights section, and footer. "
                            "Never include phone numbers. No markdown fences."
                        ),
                    },
                    {
                        "role": "user",
                        "content": (
                            f"Brand: {brand_name}\nDomain: {domain}\nIndustry Vertical: {vertical_label}\n"
                            f"Primary Accent Color: {palette['accent']}\nContact Email: support@{domain}\n"
                            f"Design & Content Brief:\n{instruction_text.strip()}"
                        ),
                    },
                ],
            },
            timeout=30,
        )
        if resp.ok:
            content = resp.json()["choices"][0]["message"]["content"].strip()
            content = re.sub(r"^```html\s*|\s*```$", "", content, flags=re.I).strip()
            if content.lower().startswith("<!doctype html") or "<html" in content.lower():
                return content
    except Exception:
        pass
    return None


def _synthesize_prompt_blueprint(brand_name: str, domain: str, vertical_label: str, prompt_text: str, bp: dict) -> dict:
    clean_p = re.sub(r"\s+", " ", prompt_text).strip()
    sentences = [s.strip() for s in re.split(r"[.!?\n]+", clean_p) if len(s.strip()) >= 8]
    headline = sentences[0][:105] if sentences else f"{brand_name}: {clean_p[:95]}"
    if brand_name.lower() not in headline.lower():
        headline = f"{brand_name} — {headline}"
    subheadline = (
        " ".join(sentences[1:3])[:230]
        if len(sentences) > 1
        else f"{clean_p}. Tailored {vertical_label.lower()} experience built for {domain}."
    )

    chunks = [c.strip() for c in re.split(r"[,;|\n]+", clean_p) if len(c.strip()) >= 6]
    cards = []
    for i in range(3):
        if i < len(chunks):
            topic = chunks[i][:55].rstrip(".")
            cards.append((
                topic.title(),
                f"Dedicated {topic.lower()} workflow engineered for {brand_name} ({domain}) with responsive presentation and clear guidance.",
            ))
        else:
            cards.append(bp["cards"][i])

    return {
        "headline": headline,
        "subheadline": subheadline,
        "cta": bp["cta"],
        "nav": ["Overview", "Features", "Workflow", "Contact"],
        "cards": cards,
        "steps": bp["steps"],
    }


def build_s3_website_html(
    domain: str,
    site_vertical: str = "auto",
    site_prompt: str = "",
    reference_url: str = "",
    ref_summary: Optional[dict] = None,
    llm_api_key: str = "",
) -> Tuple[str, str]:
    clean_domain = domain.strip().lower()
    brand_name = _brand_from_domain(clean_domain)
    v_key = _resolve_vertical_key(clean_domain, site_vertical)
    bp = VERTICAL_BLUEPRINTS[v_key]
    vertical_label = bp["label"]
    palette = dict(_pick_palette(clean_domain))
    clean_prompt = (site_prompt or "").strip()
    clean_ref = (reference_url or "").strip()

    if clean_prompt:
        ai_html = _generate_ai_html(
            domain=clean_domain,
            brand_name=brand_name,
            vertical_label=vertical_label,
            instruction_text=clean_prompt,
            palette=palette,
            llm_api_key=llm_api_key,
        )
        if ai_html:
            return ai_html, "AI Prompt"

        syn = _synthesize_prompt_blueprint(brand_name, clean_domain, vertical_label, clean_prompt, bp)
        return _render_rich_responsive_html(
            domain=clean_domain,
            brand_name=brand_name,
            vertical_label=vertical_label,
            headline=syn["headline"],
            subheadline=syn["subheadline"],
            cta_label=syn["cta"],
            nav_items=syn["nav"],
            feature_cards=syn["cards"],
            process_steps=syn["steps"],
            palette=palette,
        ), "Prompt Builder"

    if clean_ref:
        ref_info = ref_summary or _fetch_reference_summary(clean_ref)
        if ref_info.get("accent_color"):
            palette["accent"] = ref_info["accent_color"]
        ref_label = ref_info.get("title") or ref_info.get("host") or clean_ref

        ai_html = _generate_ai_html(
            domain=clean_domain,
            brand_name=brand_name,
            vertical_label=vertical_label,
            instruction_text=(
                f"Create an original website for {brand_name} ({clean_domain}) inspired by the layout, "
                f"section rhythm, and visual hierarchy of {clean_ref}.\n"
                f"Reference Title: {ref_label}\n"
                f"Reference Description: {ref_info.get('description') or 'N/A'}\n"
                f"Reference Navigation: {', '.join(ref_info.get('nav_items') or []) or 'Overview, Solutions, Process, Contact'}\n"
                f"Reference Headings: {', '.join(ref_info.get('headings') or []) or 'N/A'}"
            ),
            palette=palette,
            llm_api_key=llm_api_key,
        )
        if ai_html:
            return ai_html, "AI Ref URL"

        ref_headings = ref_info.get("headings") or []
        ref_snippets = ref_info.get("snippets") or []
        raw_hero = ref_headings[0] if ref_headings else bp["tagline"]
        headline = raw_hero if brand_name.lower() in raw_hero.lower() else f"{brand_name}: {raw_hero}"
        subheadline = ref_info.get("description") or bp["lead"]

        cards = []
        for i in range(3):
            c_title = ref_headings[i + 1] if (i + 1) < len(ref_headings) else bp["cards"][i][0]
            c_body = ref_snippets[i] if i < len(ref_snippets) else bp["cards"][i][1]
            cards.append((c_title, c_body))

        return _render_rich_responsive_html(
            domain=clean_domain,
            brand_name=brand_name,
            vertical_label=vertical_label,
            headline=headline,
            subheadline=subheadline,
            cta_label=bp["cta"],
            nav_items=ref_info.get("nav_items") or ["Overview", "Solutions", "Process", "Contact"],
            feature_cards=cards,
            process_steps=bp["steps"],
            palette=palette,
        ), f"Ref ({ref_info.get('host') or 'URL'})"

    return _render_rich_responsive_html(
        domain=clean_domain,
        brand_name=brand_name,
        vertical_label=vertical_label,
        headline=f"{brand_name} — {bp['tagline']}",
        subheadline=bp["lead"],
        cta_label=bp["cta"],
        nav_items=["Overview", "Solutions", "Process", "Contact"],
        feature_cards=bp["cards"],
        process_steps=bp["steps"],
        palette=palette,
    ), vertical_label


# ==========================================
# TAB 8: AWS S3 DEPLOY / VERIFY / TEARDOWN (UNLIMITED)
# ==========================================
@app.post("/api/bulk-s3-deploy")
async def bulk_s3_deploy(
    request: Request,
    domains_text: str = Form(""),
    s3_operation: str = Form("deploy"),
    site_vertical: str = Form("auto"),
    reference_url: str = Form(""),
    site_prompt: str = Form(""),
    llm_api_key: str = Form(""),
    openai_key_id: str = Form(""),
    aws_access_key: str = Form(""),
    aws_secret_key: str = Form(""),
    aws_key_id: str = Form(""),
    aws_region: str = Form("us-east-1"),
    add_www_cname: str = Form(""),
    set_flexible_ssl: str = Form(""),
    always_https: str = Form(""),
    verify_after_deploy: str = Form(""),
    dry_run: str = Form(""),
    request_delay_ms: int = Form(0),
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="s3", require_write=(s3_operation != "verify_only" and dry_run != "true"))
    cf_sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    aws_sec, _ = resolve_saved_key_secret(user, "s3", aws_key_id, {"ak": aws_access_key, "sk": aws_secret_key})
    llm_sec, _ = resolve_saved_key_secret(user, "openai", openai_key_id, {"key": llm_api_key})

    cf_token = (cf_sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    ak = (aws_sec.get("ak") or aws_access_key or "").strip() or DEFAULT_AWS_KEY
    sk = (aws_sec.get("sk") or aws_secret_key or "").strip() or DEFAULT_AWS_SECRET
    resolved_llm_key = (llm_sec.get("key") or llm_api_key or "").strip() or DEFAULT_LLM_KEY

    if not cf_token or not ak or not sk:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare Token or AWS Credentials'})}\n\n"
        return sse_response(err_stream())

    region = aws_region.strip() or "us-east-1"
    domains = [d.strip().lower() for d in domains_text.splitlines() if d.strip()]
    is_dry_run = dry_run == "true"
    delay_sec = max(0, min(int(request_delay_ms or 0), 5000)) / 1000.0
    ref_summary = _fetch_reference_summary(reference_url) if reference_url.strip() else None
    s3 = boto3.client("s3", region_name=region, aws_access_key_id=ak, aws_secret_access_key=sk)
    session = create_session(cf_token)
    cache = {}
    log_activity(user, "bulk_s3_run", "domains", str(len(domains)), f"op={s3_operation}, region={region}")

    def work(idx: int, total: int, dom: str) -> dict:
        root, _ = extract_root_and_sub(dom)
        zone_id, acc = get_zone_cached(session, root, cache)
        try:
            if is_dry_run:
                return {
                    "index": idx, "total": total, "domain": dom, "account": acc,
                    "target": f"S3 ({region}) • {s3_operation}",
                    "result": f"[DRY-RUN] Would run '{s3_operation}' for {dom}",
                    "extra": "Preview Only", "ok": True,
                }

            if s3_operation == "verify_only":
                r = SHARED_HTTP.get(f"https://{dom}", timeout=8)
                return {"index": idx, "total": total, "domain": dom, "account": acc, "target": "HTTP Check", "result": f"HTTP {r.status_code}", "extra": "-", "ok": r.status_code == 200}

            if s3_operation == "teardown":
                s3_status = "S3 Deleted"
                try:
                    paginator = s3.get_paginator("list_object_versions")
                    for page in paginator.paginate(Bucket=dom):
                        to_delete = []
                        for v in page.get("Versions", []):
                            to_delete.append({"Key": v["Key"], "VersionId": v["VersionId"]})
                        for m in page.get("DeleteMarkers", []):
                            to_delete.append({"Key": m["Key"], "VersionId": m["VersionId"]})
                        if to_delete:
                            for i in range(0, len(to_delete), 1000):
                                s3.delete_objects(Bucket=dom, Delete={"Objects": to_delete[i:i + 1000]})

                    objs = s3.list_objects_v2(Bucket=dom).get("Contents", [])
                    if objs:
                        for i in range(0, len(objs), 1000):
                            s3.delete_objects(Bucket=dom, Delete={"Objects": [{"Key": o["Key"]} for o in objs[i:i + 1000]]})

                    s3.delete_bucket(Bucket=dom)
                except Exception as s3_err:
                    s3_status = f"S3 Err: {str(s3_err)[:70]}"

                cf_notes = []
                if zone_id:
                    for rec_name in ("@", "www"):
                        ok_c, msg_c = manage_dns_record(session, zone_id, root, "delete", "CNAME", rec_name)
                        if not ok_c:
                            cf_notes.append(msg_c)
                    if not cf_notes:
                        cf_notes.append("CF CNAMEs Cleared")
                else:
                    cf_notes.append("No CF Zone")

                all_ok = s3_status == "S3 Deleted" and (not zone_id or "CF CNAMEs Cleared" in cf_notes)
                return {
                    "index": idx, "total": total, "domain": dom, "account": acc,
                    "target": "Teardown", "result": f"{s3_status} | {', '.join(cf_notes)}",
                    "extra": "-", "ok": all_ok,
                }

            try:
                if region == "us-east-1":
                    s3.create_bucket(Bucket=dom)
                else:
                    s3.create_bucket(Bucket=dom, CreateBucketConfiguration={"LocationConstraint": region})
            except s3.exceptions.BucketAlreadyOwnedByYou:
                pass

            s3.put_public_access_block(
                Bucket=dom,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                },
            )
            policy = {
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "PublicReadGetObject",
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{dom}/*",
                }],
            }
            s3.put_bucket_policy(Bucket=dom, Policy=json.dumps(policy))
            s3.put_bucket_website(
                Bucket=dom,
                WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}, "ErrorDocument": {"Key": "index.html"}},
            )
            html_body, gen_mode_label = build_s3_website_html(
                domain=dom,
                site_vertical=site_vertical,
                site_prompt=site_prompt,
                reference_url=reference_url,
                ref_summary=ref_summary,
                llm_api_key=resolved_llm_key,
            )
            s3.put_object(
                Bucket=dom,
                Key="index.html",
                Body=html_body.encode("utf-8"),
                ContentType="text/html; charset=utf-8",
            )

            s3_endpoint = f"{dom}.s3-website-{region}.amazonaws.com" if region != "us-east-1" else f"{dom}.s3-website-us-east-1.amazonaws.com"
            if zone_id:
                manage_dns_record(session, zone_id, root, "replace", "CNAME", "@", s3_endpoint, proxied=True)
                if add_www_cname == "true":
                    manage_dns_record(session, zone_id, root, "replace", "CNAME", "www", dom, proxied=True)
                if set_flexible_ssl == "true":
                    session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/ssl", json={"value": "flexible"}, timeout=TIMEOUT)
                if always_https == "true":
                    session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/always_use_https", json={"value": "on"}, timeout=TIMEOUT)

            extra = f"Deployed ({gen_mode_label})"
            if verify_after_deploy == "true":
                try:
                    vr = SHARED_HTTP.get(f"https://{dom}", timeout=6)
                    extra = f"HTTP {vr.status_code} ({gen_mode_label})"
                except Exception:
                    extra = f"Propagating ({gen_mode_label})"

            if delay_sec > 0:
                time.sleep(delay_sec)

            return {"index": idx, "total": total, "domain": dom, "account": acc, "target": s3_endpoint, "result": "Deployed S3 & CF CNAME", "extra": extra, "ok": True}
        except Exception as exc:
            return {"index": idx, "total": total, "domain": dom, "account": acc, "target": "S3 Deploy", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, domains, work, concurrency=6))


# ==========================================
# TAB 9: GOOGLE POSTMASTER (UNLIMITED)
# ==========================================
@app.post("/api/bulk-postmaster")
async def bulk_postmaster(
    request: Request,
    domains_text: str = Form(""),
    pm_mode: str = Form("google_api_auto"),
    google_oauth_token: str = Form(""),
    google_key_id: str = Form(""),
    manual_txt_token: str = Form(""),
    propagation_wait: int = Form(1),
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="pm", require_write=True)
    cf_sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    g_sec, _ = resolve_saved_key_secret(user, "google", google_key_id, {"token": google_oauth_token})
    cf_token = (cf_sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    g_token = (g_sec.get("token") or google_oauth_token or "").strip() or DEFAULT_GOOGLE_TOKEN
    if not cf_token:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare API Token'})}\n\n"
        return sse_response(err_stream())

    domains = [d.strip().lower() for d in domains_text.splitlines() if d.strip()]
    session = create_session(cf_token)
    cache = {}
    wait_sec = max(0, min(int(propagation_wait or 0), 10))
    log_activity(user, "bulk_postmaster_run", "domains", str(len(domains)), f"mode={pm_mode}")

    def work(idx: int, total: int, dom: str) -> dict:
        root, sub = extract_root_and_sub(dom)
        acc = "-"
        try:
            zone_id, acc = get_zone_cached(session, root, cache)
            if not zone_id:
                return {"index": idx, "total": total, "domain": dom, "account": "-", "target": f"TXT ({sub})", "result": _zone_missing_msg(cache), "extra": "-", "ok": False}

            if pm_mode == "manual_txt":
                if not manual_txt_token.strip():
                    return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": "Missing Manual Google TXT Token", "extra": "-", "ok": False}
                ok, msg = manage_dns_record(session, zone_id, root, "add_if_missing", "TXT", sub, manual_txt_token.strip(), proxied=False)
                return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": msg, "extra": "-", "ok": ok}

            if not g_token:
                return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": "Missing Google OAuth Access Token", "extra": "-", "ok": False}

            g_headers = {"Authorization": f"Bearer {g_token}", "Content-Type": "application/json"}
            client = build_resilient_session(g_headers)

            pm_api = "https://gmailpostmastertools.googleapis.com/v2"
            # Add the domain to Postmaster Tools (body {"domainId": "example.com"}; 409 = already added).
            v2_create_resp = client.post(f"{pm_api}/domains", json={"domainId": dom}, timeout=TIMEOUT)
            v2_create = v2_create_resp.json() if v2_create_resp.text else {}
            v2_ok = (v2_create_resp.status_code in (200, 201, 409)) or ("name" in v2_create)
            v2_err_reason = v2_create.get("error", {}).get("message") or f"Postmaster HTTP {v2_create_resp.status_code}"
            if "insufficient authentication scope" in v2_err_reason.lower():
                v2_err_reason = (
                    "token cannot add domains to Postmaster: make a new token that also has the "
                    "https://www.googleapis.com/auth/postmaster.domain scope (see the Tab 9 guide, step 1)"
                )
            current_state = str(v2_create.get("verificationState") or "").upper()
            if v2_ok and current_state != "VERIFIED":
                info_resp = client.get(f"{pm_api}/domains/{dom}", timeout=TIMEOUT)
                if info_resp.status_code == 200 and info_resp.text:
                    current_state = str(info_resp.json().get("verificationState") or current_state).upper()
            v2_verified = current_state == "VERIFIED"

            # TXT values to publish: Postmaster's own token (if it needs one) and Google Site Verification's.
            txt_tokens = []
            if v2_ok and not v2_verified:
                vt_resp = client.get(
                    f"{pm_api}/domains/{dom}/verificationToken",
                    params={"verificationMethod": "TXT"},
                    timeout=TIMEOUT,
                )
                vt = vt_resp.json() if vt_resp.text else {}
                if vt.get("token"):
                    txt_tokens.append(vt["token"])
            tr_resp = client.post(
                "https://www.googleapis.com/siteVerification/v1/token",
                json={"verificationMethod": "DNS_TXT", "site": {"type": "INET_DOMAIN", "identifier": dom}},
                timeout=TIMEOUT,
            )
            tr = tr_resp.json() if tr_resp.text else {}
            if tr.get("token") and tr["token"] not in txt_tokens:
                txt_tokens.append(tr["token"])
            if not txt_tokens:
                sv_err = tr.get("error", {}).get("message")
                reason = f"{v2_err_reason} | SiteVer: {sv_err}" if sv_err else v2_err_reason
                return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": reason, "extra": "-", "ok": False}

            dns_ok, dns_msg = True, ""
            for txt_tok in txt_tokens:
                ok1, msg1 = manage_dns_record(session, zone_id, root, "add_if_missing", "TXT", sub, txt_tok, proxied=False)
                if sub != "@":
                    manage_dns_record(session, zone_id, root, "add_if_missing", "TXT", "@", txt_tok, proxied=False)
                if not ok1:
                    dns_ok, dns_msg = False, msg1

            if not dns_ok:
                return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": f"DNS TXT Failed: {dns_msg}", "extra": "-", "ok": False}

            if wait_sec > 0:
                time.sleep(wait_sec)

            v_ok = v2_verified
            err_msg = "Verification Pending"

            # Google often cannot see a TXT record a few seconds after it is added.
            # Re-check with growing pauses (about 1.5 minutes in all) before calling it failed.
            for pause in (0, 10, 20, 30, 30):
                if pause:
                    time.sleep(pause)
                try:
                    vr_resp = client.post(
                        "https://www.googleapis.com/siteVerification/v1/webResource?verificationMethod=DNS_TXT",
                        json={"site": {"type": "INET_DOMAIN", "identifier": dom}},
                        timeout=TIMEOUT,
                    )
                    vr = vr_resp.json() if vr_resp.text else {}
                except Exception as vexc:
                    vr = {"error": {"message": f"Google did not answer ({type(vexc).__name__}); retrying"}}
                if "id" in vr:
                    v_ok = True
                    break
                if v_ok:
                    break
                err_msg = vr.get("error", {}).get("message") or err_msg
                retryable = "could not be found" in err_msg or "did not answer" in err_msg
                if not retryable:
                    break
            if not v_ok and "could not be found" in err_msg:
                err_msg = (
                    "Google cannot see the TXT record yet (it is added in Cloudflare). "
                    "Wait 2–5 minutes and click Retry Failed"
                )

            # Ask Postmaster itself to verify the domain (a few tries, the TXT may still be spreading).
            pm_err = ""
            if v2_ok and not v2_verified:
                for pause in (0, 10, 20):
                    if pause:
                        time.sleep(pause)
                    v2_ver_resp = client.post(
                        f"{pm_api}/domains/{dom}:verify",
                        json={"verificationMethod": "TXT"},
                        timeout=TIMEOUT,
                    )
                    v2_ver = v2_ver_resp.json() if v2_ver_resp.text else {}
                    if v2_ver_resp.status_code in (200, 204) and "error" not in v2_ver:
                        v2_verified = True
                        v_ok = True
                        break
                    pm_err = v2_ver.get("error", {}).get("message") or f"verify HTTP {v2_ver_resp.status_code}"

            if v2_ok and v2_verified:
                ui_tag, extra_tag = "Verified & Added to Postmaster Tools", "Postmaster + DNS Verified"
            elif v2_ok and v_ok:
                ui_tag, extra_tag = (
                    "Added to Postmaster Tools, ownership verified (Postmaster may take a few minutes to show it as verified)",
                    f"Postmaster verify: {pm_err[:80]}" if pm_err else "Check Postmaster Tools",
                )
            elif v2_ok:
                ui_tag, extra_tag = f"Added to Postmaster Tools ({err_msg})", "Pending Verify"
            elif v_ok:
                ui_tag, extra_tag = "Ownership Verified (not added to Postmaster)", f"Postmaster API: {v2_err_reason[:200]}"
            else:
                ui_tag, extra_tag = err_msg, "TXT added in Cloudflare"

            return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": ui_tag if v_ok else err_msg, "extra": extra_tag, "ok": v_ok}
        except Exception as exc:
            msg = str(exc) or type(exc).__name__
            if "googleapis.com" in msg and ("Max retries" in msg or "ResponseError" in msg):
                msg = "Google is limiting requests right now (too many at once). Wait a minute and click Retry Failed"
            return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": msg, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, domains, work, concurrency=6))


# ==========================================
# TAB 10: YAHOO SENDER HUB (UNLIMITED)
# ==========================================
def parse_yahoo_cookie_and_csrf(raw_cookie: str, raw_csrf: str = ""):
    y_cookie = (raw_cookie or "").strip() or DEFAULT_YAHOO_COOKIE
    extracted_csrf = (raw_csrf or "").strip()
    if not extracted_csrf and "__Host-senders.x-csrf-token=" in y_cookie:
        try:
            tok_part = y_cookie.split("__Host-senders.x-csrf-token=", 1)[1].split(";", 1)[0].strip()
            extracted_csrf = tok_part.split("%7C")[0].split("|")[0]
        except Exception:
            pass
    headers = {
        "Cookie": y_cookie,
        "Content-Type": "application/json",
        "Accept": "*/*",
        "Origin": "https://senders.yahooinc.com",
        "Referer": "https://senders.yahooinc.com/feature-management/account-overview/",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
    }
    if extracted_csrf:
        headers["x-csrf-token"] = extracted_csrf
    return y_cookie, headers


@app.post("/api/yahoo-fetch-unverified")
async def yahoo_fetch_unverified(request: Request, yahoo_cookie: str = Form(""), yahoo_key_id: str = Form("")):
    user, _ = check_tab_permission(request, required_tab="ysh")
    if "application/json" in (request.headers.get("content-type") or "").lower():
        try:
            j = await request.json()
            if isinstance(j, dict):
                if j.get("yahoo_cookie"):
                    yahoo_cookie = str(j.get("yahoo_cookie") or "")
                if j.get("yahoo_key_id"):
                    yahoo_key_id = str(j.get("yahoo_key_id") or "")
        except Exception:
            pass
    y_sec, _ = resolve_saved_key_secret(user, "yahoo", yahoo_key_id, {"cookie": yahoo_cookie})
    y_cookie, y_headers = parse_yahoo_cookie_and_csrf(y_sec.get("cookie") or yahoo_cookie)
    if not y_cookie:
        return {"ok": False, "error": "Paste your Yahoo Session Cookie first."}

    try:
        r = SHARED_HTTP.get("https://senders.yahooinc.com/api/v1/domains", headers=y_headers, timeout=TIMEOUT)
        if r.status_code != 200:
            return {"ok": False, "error": f"Session expired or invalid (HTTP {r.status_code})"}

        payload = r.json()
        items = payload if isinstance(payload, list) else payload.get("domains") or payload.get("data") or []

        total_count = 0
        unverified_pairs = []
        seen_roots = set()

        for item in items:
            d_name = (item.get("domain") or item.get("name") or "").strip().lower()
            if not d_name:
                continue
            root_domain, _ = extract_root_and_sub(d_name)
            total_count += 1

            status = str(item.get("status") or item.get("verificationStatus") or "").upper()
            is_verified = item.get("verified") is True or status in ("VERIFIED", "ACTIVE", "APPROVED")
            raw_tok = (item.get("verificationToken") or item.get("verification_token") or item.get("token") or "").strip()

            if not is_verified and root_domain not in seen_roots:
                seen_roots.add(root_domain)
                if raw_tok and not raw_tok.startswith("yahoo-verification-key="):
                    raw_tok = f"yahoo-verification-key={raw_tok}"
                unverified_pairs.append(f"{root_domain},{raw_tok}" if raw_tok else root_domain)

        return {
            "ok": True,
            "total": total_count,
            "unverified_count": len(unverified_pairs),
            "pairs_text": "\n".join(unverified_pairs),
        }
    except Exception as e:
        return {"ok": False, "error": f"Request failed: {str(e)[:80]}"}


@app.post("/api/bulk-yahoo-senderhub")
async def bulk_yahoo_senderhub(
    request: Request,
    domains_text: str = Form(""),
    yahoo_csv: UploadFile = File(None),
    ysh_mode: str = Form("token_pairs"),
    yahoo_cookie: str = Form(""),
    yahoo_key_id: str = Form(""),
    yahoo_csrf: str = Form(""),
    propagation_wait: int = Form(1),
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="ysh", require_write=True)
    cf_sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    y_sec, _ = resolve_saved_key_secret(user, "yahoo", yahoo_key_id, {"cookie": yahoo_cookie})
    cf_token = (cf_sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    if not cf_token:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare API Token'})}\n\n"
        return sse_response(err_stream())

    y_cookie, y_headers = parse_yahoo_cookie_and_csrf(y_sec.get("cookie") or yahoo_cookie, yahoo_csrf)
    raw_entries = []
    if yahoo_csv and yahoo_csv.filename:
        raw = (await yahoo_csv.read()).decode("utf-8-sig")
        for row in csv.reader(io.StringIO(raw)):
            if not row or not row[0].strip():
                continue
            col0 = row[0].strip().lower()
            col1 = row[1].strip() if len(row) > 1 else ""
            if col0 in ("domain", "domains", "subdomain", "subdomains", "host", "hostname", "url"):
                continue
            raw_entries.append((col0, col1))

    for line in domains_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if "," in line or "\t" in line:
            parts = [p.strip() for p in line.replace("\t", ",").split(",", 1)]
            raw_entries.append((parts[0].lower(), parts[1]))
        else:
            raw_entries.append((line.lower(), ""))

    entries = []
    seen_roots = {}
    for host, tok in raw_entries:
        root_domain, _ = extract_root_and_sub(host)
        if not root_domain:
            continue
        if root_domain not in seen_roots:
            seen_roots[root_domain] = len(entries)
            entries.append([root_domain, tok])
        elif tok and not entries[seen_roots[root_domain]][1]:
            entries[seen_roots[root_domain]][1] = tok

    if not entries:
        async def empty_stream():
            yield f"data: {json.dumps({'error': 'Provide at least one domain (or upload a CSV)'})}\n\n"
        return sse_response(empty_stream())

    cf_session = create_session(cf_token)
    cache = {}
    wait_sec = max(0, min(int(propagation_wait or 0), 10))
    yahoo_map = {}
    if y_cookie:
        try:
            r = SHARED_HTTP.get("https://senders.yahooinc.com/api/v1/domains", headers=y_headers, timeout=TIMEOUT)
            if r.status_code == 200:
                payload = r.json()
                items = payload if isinstance(payload, list) else payload.get("domains") or payload.get("data") or []
                for item in items:
                    d_name = (item.get("domain") or item.get("name") or "").strip().lower()
                    d_id = item.get("id") or item.get("uuid") or item.get("domainId")
                    d_tok = item.get("verificationToken") or item.get("verification_token") or item.get("token") or ""
                    if d_name:
                        root_d, _ = extract_root_and_sub(d_name)
                        yahoo_map[root_d] = {"id": d_id, "token": d_tok}
        except Exception:
            pass

    log_activity(user, "bulk_yahoo_run", "domains", str(len(entries)), "Yahoo Sender Hub sync")

    def work(idx: int, total: int, pair: list) -> dict:
        root_domain, provided_token = pair[0], pair[1]
        try:
            zone_id, account = get_zone_cached(cf_session, root_domain, cache)
            if not zone_id:
                return {"index": idx, "total": total, "domain": root_domain, "account": "-", "target": "TXT (@)", "result": _zone_missing_msg(cache), "extra": "-", "ok": False}

            txt_value = (provided_token or "").strip() or yahoo_map.get(root_domain, {}).get("token", "").strip()
            if txt_value and not txt_value.startswith("yahoo-verification-key="):
                txt_value = f"yahoo-verification-key={txt_value}"

            if not txt_value:
                return {"index": idx, "total": total, "domain": root_domain, "account": account, "target": "TXT (@)", "result": "Missing yahoo-verification-key token", "extra": "-", "ok": False}

            dns_ok, dns_msg = manage_dns_record(cf_session, zone_id, root_domain, "add_if_missing", "TXT", "@", txt_value, proxied=False)
            if not dns_ok:
                return {"index": idx, "total": total, "domain": root_domain, "account": account, "target": "TXT (@)", "result": dns_msg, "extra": "-", "ok": False}

            if wait_sec > 0:
                time.sleep(wait_sec)

            if y_cookie:
                domain_uuid = yahoo_map.get(root_domain, {}).get("id")
                if not domain_uuid:
                    return {"index": idx, "total": total, "domain": root_domain, "account": account, "target": "TXT (@)", "result": f"{dns_msg} (Domain UUID not found in YSH)", "extra": "DNS Added", "ok": False}

                ver_resp = SHARED_HTTP.patch("https://senders.yahooinc.com/api/v1/domains", headers=y_headers, json={"domains": [domain_uuid]}, timeout=TIMEOUT)
                if ver_resp.status_code in (200, 202, 204, 207):
                    return {"index": idx, "total": total, "domain": root_domain, "account": account, "target": "TXT (@)", "result": f"{dns_msg} → Verified in Yahoo Sender Hub", "extra": "Verified", "ok": True}
                return {"index": idx, "total": total, "domain": root_domain, "account": account, "target": "TXT (@)", "result": f"{dns_msg} (Auto-Verify HTTP {ver_resp.status_code})", "extra": "DNS Added", "ok": False}

            return {"index": idx, "total": total, "domain": root_domain, "account": account, "target": "TXT (@)", "result": f"{dns_msg} → {txt_value}", "extra": "DNS Added", "ok": True}
        except Exception as exc:
            return {"index": idx, "total": total, "domain": root_domain, "account": "-", "target": "Yahoo Sender Hub", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, entries, work, concurrency=6))


# ==========================================
# TAB 11: AMAZON SES (UNLIMITED + BULK DELETE)
# ==========================================
def merge_spf_record(cf_session, zone_id: str, root_domain: str, rel_name: str, include_domain: str = "amazonses.com"):
    return smart_merge_spf_record(cf_session, zone_id, root_domain, rel_name, f"v=spf1 include:{include_domain} ~all", ttl=1)


def ensure_single_dmarc(cf_session, zone_id: str, root_domain: str, dmarc_rel: str, dmarc_val: str,
                        existing: str = "keep"):
    """Create the DMARC TXT if none exists.

    existing="keep"    -> a domain that already has DMARC is left exactly as it is (nothing added).
    existing="replace" -> the existing DMARC is updated to dmarc_val (extra duplicate DMARC records removed).
    """
    clean_root = root_domain.strip().rstrip(".").lower()
    clean_rel = dmarc_rel.strip().rstrip(".").lower()
    fqdn = clean_rel if clean_rel.endswith(f".{clean_root}") else f"{clean_rel}.{clean_root}"
    url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"

    try:
        r = cf_session.get(url, params={"type": "TXT", "name": fqdn, "per_page": 100}, timeout=TIMEOUT).json()
        found = [
            rec for rec in (r.get("result", []) if r.get("success") else [])
            if rec.get("name", "").strip().rstrip(".").lower() == fqdn
            and _normalize_txt_content(rec.get("content", "")).lower().startswith("v=dmarc1")
        ]
        if found and existing != "replace":
            return True, "DMARC Kept (already exists)"
        if found:
            want = _normalize_txt_content(dmarc_val).replace(" ", "").lower()
            first, extras = found[0], found[1:]
            if _normalize_txt_content(first.get("content", "")).replace(" ", "").lower() != want:
                ur = cf_session.put(f"{url}/{first['id']}", json={"type": "TXT", "name": fqdn, "content": format_cf_txt(dmarc_val),
                                                                  "ttl": first.get("ttl", 1), "proxied": False}, timeout=TIMEOUT).json()
                if not ur.get("success"):
                    return False, (ur.get("errors") or [{}])[0].get("message", "DMARC replace failed")
                note = "DMARC Replaced"
            else:
                note = "DMARC Already Matches"
            for rec in extras:  # a domain must have only one DMARC record
                cf_session.delete(f"{url}/{rec['id']}", timeout=TIMEOUT)
            return True, note + (f" (+{len(extras)} duplicate removed)" if extras else "")

        cr = cf_session.post(url, json={"type": "TXT", "name": fqdn, "content": format_cf_txt(dmarc_val), "ttl": 1, "proxied": False}, timeout=TIMEOUT).json()
        if cr.get("success"):
            return True, "DMARC Created"
        return False, (cr.get("errors") or [{}])[0].get("message", "DMARC create failed")
    except Exception as e:
        return False, str(e)[:60]


SES_DNS_CLEANUP_TYPES = ("dkim", "mail_from", "dmarc", "spf")


def cleanup_ses_dns_records(
    cf_session: requests.Session,
    zone_id: str,
    root_domain: str,
    host: str,
    mail_from_sub: str = "mail",
    record_types: set[str] | None = None,
) -> str:
    """Remove SES-related DNS records for `host` from Cloudflare.

    record_types limits which kinds are touched (any of SES_DNS_CLEANUP_TYPES);
    None means all of them (the original behaviour).
    """
    types = set(SES_DNS_CLEANUP_TYPES) if record_types is None else {t for t in record_types if t in SES_DNS_CLEANUP_TYPES}
    if not types:
        return "CF DNS Untouched (no record types selected)"
    clean_host = host.strip().rstrip(".").lower()
    url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"
    deleted_items = []

    try:
        r = cf_session.get(url, params={"per_page": 200}, timeout=TIMEOUT).json()
        recs = r.get("result", []) if r.get("success") else []
        dkim_suffix = f"._domainkey.{clean_host}"
        dmarc_fqdn = f"_dmarc.{clean_host}"
        mf_clean = (mail_from_sub or "mail").strip().strip(".").lower()
        mf_fqdn = f"{mf_clean}.{clean_host}" if mf_clean else ""

        for rec in recs:
            rec_id = rec.get("id")
            rec_type = (rec.get("type") or "").upper()
            rec_name = (rec.get("name") or "").strip().rstrip(".").lower()
            rec_content = _normalize_txt_content(rec.get("content", ""))

            if "dkim" in types and rec_type == "CNAME" and rec_name.endswith(dkim_suffix) and "amazonses.com" in rec_content.lower():
                dr = cf_session.delete(f"{url}/{rec_id}", timeout=TIMEOUT).json()
                if dr.get("success"):
                    deleted_items.append("DKIM CNAME")

            elif "mail_from" in types and mf_fqdn and rec_name == mf_fqdn and "amazonses.com" in rec_content.lower():
                dr = cf_session.delete(f"{url}/{rec_id}", timeout=TIMEOUT).json()
                if dr.get("success"):
                    deleted_items.append(f"MAIL FROM {rec_type}")

            elif "dmarc" in types and rec_type == "TXT" and rec_name == dmarc_fqdn and rec_content.lower().startswith("v=dmarc1"):
                dr = cf_session.delete(f"{url}/{rec_id}", timeout=TIMEOUT).json()
                if dr.get("success"):
                    deleted_items.append("DMARC")

            elif "spf" in types and rec_type == "TXT" and rec_name == clean_host and rec_content.lower().startswith("v=spf1"):
                parts = rec_content.split()
                filtered = [p for p in parts if p.lower() != "include:amazonses.com"]
                if len(filtered) < len(parts):
                    qualifiers = ("-all", "~all", "?all", "+all", "all")
                    remaining_mechs = [p for p in filtered if p.lower() != "v=spf1" and p.lower() not in qualifiers]
                    if not remaining_mechs:
                        dr = cf_session.delete(f"{url}/{rec_id}", timeout=TIMEOUT).json()
                        if dr.get("success"):
                            deleted_items.append("SES SPF Removed")
                    else:
                        ur = cf_session.put(
                            f"{url}/{rec_id}",
                            json={
                                "type": "TXT",
                                "name": clean_host,
                                "content": format_cf_txt(" ".join(filtered)),
                                "ttl": rec.get("ttl", 1),
                                "proxied": False,
                            },
                            timeout=TIMEOUT,
                        ).json()
                        if ur.get("success"):
                            deleted_items.append("SPF Cleaned")
    except Exception as e:
        return f"CF Cleanup Err: {str(e)[:50]}"

    if not deleted_items:
        return "No SES CF Records Found"
    counts: dict[str, int] = {}
    for item in deleted_items:
        counts[item] = counts.get(item, 0) + 1
    summary = ", ".join(f"{name} x{cnt}" if cnt > 1 else name for name, cnt in counts.items())
    return f"CF Cleaned ({len(deleted_items)} changes: {summary})"


def _ses_get_aws_account_id(ak: str, sk: str) -> str:
    try:
        sts = boto3.client("sts", aws_access_key_id=ak, aws_secret_access_key=sk)
        return str((sts.get_caller_identity() or {}).get("Account") or "").strip()
    except Exception:
        return ""


def _ses_find_identity_tenants(ses_client, region: str, aws_account_id: str, host: str) -> list[tuple[str, str]]:
    """Return [(tenant_name, resource_arn), ...] for all SES tenants holding this email identity."""
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    id_arn = f"arn:aws:ses:{region}:{aws_account_id}:identity/{host}" if aws_account_id else ""

    if id_arn and hasattr(ses_client, "list_resource_tenants"):
        try:
            ntok = None
            for _ in range(10):
                kw = {"ResourceArn": id_arn, "PageSize": 100}
                if ntok:
                    kw["NextToken"] = ntok
                resp = ses_client.list_resource_tenants(**kw)
                for rt in (resp.get("ResourceTenants") or []):
                    tname = str(rt.get("TenantName") or "").strip()
                    rarn = str(rt.get("ResourceArn") or id_arn).strip()
                    if tname and (tname, rarn) not in seen:
                        seen.add((tname, rarn))
                        found.append((tname, rarn))
                ntok = resp.get("NextToken")
                if not ntok:
                    break
        except Exception:
            pass

    if not found and hasattr(ses_client, "list_tenants") and hasattr(ses_client, "list_tenant_resources"):
        try:
            suffix = f":identity/{host.lower()}"
            t_tok = None
            for _ in range(15):
                tkw = {"PageSize": 100}
                if t_tok:
                    tkw["NextToken"] = t_tok
                t_resp = ses_client.list_tenants(**tkw)
                for t in (t_resp.get("Tenants") or []):
                    tname = str(t.get("TenantName") or "").strip()
                    if not tname:
                        continue
                    r_tok = None
                    for _ in range(15):
                        rkw = {"TenantName": tname, "PageSize": 100}
                        if r_tok:
                            rkw["NextToken"] = r_tok
                        r_resp = ses_client.list_tenant_resources(**rkw)
                        for res in (r_resp.get("TenantResources") or []):
                            rarn = str(res.get("ResourceArn") or "").strip()
                            if rarn.lower().endswith(suffix) and (tname, rarn) not in seen:
                                seen.add((tname, rarn))
                                found.append((tname, rarn))
                        r_tok = r_resp.get("NextToken")
                        if not r_tok:
                            break
                t_tok = t_resp.get("NextToken")
                if not t_tok:
                    break
        except Exception:
            pass

    return found


def _ses_delete_identity_with_cleanup(ses_client, region: str, aws_account_id: str, host: str) -> tuple[bool, str]:
    """Delete an SESv2 email identity, automatically detaching associated SES tenants/config-set blockers on BadRequestException."""
    try:
        ses_client.delete_email_identity(EmailIdentity=host)
        return True, "Deleted from AWS SES"
    except Exception as first_err:
        err_str = str(first_err)
        low_err = err_str.lower()
        if "notfoundexception" in low_err or "does not exist" in low_err or "not found" in low_err:
            return True, "Not in SES (Already Removed)"

        detached: list[str] = []
        if "badrequest" in low_err or "tenant" in low_err or "associated" in low_err or "in use" in low_err:
            pairs = _ses_find_identity_tenants(ses_client, region, aws_account_id, host)
            for tname, rarn in pairs:
                try:
                    ses_client.delete_tenant_resource_association(TenantName=tname, ResourceArn=rarn)
                    detached.append(tname)
                except Exception:
                    pass
            if detached:
                try:
                    ses_client.delete_email_identity(EmailIdentity=host)
                    return True, f"Deleted from AWS SES (Detached tenant: {', '.join(detached)})"
                except Exception as second_err:
                    err_str = str(second_err)
                    low_err = err_str.lower()

            if "configuration" in low_err and hasattr(ses_client, "put_email_identity_configuration_set_attributes"):
                try:
                    ses_client.put_email_identity_configuration_set_attributes(EmailIdentity=host)
                    ses_client.delete_email_identity(EmailIdentity=host)
                    suffix = f" + Detached tenant: {', '.join(detached)}" if detached else ""
                    return True, f"Deleted from AWS SES (Cleared Config Set{suffix})"
                except Exception as third_err:
                    err_str = str(third_err)

        return False, f"SES Delete Err: {err_str[:180]}"


@app.post("/api/ses/inventory")
async def ses_fetch_inventory(request: Request):
    user, err = check_tab_permission(request, required_tab="ses", require_write=False)
    if err:
        return JSONResponse({"ok": False, "error": err}, status_code=403)
    try:
        data = await request.json()
        if not isinstance(data, dict):
            return JSONResponse({"ok": False, "error": "Invalid JSON object."}, status_code=400)
        aws_key_id = str(data.get("aws_key_id") or "")
        aws_ak = str(data.get("aws_access_key") or "")
        aws_sk = str(data.get("aws_secret_key") or "")
        aws_sec, _ = resolve_saved_key_secret(user, "ses", aws_key_id, {"ak": aws_ak, "sk": aws_sk})
        ak = (aws_sec.get("ak") or aws_ak or "").strip() or DEFAULT_AWS_KEY
        sk = (aws_sec.get("sk") or aws_sk or "").strip() or DEFAULT_AWS_SECRET
        region = str(data.get("aws_region") or "us-east-1").strip() or "us-east-1"
        if not ak or not sk:
            return JSONResponse({"ok": False, "error": "Missing AWS SES credentials."}, status_code=400)

        def _fetch_sync() -> dict:
            from botocore.config import Config as _BotoConfig
            ses = boto3.client("sesv2", region_name=region, aws_access_key_id=ak, aws_secret_access_key=sk,
                               config=_BotoConfig(retries={"max_attempts": 8, "mode": "adaptive"},
                                                  max_pool_connections=16))
            acc = ses.get_account() or {}
            quota = acc.get("SendQuota") or {}
            account_info = {
                "region": region,
                "production": bool(acc.get("ProductionAccessEnabled")),
                "sending_enabled": bool(acc.get("SendingEnabled", True)),
                "enforcement_status": str(acc.get("EnforcementStatus") or "-"),
                "max_24h_send": quota.get("Max24HourSend", 0),
                "max_send_rate": quota.get("MaxSendRate", 0),
                "sent_last_24h": quota.get("SentLast24Hours", 0),
            }

            # 1. Fetch email identities
            identities: list[dict] = []
            ntok = None
            for _ in range(25):
                kw = {"PageSize": 1000}
                if ntok:
                    kw["NextToken"] = ntok
                ir = ses.list_email_identities(**kw)
                for it in (ir.get("EmailIdentities") or []):
                    identities.append({
                        "identity": str(it.get("IdentityName") or "").strip(),
                        "type": str(it.get("IdentityType") or "DOMAIN"),
                        "sending_enabled": bool(it.get("SendingEnabled")),
                        "verification_status": str(it.get("VerificationStatus") or "UNKNOWN"),
                        "tenants": [],
                    })
                ntok = ir.get("NextToken")
                if not ntok:
                    break

            # 2. Fetch tenants and their assigned identities/resources
            tenants: list[dict] = []
            id_to_tenants: dict[str, list[str]] = {}
            tenant_to_cs: dict[str, list[str]] = {}
            if hasattr(ses, "list_tenants"):
                try:
                    t_tok = None
                    for _ in range(20):
                        tkw = {"PageSize": 100}
                        if t_tok:
                            tkw["NextToken"] = t_tok
                        tr = ses.list_tenants(**tkw)
                        for t in (tr.get("Tenants") or []):
                            tname = str(t.get("TenantName") or "").strip()
                            res_list: list[str] = []
                            if tname and hasattr(ses, "list_tenant_resources"):
                                try:
                                    r_tok = None
                                    for _ in range(20):
                                        rkw = {"TenantName": tname, "PageSize": 100}
                                        if r_tok:
                                            rkw["NextToken"] = r_tok
                                        rr = ses.list_tenant_resources(**rkw)
                                        for res_item in (rr.get("TenantResources") or []):
                                            rarn = str(res_item.get("ResourceArn") or "")
                                            rname = rarn.rsplit("/", 1)[-1] if "/" in rarn else rarn
                                            if rname:
                                                res_list.append(rname)
                                                if ":identity/" in rarn.lower():
                                                    id_to_tenants.setdefault(rname.lower(), []).append(tname)
                                                elif ":configuration-set/" in rarn.lower():
                                                    tenant_to_cs.setdefault(tname, []).append(rname)
                                        r_tok = rr.get("NextToken")
                                        if not r_tok:
                                            break
                                except Exception:
                                    pass
                            cts = t.get("CreatedTimestamp")
                            tenants.append({
                                "tenant_name": tname,
                                "tenant_id": str(t.get("TenantId") or ""),
                                "sending_status": str(t.get("SendingStatus") or "ENABLED"),
                                "created_at": str(cts)[:19] if cts else "",
                                "resources_count": len(res_list),
                                "resources": sorted(set(res_list)),
                            })
                        t_tok = tr.get("NextToken")
                        if not t_tok:
                            break
                except Exception:
                    pass

            for row in identities:
                row["tenants"] = sorted(set(id_to_tenants.get(row["identity"].lower(), [])))

            # 3. Fetch configuration sets
            config_sets: list[str] = []
            try:
                c_tok = None
                for _ in range(10):
                    ckw = {"PageSize": 100}
                    if c_tok:
                        ckw["NextToken"] = c_tok
                    cr = ses.list_configuration_sets(**ckw)
                    config_sets.extend([str(c) for c in (cr.get("ConfigurationSets") or []) if c])
                    c_tok = cr.get("NextToken")
                    if not c_tok:
                        break
            except Exception:
                pass
            config_sets = sorted(set(config_sets))

            # 4. Dedicated IP pools and dedicated IPs
            ip_pools: list[dict] = []
            dedicated_ips: list[dict] = []
            ip_errors: list[str] = []
            pool_names: list[str] = []
            try:
                p_tok = None
                for _ in range(10):
                    pkw = {"PageSize": 100}
                    if p_tok:
                        pkw["NextToken"] = p_tok
                    pr = ses.list_dedicated_ip_pools(**pkw)
                    pool_names.extend([str(p) for p in (pr.get("DedicatedIpPools") or []) if p])
                    p_tok = pr.get("NextToken")
                    if not p_tok:
                        break
            except Exception as exc:
                ip_errors.append(f"IP pools: {type(exc).__name__}: {str(exc)[:160]}")
            try:
                d_tok = None
                for _ in range(20):
                    dkw = {"PageSize": 100}
                    if d_tok:
                        dkw["NextToken"] = d_tok
                    dr = ses.get_dedicated_ips(**dkw)
                    for ip in (dr.get("DedicatedIps") or []):
                        dedicated_ips.append({
                            "ip": str(ip.get("Ip") or ""),
                            "pool": str(ip.get("PoolName") or ""),
                            "warmup_status": str(ip.get("WarmupStatus") or "-"),
                            "warmup_percentage": ip.get("WarmupPercentage"),
                        })
                    d_tok = dr.get("NextToken")
                    if not d_tok:
                        break
            except Exception as exc:
                ip_errors.append(f"Dedicated IPs: {type(exc).__name__}: {str(exc)[:160]}")

            # 5. Per-configuration-set details (sending pool, TLS, tracking, events)
            def _cs_detail(name: str) -> dict:
                row: dict = {"name": name, "sending_pool": "", "tls_policy": "", "sending_enabled": True,
                             "reputation_metrics": False, "tracking_domain": "", "suppressed_reasons": [],
                             "event_destinations": [], "error": ""}
                try:
                    c = ses.get_configuration_set(ConfigurationSetName=name) or {}
                    dlv = c.get("DeliveryOptions") or {}
                    row["sending_pool"] = str(dlv.get("SendingPoolName") or "")
                    row["tls_policy"] = str(dlv.get("TlsPolicy") or "OPTIONAL")
                    row["sending_enabled"] = bool((c.get("SendingOptions") or {}).get("SendingEnabled", True))
                    row["reputation_metrics"] = bool((c.get("ReputationOptions") or {}).get("ReputationMetricsEnabled"))
                    row["tracking_domain"] = str((c.get("TrackingOptions") or {}).get("CustomRedirectDomain") or "")
                    row["suppressed_reasons"] = list((c.get("SuppressionOptions") or {}).get("SuppressedReasons") or [])
                except Exception as exc:
                    row["error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
                try:
                    ev = ses.get_configuration_set_event_destinations(ConfigurationSetName=name) or {}
                    for d in (ev.get("EventDestinations") or []):
                        target = ("SNS" if d.get("SnsDestination") else "CloudWatch" if d.get("CloudWatchDestination")
                                  else "Firehose" if d.get("KinesisFirehoseDestination") else "EventBridge" if d.get("EventBridgeDestination")
                                  else "Pinpoint" if d.get("PinpointDestination") else "-")
                        row["event_destinations"].append({
                            "name": str(d.get("Name") or ""),
                            "enabled": bool(d.get("Enabled")),
                            "target": target,
                            "events": list(d.get("MatchingEventTypes") or []),
                        })
                except Exception:
                    pass
                return row

            def _pool_detail(name: str) -> dict:
                row = {"name": name, "scaling_mode": "STANDARD", "ip_count": 0, "config_sets": []}
                try:
                    pd = (ses.get_dedicated_ip_pool(PoolName=name) or {}).get("DedicatedIpPool") or {}
                    row["scaling_mode"] = str(pd.get("ScalingMode") or "STANDARD")
                except Exception:
                    pass
                return row

            from concurrent.futures import ThreadPoolExecutor as _TPE
            with _TPE(max_workers=8) as pool_ex:
                cs_details = list(pool_ex.map(_cs_detail, config_sets))
                ip_pools = list(pool_ex.map(_pool_detail, pool_names))

            for p in ip_pools:
                p["ip_count"] = sum(1 for ip in dedicated_ips if ip["pool"] == p["name"])
                p["config_sets"] = sorted(c["name"] for c in cs_details if c["sending_pool"] == p["name"])
            pool_ips = {p["name"]: [ip["ip"] for ip in dedicated_ips if ip["pool"] == p["name"]] for p in ip_pools}
            pool_mode = {p["name"]: p["scaling_mode"] for p in ip_pools}
            for c in cs_details:
                sp = c["sending_pool"]
                c["ips"] = pool_ips.get(sp, []) if sp else []
                c["ip_mode"] = ("Shared AWS IPs" if not sp
                                else "Managed dedicated IPs (AWS-managed)" if pool_mode.get(sp) == "MANAGED"
                                else "Dedicated IPs")

            # 6. Domain-wise view: each identity's default config set, DKIM / MAIL FROM, and the
            #    IP pool + IPs it sends from (via its own config set, else its tenant's config set).
            cs_by_name = {c["name"]: c for c in cs_details}

            def _id_detail(row: dict) -> None:
                try:
                    gi = ses.get_email_identity(EmailIdentity=row["identity"]) or {}
                    row["config_set"] = str(gi.get("ConfigurationSetName") or "")
                    row["dkim_status"] = str((gi.get("DkimAttributes") or {}).get("Status") or "-")
                    mf = gi.get("MailFromAttributes") or {}
                    row["mail_from_domain"] = str(mf.get("MailFromDomain") or "")
                    row["mail_from_status"] = str(mf.get("MailFromDomainStatus") or "")
                except Exception as exc:
                    row["detail_error"] = f"{type(exc).__name__}: {str(exc)[:120]}"

            with _TPE(max_workers=8) as id_ex:
                list(id_ex.map(_id_detail, identities))

            for row in identities:
                row.setdefault("config_set", "")
                row.setdefault("dkim_status", "-")
                row.setdefault("mail_from_domain", "")
                row.setdefault("mail_from_status", "")
                row.setdefault("detail_error", "")
                t_cs = sorted({cs for t in row["tenants"] for cs in tenant_to_cs.get(t, [])})
                row["tenant_config_sets"] = t_cs
                eff = row["config_set"] or (t_cs[0] if len(t_cs) == 1 else "")
                row["config_set_source"] = ("identity default" if row["config_set"]
                                            else "tenant" if eff else ("tenant (several)" if t_cs else ""))
                csd = cs_by_name.get(eff) if eff else None
                row["ip_pool"] = (csd or {}).get("sending_pool", "")
                row["ips"] = list((csd or {}).get("ips", []))
                if len(t_cs) > 1 and not row["config_set"]:
                    pools = sorted({cs_by_name.get(c, {}).get("sending_pool", "") or "(shared)" for c in t_cs})
                    row["ip_mode"] = "Depends on config set used: " + ", ".join(pools)
                else:
                    row["ip_mode"] = (csd or {}).get("ip_mode", "Shared AWS IPs")

            identities.sort(key=lambda x: (x["type"], x["identity"]))
            tenants.sort(key=lambda x: x["tenant_name"])
            return {
                "ok": True,
                "account": account_info,
                "identities": identities,
                "tenants": tenants,
                "configuration_sets": config_sets,
                "configuration_set_details": cs_details,
                "ip_pools": ip_pools,
                "dedicated_ips": dedicated_ips,
                "ip_errors": ip_errors,
            }

        return await asyncio.to_thread(_fetch_sync)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:220]}"}, status_code=200)


@app.post("/api/ses/delete-selected")
async def ses_delete_selected(request: Request):
    user, err = check_tab_permission(request, required_tab="ses", require_write=True)
    if err:
        return JSONResponse({"ok": False, "error": err}, status_code=403)
    try:
        data = await request.json()
        if not isinstance(data, dict):
            return JSONResponse({"ok": False, "error": "Invalid JSON object."}, status_code=400)
        aws_key_id = str(data.get("aws_key_id") or "")
        aws_ak = str(data.get("aws_access_key") or "")
        aws_sk = str(data.get("aws_secret_key") or "")
        cf_key_id = str(data.get("cf_key_id") or "")
        cf_api_token = str(data.get("api_token") or "")
        cf_sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": cf_api_token})
        aws_sec, _ = resolve_saved_key_secret(user, "ses", aws_key_id, {"ak": aws_ak, "sk": aws_sk})
        cf_token = (cf_sec.get("token") or cf_api_token or "").strip() or DEFAULT_TOKEN
        ak = (aws_sec.get("ak") or aws_ak or "").strip() or DEFAULT_AWS_KEY
        sk = (aws_sec.get("sk") or aws_sk or "").strip() or DEFAULT_AWS_SECRET
        region = str(data.get("aws_region") or "us-east-1").strip() or "us-east-1"
        if not ak or not sk:
            return JSONResponse({"ok": False, "error": "Missing AWS SES credentials."}, status_code=400)

        identities = [str(x or "").strip() for x in (data.get("identities") or []) if str(x or "").strip()]
        tenants = [str(x or "").strip() for x in (data.get("tenants") or []) if str(x or "").strip()]
        delete_cf_dns = str(data.get("delete_cf_ses_dns", "")).lower() == "true"
        detach_tenant_res = str(data.get("detach_tenant_resources", "true")).lower() == "true"
        mail_from_sub = str(data.get("mail_from_sub") or "mail").strip() or "mail"
        if not identities and not tenants:
            return JSONResponse({"ok": False, "error": "Select at least one SES identity or tenant."}, status_code=400)

        log_activity(user, "ses_delete_selected", "ses", f"id={len(identities)},ten={len(tenants)}", f"region={region}")

        def _del_sync() -> dict:
            ses = boto3.client("sesv2", region_name=region, aws_access_key_id=ak, aws_secret_access_key=sk)
            aws_account_id = _ses_get_aws_account_id(ak, sk)
            cf_session = create_session(cf_token) if (delete_cf_dns and cf_token) else None
            cache = {}
            results: list[dict] = []

            for host in identities:
                ok_id, id_msg = _ses_delete_identity_with_cleanup(ses, region, aws_account_id, host)
                cf_note = "CF DNS Untouched"
                if delete_cf_dns and cf_session and "." in host and "@" not in host:
                    root_dom, _ = extract_root_and_sub(host)
                    zid, _ = get_zone_cached(cf_session, root_dom, cache)
                    if zid:
                        cf_note = cleanup_ses_dns_records(cf_session, zid, root_dom, host, mail_from_sub)
                    else:
                        cf_note = _zone_missing_msg(cache)
                results.append({
                    "kind": "identity",
                    "name": host,
                    "ok": ok_id,
                    "status": f"{id_msg} | {cf_note}",
                })

            for tname in tenants:
                detached_cnt = 0
                if detach_tenant_res and hasattr(ses, "list_tenant_resources") and hasattr(ses, "delete_tenant_resource_association"):
                    try:
                        r_tok = None
                        for _ in range(20):
                            rkw = {"TenantName": tname, "PageSize": 100}
                            if r_tok:
                                rkw["NextToken"] = r_tok
                            rr = ses.list_tenant_resources(**rkw)
                            for res_item in (rr.get("TenantResources") or []):
                                rarn = str(res_item.get("ResourceArn") or "")
                                if rarn:
                                    ses.delete_tenant_resource_association(TenantName=tname, ResourceArn=rarn)
                                    detached_cnt += 1
                            r_tok = rr.get("NextToken")
                            if not r_tok:
                                break
                    except Exception:
                        pass
                try:
                    ses.delete_tenant(TenantName=tname)
                    extra = f" (Detached {detached_cnt} resource(s))" if detached_cnt else ""
                    results.append({"kind": "tenant", "name": tname, "ok": True, "status": f"Tenant Deleted{extra}"})
                except Exception as exc:
                    results.append({"kind": "tenant", "name": tname, "ok": False, "status": f"Tenant Delete Err: {str(exc)[:180]}"})

            return {
                "ok": True,
                "total": len(results),
                "passed": sum(1 for r in results if r["ok"]),
                "failed": sum(1 for r in results if not r["ok"]),
                "results": results,
            }

        return await asyncio.to_thread(_del_sync)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:220]}"}, status_code=200)


@app.post("/api/bulk-ses-verify")
async def bulk_ses_verify(
    request: Request,
    domains_text: str = Form(""),
    ses_mode: str = Form("enroll_and_verify"),
    delete_cf_ses_dns: str = Form(""),
    ses_dns_types_ui: str = Form(""),
    cf_del_dkim: str = Form(""),
    cf_del_mail_from: str = Form(""),
    cf_del_dmarc: str = Form(""),
    cf_del_spf: str = Form(""),
    aws_access_key: str = Form(""),
    aws_secret_key: str = Form(""),
    aws_key_id: str = Form(""),
    aws_region: str = Form("us-east-1"),
    enable_mail_from: str = Form(""),
    mail_from_sub: str = Form("mail"),
    add_root_spf: str = Form(""),
    add_ses_dmarc: str = Form(""),
    dmarc_policy: str = Form("none"),
    dmarc_rua: str = Form(""),
    dmarc_existing: str = Form("keep"),
    config_set_name: str = Form(""),
    sns_topic_arn: str = Form(""),
    poll_seconds: int = Form(0),
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="ses", require_write=(ses_mode != "check_status"))
    cf_sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    aws_sec, _ = resolve_saved_key_secret(user, "ses", aws_key_id, {"ak": aws_access_key, "sk": aws_secret_key})
    cf_token = (cf_sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    ak = (aws_sec.get("ak") or aws_access_key or "").strip() or DEFAULT_AWS_KEY
    sk = (aws_sec.get("sk") or aws_secret_key or "").strip() or DEFAULT_AWS_SECRET

    # Which SES record types to remove from Cloudflare on delete. Older clients that don't
    # send the per-type picker (no ses_dns_types_ui marker) keep the original "all types" behaviour.
    if ses_dns_types_ui == "1":
        cf_cleanup_types = {
            t for t, flag in (
                ("dkim", cf_del_dkim), ("mail_from", cf_del_mail_from),
                ("dmarc", cf_del_dmarc), ("spf", cf_del_spf),
            ) if flag == "true"
        }
    else:
        cf_cleanup_types = set(SES_DNS_CLEANUP_TYPES)
    cf_cleanup_on = delete_cf_ses_dns == "true" and bool(cf_cleanup_types)
    need_cf = (ses_mode == "enroll_and_verify") or (ses_mode == "delete_domains" and cf_cleanup_on)
    if (need_cf and not cf_token) or not ak or not sk:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare Token or AWS SES Credentials'})}\n\n"
        return sse_response(err_stream())

    region = aws_region.strip() or "us-east-1"
    raw_domains = [line.strip().lower() for line in domains_text.splitlines() if line.strip()]
    seen, domains = set(), []
    for d in raw_domains:
        if d not in seen:
            seen.add(d)
            domains.append(d)

    ses = boto3.client("sesv2", region_name=region, aws_access_key_id=ak, aws_secret_access_key=sk)
    ses_v1 = boto3.client("ses", region_name=region, aws_access_key_id=ak, aws_secret_access_key=sk)
    acc_info = ses.get_account()
    aws_account_id = _ses_get_aws_account_id(ak, sk) if ses_mode == "delete_domains" else ""
    prod_label = "Production" if acc_info.get("ProductionAccessEnabled") else "Sandbox"
    cf_session = create_session(cf_token) if cf_token else None
    cache = {}
    log_activity(user, "bulk_ses_run", "domains", str(len(domains)), f"mode={ses_mode}, region={region}")

    def work(idx: int, total: int, host: str) -> dict:
        root_domain, _ = extract_root_and_sub(host)
        try:
            if ses_mode == "delete_domains":
                ses_ok, ses_msg = _ses_delete_identity_with_cleanup(ses, region, aws_account_id, host)

                cf_note = "CF DNS Untouched"
                acc_label = f"AWS SES ({prod_label})"
                if delete_cf_ses_dns == "true" and not cf_cleanup_types:
                    cf_note = "CF DNS Untouched (no record types selected)"
                elif cf_cleanup_on and cf_session:
                    zone_id, cf_acc = get_zone_cached(cf_session, root_domain, cache)
                    if zone_id:
                        acc_label = cf_acc
                        cf_note = cleanup_ses_dns_records(cf_session, zone_id, root_domain, host, mail_from_sub, cf_cleanup_types)
                    else:
                        cf_note = _zone_missing_msg(cache)

                return {
                    "index": idx, "total": total, "domain": host, "account": acc_label,
                    "target": f"SES Delete ({region})",
                    "result": f"{ses_msg} | {cf_note}",
                    "extra": ("DNS Cleaned: " + ", ".join(sorted(cf_cleanup_types))) if cf_cleanup_on else "SES Only",
                    "ok": ses_ok,
                }

            if ses_mode == "check_status":
                try:
                    check = ses.get_email_identity(EmailIdentity=host)
                    verified = bool(check.get("VerifiedForSendingStatus"))
                    dkim_status = check.get("DkimAttributes", {}).get("Status", "UNKNOWN")
                    mf_domain = check.get("MailFromAttributes", {}).get("MailFromDomain", "-")
                    return {
                        "index": idx, "total": total, "domain": host, "account": f"AWS SES ({prod_label})",
                        "target": f"{region} • MAIL FROM: {mf_domain}",
                        "result": "Verified & Ready for Sending" if verified else f"Not Verified (DKIM: {dkim_status})",
                        "extra": f"DKIM: {dkim_status}", "ok": verified,
                    }
                except Exception:
                    return {"index": idx, "total": total, "domain": host, "account": f"AWS SES ({prod_label})", "target": region, "result": "Not Enrolled in This SES Region", "extra": "-", "ok": False}

            zone_id, account = get_zone_cached(cf_session, root_domain, cache)
            if not zone_id:
                return {"index": idx, "total": total, "domain": host, "account": "-", "target": f"SES ({region})", "result": _zone_missing_msg(cache), "extra": "-", "ok": False}

            create_kwargs = {"EmailIdentity": host}
            if config_set_name.strip():
                create_kwargs["ConfigurationSetName"] = config_set_name.strip()

            try:
                resp = ses.create_email_identity(**create_kwargs)
            except ses.exceptions.AlreadyExistsException:
                resp = ses.get_email_identity(EmailIdentity=host)

            dkim_tokens = resp.get("DkimAttributes", {}).get("Tokens", []) or ses.get_email_identity(EmailIdentity=host).get("DkimAttributes", {}).get("Tokens", [])
            if not dkim_tokens:
                return {"index": idx, "total": total, "domain": host, "account": account, "target": f"SES ({region})", "result": "No DKIM tokens returned by AWS SES", "extra": "-", "ok": False}

            cf_dns_url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"
            dkim_added, dkim_errors = 0, []
            for tok in dkim_tokens:
                fqdn_cname = f"{tok}._domainkey.{host}".lower()
                target_cname = f"{tok}.dkim.amazonses.com"
                c_resp = cf_session.post(cf_dns_url, json={"type": "CNAME", "name": fqdn_cname, "content": target_cname, "ttl": 1, "proxied": False}, timeout=TIMEOUT).json()
                if c_resp.get("success"):
                    dkim_added += 1
                else:
                    err_msg = (c_resp.get("errors") or [{}])[0].get("message", "CNAME failed")
                    if "already exists" in err_msg.lower() or "identical" in err_msg.lower():
                        dkim_added += 1
                    else:
                        dkim_errors.append(err_msg)

            if dkim_added < 3:
                return {"index": idx, "total": total, "domain": host, "account": account, "target": f"SES ({region})", "result": f"DKIM CNAME Error ({dkim_added}/3): {', '.join(dkim_errors)}", "extra": "Check CF Token DNS Edit Permission", "ok": False}

            records_summary = [f"{dkim_added}/3 DKIM CNAME"]
            mf_clean = mail_from_sub.strip().strip(".")
            if enable_mail_from == "true" and mf_clean:
                mf_fqdn = f"{mf_clean}.{host}"
                try:
                    ses.put_email_identity_mail_from_attributes(EmailIdentity=host, MailFromDomain=mf_fqdn, BehaviorOnMxFailure="USE_DEFAULT_VALUE")
                    mf_rel = mf_fqdn if mf_fqdn == root_domain else mf_fqdn.replace("." + root_domain, "")
                    manage_dns_record(cf_session, zone_id, root_domain, "replace", "MX", mf_rel, f"feedback-smtp.{region}.amazonses.com", proxied=False, priority=10)
                    merge_spf_record(cf_session, zone_id, root_domain, mf_rel, "amazonses.com")
                    records_summary.append(f"MAIL FROM ({mf_clean})")
                except Exception:
                    pass

            if add_root_spf == "true":
                root_rel = "@" if host == root_domain else host.replace("." + root_domain, "")
                ok_spf, spf_note = merge_spf_record(cf_session, zone_id, root_domain, root_rel, "amazonses.com")
                if ok_spf:
                    records_summary.append(spf_note)

            if add_ses_dmarc == "true":
                dmarc_rel = "_dmarc" if host == root_domain else f"_dmarc.{host.replace('.' + root_domain, '')}"
                rua_clean = dmarc_rua.strip()
                if rua_clean and not rua_clean.startswith("mailto:"):
                    rua_clean = f"mailto:{rua_clean}"
                policy = (dmarc_policy or "none").strip().lower()
                if policy == "amazon":
                    # Exact record the Amazon SES console shows under "Publish DNS records" (no rua).
                    dmarc_val = "v=DMARC1; p=none;"
                else:
                    if policy not in ("none", "quarantine", "reject"):
                        policy = "none"
                    dmarc_val = f"v=DMARC1; p={policy}; rua={rua_clean};" if rua_clean else f"v=DMARC1; p={policy};"
                ok_dmarc, dmarc_note = ensure_single_dmarc(cf_session, zone_id, root_domain, dmarc_rel, dmarc_val,
                                                           existing="replace" if dmarc_existing == "replace" else "keep")
                if ok_dmarc:
                    records_summary.append(dmarc_note)

            topic = sns_topic_arn.strip()
            if topic:
                try:
                    ses_v1.set_identity_notification_topic(Identity=host, NotificationType="Bounce", SnsTopic=topic)
                    ses_v1.set_identity_notification_topic(Identity=host, NotificationType="Complaint", SnsTopic=topic)
                    ses_v1.set_identity_feedback_forwarding_enabled(Identity=host, ForwardingEnabled=False)
                    records_summary.append("SNS Feedback")
                except Exception:
                    pass

            check = ses.get_email_identity(EmailIdentity=host)
            verified = bool(check.get("VerifiedForSendingStatus"))
            dkim_status = check.get("DkimAttributes", {}).get("Status", "PENDING")

            return {
                "index": idx, "total": total, "domain": host, "account": account,
                "target": f"SES ({region} • {prod_label}) • {' + '.join(records_summary)}",
                "result": "Verified & Ready for Sending (SES)" if verified else f"Records Added — SES Status: {dkim_status}",
                "extra": f"DKIM: {dkim_status}", "ok": True,
            }
        except Exception as exc:
            return {"index": idx, "total": total, "domain": host, "account": "-", "target": f"SES ({region})", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, domains, work, concurrency=6))


# ==========================================
# TAB 12: JOB HISTORY READ ENDPOINTS
# ==========================================
@app.get("/api/jobs")
async def get_jobs(request: Request):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT id, created_at, tab_id, endpoint, label, total, ok, fail FROM jobs ORDER BY id DESC LIMIT 100").fetchall()
    conn.close()
    return {"jobs": [dict(r) for r in rows]}


@app.get("/api/jobs/{job_id}")
async def get_job_detail(request: Request, job_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
    conn.close()
    if not row:
        return {"error": "Job not found"}
    return {
        "id": row["id"],
        "tab_id": row["tab_id"],
        "endpoint": row["endpoint"],
        "label": row["label"],
        "results": json.loads(row["results_json"]),
    }


# ==========================================
# TAB 15: BULK DOMAIN AUTO-RENEW MANAGEMENT
# ==========================================
@app.post("/api/bulk-auto-renew")
async def bulk_auto_renew(request: Request):
    import asyncio
    import json as _json
    import re as _re
    import ssl
    import urllib.request
    import urllib.parse
    import urllib.error

    _ssl_ctx = ssl.create_default_context()

    def _cf_headers(cred: str) -> dict:
        cred = cred.strip()
        if ":" in cred and "@" in cred.split(":", 1)[0]:
            email, gkey = cred.split(":", 1)
            return {
                "X-Auth-Email": email.strip(),
                "X-Auth-Key": gkey.strip(),
                "Content-Type": "application/json",
            }
        return {
            "Authorization": f"Bearer {cred}",
            "Content-Type": "application/json",
        }

    def _http_call(method: str, url: str, headers: dict = None, body_obj=None, timeout: int = 25):
        req_headers = {
            "User-Agent": "Mozilla/5.0 (OperationsControlCenter/1.0)",
            "Accept": "application/json,text/xml,*/*",
        }
        if headers:
            req_headers.update(headers)
        raw_data = None
        if body_obj is not None:
            raw_data = _json.dumps(body_obj).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=raw_data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ssl_ctx) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", errors="replace")
        except urllib.error.URLError as e:
            reason = getattr(e, "reason", e)
            return 0, f"URLError: {reason}"
        except Exception as e:
            return 0, f"{type(e).__name__}: {e}"

    def _extract_cf_error(raw_txt: str, fallback_code: int) -> str:
        try:
            obj = _json.loads(raw_txt)
            if isinstance(obj.get("result"), dict) and obj["result"].get("message"):
                return str(obj["result"]["message"])
            if obj.get("errors"):
                msg = (obj["errors"][0] or {}).get("message")
                if msg:
                    return str(msg)
        except Exception:
            pass
        return f"HTTP {fallback_code}"

    def _extract_exp_from_text(txt_val: str) -> str:
        m = _re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", txt_val or "")
        return m.group(1) if m else "-"

    try:
        data = await request.json()
        raw_text = data.get("domains_text", "") or ""
        seen = set()
        domains = []
        for line in raw_text.replace("\\r\\n", "\n").replace("\\n", "\n").replace(",", "\n").splitlines():
            d = (
                line.strip()
                .lower()
                .removeprefix("https://")
                .removeprefix("http://")
                .split("/")[0]
                .split(":")[0]
                .rstrip(".")
            )
            if d and "." in d and d not in seen:
                seen.add(d)
                domains.append(d)

        if not domains:
            return JSONResponse({"ok": False, "error": "No valid domains provided."}, status_code=400)

        registrar = (data.get("registrar") or "auto").strip().lower()
        action = (data.get("action") or "enable").strip().lower()
        def _is_global_cf_cred(cred_s: str) -> bool:
            c = (cred_s or "").strip()
            return ":" in c and "@" in c.split(":", 1)[0]

        merged_cf_tokens: list[str] = []
        for raw_t in [*(data.get("cf_tokens") or []), DEFAULT_TOKEN]:
            ts = str(raw_t or "").strip()
            if ts and ts != "cfut_dummy" and ts not in merged_cf_tokens:
                merged_cf_tokens.append(ts)
        try:
            for item in _load_saved_accounts_grouped().get("cf", []):
                ts = str(item.get("token") or "").strip()
                if ts and ts != "cfut_dummy" and ts not in merged_cf_tokens:
                    merged_cf_tokens.append(ts)
        except Exception:
            pass
        # Prefer email:GlobalAPIKey credentials first because CF Registrar API requires Global API Key or Domain Registrar scope
        cf_tokens = sorted(merged_cf_tokens, key=lambda t: (0 if _is_global_cf_cred(t) else 1))

        dynadot_key = (data.get("dynadot_key") or "").strip() or DEFAULT_DYNADOT_KEY
        namecheap_user = (data.get("namecheap_user") or "").strip()
        namecheap_key = (data.get("namecheap_key") or "").strip()
        namecheap_ip = (data.get("namecheap_ip") or "").strip()
        godaddy_key = (data.get("godaddy_key") or "").strip()
        godaddy_secret = (data.get("godaddy_secret") or "").strip()

        target_renew = action == "enable"
        sem = asyncio.Semaphore(10)
        dyna_lock = asyncio.Lock()

        cf_accounts_cache = []
        cf_token_errors = []
        if registrar in ("cloudflare", "auto") and cf_tokens:
            for token in cf_tokens:
                hdrs = _cf_headers(token)
                st, txt = await asyncio.to_thread(
                    _http_call,
                    "GET",
                    "https://api.cloudflare.com/client/v4/accounts?per_page=50",
                    hdrs,
                )
                if st == 200:
                    try:
                        for acct in (_json.loads(txt).get("result") or []):
                            if acct.get("id"):
                                cf_accounts_cache.append(
                                    (token, hdrs, acct["id"], acct.get("name") or acct["id"][:8])
                                )
                    except Exception:
                        pass
                else:
                    cf_token_errors.append(f"HTTP {st}")

        async def _resolve_zone_candidates(domain: str) -> list[tuple[str, dict, str, str]]:
            cands: list[tuple[str, dict, str, str]] = []
            seen_pairs: set[tuple[str, str]] = set()
            for token in cf_tokens:
                hdrs = _cf_headers(token)
                zst, ztxt = await asyncio.to_thread(
                    _http_call,
                    "GET",
                    f"https://api.cloudflare.com/client/v4/zones?name={urllib.parse.quote(domain)}",
                    hdrs,
                )
                if zst == 200:
                    zres = _json.loads(ztxt).get("result") or []
                    if zres and (zres[0].get("account") or {}).get("id"):
                        acct_obj = zres[0]["account"]
                        aid = acct_obj["id"]
                        aname = acct_obj.get("name") or aid[:8]
                        if (token, aid) not in seen_pairs:
                            seen_pairs.add((token, aid))
                            cands.append((token, hdrs, aid, aname))
            return cands

        async def _check_or_update_cf_domain(domain: str, cred_raw: str, hdrs: dict, acct_id: str, acct_name: str):
            cf_dash_url = f"https://dash.cloudflare.com/{acct_id}/domains/registrations"
            dom_url = f"https://api.cloudflare.com/client/v4/accounts/{acct_id}/registrar/domains/{domain}"
            st, txt = await asyncio.to_thread(_http_call, "GET", dom_url, hdrs)
            if st == 200:
                parsed = _json.loads(txt)
                if parsed.get("success"):
                    info = parsed.get("result") or {}
                    cur_renew = bool(info.get("auto_renew"))
                    exp = (info.get("expires_at") or "")[:10] or "-"
                    if action == "status":
                        return "done", {
                            "domain": domain,
                            "ok": True,
                            "account": acct_name,
                            "account_id": acct_id,
                            "cf_dash_url": cf_dash_url,
                            "auto_renew": cur_renew,
                            "expires_at": exp,
                            "detail": f"[Cloudflare Registrar] Auto-Renew: {'ENABLED' if cur_renew else 'DISABLED'}",
                        }
                    if cur_renew == target_renew:
                        return "done", {
                            "domain": domain,
                            "ok": True,
                            "account": acct_name,
                            "account_id": acct_id,
                            "cf_dash_url": cf_dash_url,
                            "auto_renew": cur_renew,
                            "expires_at": exp,
                            "detail": f"[Cloudflare Registrar] Already {'ENABLED' if target_renew else 'DISABLED'}",
                        }
                    pst, ptxt = await asyncio.to_thread(
                        _http_call,
                        "PUT",
                        dom_url,
                        hdrs,
                        {"auto_renew": target_renew},
                    )
                    if pst == 200 and _json.loads(ptxt).get("success"):
                        return "done", {
                            "domain": domain,
                            "ok": True,
                            "account": acct_name,
                            "account_id": acct_id,
                            "cf_dash_url": cf_dash_url,
                            "auto_renew": target_renew,
                            "expires_at": exp,
                            "detail": f"[Cloudflare Registrar] Auto-Renew set to {'ENABLED' if target_renew else 'DISABLED'}",
                        }
                    err_msg = _extract_cf_error(ptxt, pst)
                    return "blocked", {
                        "domain": domain,
                        "ok": False,
                        "account": acct_name,
                        "account_id": acct_id,
                        "cf_dash_url": cf_dash_url,
                        "auto_renew": cur_renew,
                        "expires_at": exp,
                        "detail": f"[Cloudflare Registrar] {err_msg} — Toggle in CF Dashboard",
                    }
            cf_msg = _extract_cf_error(txt, st)
            if "doesn't belong" in cf_msg.lower() or st == 404:
                return "not_in_acct", f"CF ({acct_name}): Not in CF Registrar"
            hint_msg = f"{cf_msg} — Toggle in CF Dashboard"
            if st in (401, 403) or "authentication error" in cf_msg.lower():
                if not _is_global_cf_cred(cred_raw):
                    hint_msg = (
                        f"{cf_msg}: Cloudflare Registrar requires email:GlobalAPIKey "
                        "(or a token with Account > Domain Registrar:Edit). "
                        "Save email:GlobalAPIKey in the CF box or toggle in CF Dashboard"
                    )
            return "blocked", {
                "domain": domain,
                "ok": False,
                "account": acct_name,
                "account_id": acct_id,
                "cf_dash_url": cf_dash_url,
                "auto_renew": None,
                "expires_at": "-",
                "detail": f"[Cloudflare Registrar] {hint_msg}",
            }

        async def process_domain(domain: str):
            async with sem:
                notes = []
                matched_acct_name = "Not Found"
                matched_acct_id = ""
                matched_dash_url = ""
                cf_blocked_result = None

                if registrar in ("cloudflare", "auto"):
                    if not cf_tokens:
                        notes.append("No CF token saved")
                    else:
                        zone_cands = await _resolve_zone_candidates(domain)
                        tried_pairs: set[tuple[str, str]] = set()
                        for cred_raw, hdrs, acct_id, acct_name in zone_cands:
                            tried_pairs.add((cred_raw, acct_id))
                            matched_acct_name = acct_name
                            matched_acct_id = acct_id
                            matched_dash_url = f"https://dash.cloudflare.com/{acct_id}/domains/registrations"
                            status_tag, res_obj = await _check_or_update_cf_domain(domain, cred_raw, hdrs, acct_id, acct_name)
                            if status_tag == "done":
                                return res_obj
                            if status_tag == "blocked":
                                if cf_blocked_result is None or _is_global_cf_cred(cred_raw):
                                    cf_blocked_result = res_obj
                            else:
                                notes.append(res_obj)

                        if cf_accounts_cache:
                            checked = 0
                            for cred_raw, hdrs, acct_id, acct_name in cf_accounts_cache:
                                if (cred_raw, acct_id) in tried_pairs:
                                    continue
                                checked += 1
                                status_tag, res_obj = await _check_or_update_cf_domain(domain, cred_raw, hdrs, acct_id, acct_name)
                                if status_tag == "done":
                                    return res_obj
                                if status_tag == "blocked":
                                    if cf_blocked_result is None or _is_global_cf_cred(cred_raw):
                                        cf_blocked_result = res_obj
                                else:
                                    notes.append(res_obj)
                            if not cf_blocked_result and not zone_cands and checked:
                                notes.append(f"Not registered across {checked} CF account(s)")
                        elif not zone_cands and not cf_blocked_result:
                            notes.append(f"CF auth failed ({', '.join(cf_token_errors) or 'check CF token'})")

                        if cf_blocked_result and registrar == "cloudflare":
                            return cf_blocked_result

                if registrar in ("dynadot", "auto") and dynadot_key:
                    async with dyna_lock:
                        q_info = urllib.parse.urlencode(
                            {"key": dynadot_key, "command": "domain_info", "domain": domain}
                        )
                        st, txt = await asyncio.to_thread(
                            _http_call, "GET", f"https://api.dynadot.com/api3.json?{q_info}"
                        )
                        if st == 200:
                            try:
                                resp_block = _json.loads(txt).get("DomainInfoResponse") or {}
                                if str(resp_block.get("ResponseCode")) == "0":
                                    d_info = resp_block.get("DomainInfo") or {}
                                    renew_opt = str(d_info.get("RenewOption") or "").lower()
                                    is_enabled = renew_opt in ("auto", "autorenew", "1", "true", "yes")
                                    exp_dyna = str(d_info.get("Expiration") or d_info.get("ExpireDate") or "")[:10] or "-"
                                    if action == "status":
                                        await asyncio.sleep(0.35)
                                        return {
                                            "domain": domain,
                                            "ok": True,
                                            "account": "Dynadot",
                                            "auto_renew": is_enabled,
                                            "expires_at": exp_dyna,
                                            "detail": f"[Dynadot] Auto-Renew: {'ENABLED' if is_enabled else 'DISABLED'} ({d_info.get('RenewOption') or 'N/A'})",
                                        }
                                    q_set = urllib.parse.urlencode(
                                        {
                                            "key": dynadot_key,
                                            "command": "set_renew_option",
                                            "domain": domain,
                                            "renew_option": "auto" if target_renew else "donot",
                                        }
                                    )
                                    sst, stxt = await asyncio.to_thread(
                                        _http_call,
                                        "GET",
                                        f"https://api.dynadot.com/api3.json?{q_set}",
                                    )
                                    await asyncio.sleep(0.35)
                                    set_json = (
                                        (_json.loads(stxt).get("SetRenewOptionResponse") or {})
                                        if sst == 200
                                        else {}
                                    )
                                    if str(set_json.get("ResponseCode")) == "0":
                                        return {
                                            "domain": domain,
                                            "ok": True,
                                            "account": "Dynadot",
                                            "auto_renew": target_renew,
                                            "expires_at": exp_dyna,
                                            "detail": f"[Dynadot] Auto-Renew set to {'ENABLED (auto)' if target_renew else 'DISABLED (donot)'}",
                                        }
                                    return {
                                        "domain": domain,
                                        "ok": False,
                                        "account": "Dynadot",
                                        "auto_renew": is_enabled,
                                        "expires_at": exp_dyna,
                                        "detail": f"[Dynadot] {set_json.get('Error') or stxt[:160]}",
                                    }
                                else:
                                    notes.append(f"Dynadot: {resp_block.get('Error') or 'Domain not found'}")
                            except Exception as exc:
                                notes.append(f"Dynadot parse error: {exc}")
                        elif st == 0:
                            notes.append(f"Dynadot Network Error ({txt[:160]})")
                        else:
                            notes.append(f"Dynadot HTTP {st} ({txt[:140]})")
                        await asyncio.sleep(0.35)

                if registrar in ("godaddy", "auto") and godaddy_key and godaddy_secret:
                    gd_hdrs = {
                        "Authorization": f"sso-key {godaddy_key}:{godaddy_secret}",
                        "Content-Type": "application/json",
                    }
                    gd_url = f"https://api.godaddy.com/v1/domains/{domain}"
                    st, txt = await asyncio.to_thread(_http_call, "GET", gd_url, gd_hdrs)
                    if st == 200:
                        gd_data = _json.loads(txt)
                        cur_gd = bool(gd_data.get("renewAuto"))
                        exp_gd = (gd_data.get("expires") or "")[:10] or "-"
                        if action == "status":
                            return {
                                "domain": domain,
                                "ok": True,
                                "account": "GoDaddy",
                                "auto_renew": cur_gd,
                                "expires_at": exp_gd,
                                "detail": f"[GoDaddy] Auto-Renew: {'ENABLED' if cur_gd else 'DISABLED'}",
                            }
                        pst, ptxt = await asyncio.to_thread(
                            _http_call, "PATCH", gd_url, gd_hdrs, {"renewAuto": target_renew}
                        )
                        if pst in (200, 204):
                            return {
                                "domain": domain,
                                "ok": True,
                                "account": "GoDaddy",
                                "auto_renew": target_renew,
                                "expires_at": exp_gd,
                                "detail": f"[GoDaddy] Auto-Renew set to {'ENABLED' if target_renew else 'DISABLED'}",
                            }
                        return {
                            "domain": domain,
                            "ok": False,
                            "account": "GoDaddy",
                            "auto_renew": cur_gd,
                            "expires_at": exp_gd,
                            "detail": f"[GoDaddy] HTTP {pst}: {ptxt[:140]}",
                        }
                    else:
                        notes.append(f"GoDaddy HTTP {st}")

                if registrar in ("namecheap", "auto") and namecheap_user and namecheap_key and namecheap_ip:
                    q_nc = urllib.parse.urlencode(
                        {
                            "ApiUser": namecheap_user,
                            "ApiKey": namecheap_key,
                            "UserName": namecheap_user,
                            "ClientIp": namecheap_ip,
                            "Command": "namecheap.domains.getInfo",
                            "DomainName": domain,
                        }
                    )
                    st, txt = await asyncio.to_thread(
                        _http_call, "GET", f"https://api.namecheap.com/xml.response?{q_nc}"
                    )
                    if st == 200 and 'Status="OK"' in txt:
                        is_auto = 'AutoRenew="true"' in txt or 'AutoRenew="True"' in txt
                        exp_nc = _extract_exp_from_text(txt)
                        if action == "status":
                            return {
                                "domain": domain,
                                "ok": True,
                                "account": namecheap_user,
                                "auto_renew": is_auto,
                                "expires_at": exp_nc,
                                "detail": f"[Namecheap] Auto-Renew: {'ENABLED' if is_auto else 'DISABLED'}",
                            }
                        q_nc_set = urllib.parse.urlencode(
                            {
                                "ApiUser": namecheap_user,
                                "ApiKey": namecheap_key,
                                "UserName": namecheap_user,
                                "ClientIp": namecheap_ip,
                                "Command": "namecheap.domains.setAutoRenew",
                                "DomainName": domain,
                                "AutoRenew": "true" if target_renew else "false",
                            }
                        )
                        sst, stxt = await asyncio.to_thread(
                            _http_call, "GET", f"https://api.namecheap.com/xml.response?{q_nc_set}"
                        )
                        if sst == 200 and 'Status="OK"' in stxt:
                            return {
                                "domain": domain,
                                "ok": True,
                                "account": namecheap_user,
                                "auto_renew": target_renew,
                                "expires_at": exp_nc,
                                "detail": f"[Namecheap] Auto-Renew set to {'ENABLED' if target_renew else 'DISABLED'}",
                            }
                        return {
                            "domain": domain,
                            "ok": False,
                            "account": namecheap_user,
                            "auto_renew": is_auto,
                            "expires_at": exp_nc,
                            "detail": f"[Namecheap] {stxt[:160]}",
                        }
                    else:
                        notes.append(f"Namecheap HTTP {st}")

                if cf_blocked_result:
                    return cf_blocked_result

                dedup_notes = list(dict.fromkeys(notes))
                res_payload = {
                    "domain": domain,
                    "ok": False,
                    "account": matched_acct_name,
                    "auto_renew": None,
                    "expires_at": "-",
                    "detail": " | ".join(dedup_notes) if dedup_notes else "Domain not found in selected registrar(s).",
                }
                if matched_acct_id:
                    res_payload["account_id"] = matched_acct_id
                    res_payload["cf_dash_url"] = matched_dash_url
                return res_payload

        results = await asyncio.gather(*(process_domain(d) for d in domains))
        ok_count = sum(1 for r in results if r["ok"])
        return {
            "ok": True,
            "total": len(results),
            "passed": ok_count,
            "failed": len(results) - ok_count,
            "results": results,
        }
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Server error in bulk_auto_renew: {exc}"}, status_code=500)


# ==========================================
# TAB 16: BULK WEBSITE STATUS CHECKER
# ==========================================
@app.post("/api/bulk-site-check")
async def bulk_site_check(request: Request):
    import asyncio
    import socket
    import ssl
    import time as _time
    import urllib.request
    import urllib.error

    try:
        data = await request.json()
    except Exception:
        form_data = await request.form()
        data = dict(form_data)

    raw_text = data.get("domains_text", "") or ""
    seen = set()
    domains = []
    for line in str(raw_text).replace(",", "\n").splitlines():
        d = (
            line.strip()
            .lower()
            .removeprefix("https://")
            .removeprefix("http://")
            .split("/")[0]
            .split(":")[0]
            .rstrip(".")
        )
        if d and "." in d and d not in seen:
            seen.add(d)
            domains.append(d)

    if not domains:
        return JSONResponse({"ok": False, "error": "No valid domains provided."}, status_code=400)

    req_timeout = max(3, min(int(data.get("timeout_sec") or 10), 30))
    concurrency = max(1, min(int(data.get("concurrency") or 15), 40))
    follow_redirects = str(data.get("follow_redirects", "true")).lower() != "false"
    check_path = (data.get("check_path") or "/").strip()
    if not check_path.startswith("/"):
        check_path = "/" + check_path

    sem = asyncio.Semaphore(concurrency)

    class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    def _extract_server_cdn(hdr_lower: dict) -> str:
        srv = hdr_lower.get("server", "")
        if "cf-ray" in hdr_lower or "cloudflare" in srv:
            return "Cloudflare"
        if "x-amz-cf-id" in hdr_lower or "cloudfront" in srv:
            return "Amazon CloudFront"
        if "amazons3" in srv:
            return "Amazon S3"
        if srv:
            return srv[:40].title()
        return ""

    def _extract_html_title(resp, hdr_lower: dict) -> str:
        ctype = hdr_lower.get("content-type", "")
        if ctype and "html" not in ctype and "xml" not in ctype:
            return ""
        try:
            raw_chunk = resp.read(32768) or b""
            if "gzip" in hdr_lower.get("content-encoding", "") and raw_chunk[:2] == b"\x1f\x8b":
                raw_chunk = gzip.decompress(raw_chunk)
            text = raw_chunk.decode("utf-8", errors="ignore")
            m = re.search(r"<title[^>]*>(.*?)</title>", text, flags=re.I | re.S)
            if m:
                import html as _html
                cleaned = re.sub(r"\s+", " ", _html.unescape(m.group(1))).strip()
                return cleaned[:120]
        except Exception:
            pass
        return ""

    def _get_ssl_cert_expiry(domain: str, ssl_ctx: ssl.SSLContext) -> Tuple[str, Optional[int]]:
        try:
            with socket.create_connection((domain, 443), timeout=min(req_timeout, 5)) as raw_sock:
                with ssl_ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                    cert = tls_sock.getpeercert() or {}
                    not_after = cert.get("notAfter")
                    if not_after:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (exp_dt - datetime.now(timezone.utc)).days
                        return exp_dt.strftime("%Y-%m-%d"), days_left
        except Exception:
            pass
        return "", None

    def _probe_single_url(url: str, ssl_ctx: ssl.SSLContext):
        t0 = _time.perf_counter()
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        opener = (
            urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl_ctx))
            if follow_redirects
            else urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl_ctx), _NoRedirectHandler())
        )
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=req_timeout) as resp:
                ms = int((_time.perf_counter() - t0) * 1000)
                code = int(getattr(resp, "status", 200) or 200)
                final_url = resp.geturl() or url
                hdr_lower = {k.lower(): v.lower() for k, v in (resp.headers.items() if resp.headers else [])}
                x_frame = hdr_lower.get("x-frame-options", "")
                csp = hdr_lower.get("content-security-policy", "")
                frame_blocked = ("deny" in x_frame) or ("sameorigin" in x_frame) or ("frame-ancestors 'none'" in csp) or ("frame-ancestors 'self'" in csp)
                return {
                    "ok": True,
                    "http_code": code,
                    "response_ms": ms,
                    "final_url": final_url,
                    "frame_blocked": frame_blocked,
                    "page_title": _extract_html_title(resp, hdr_lower),
                    "server_cdn": _extract_server_cdn(hdr_lower),
                    "error": "",
                    "category": "working" if 200 <= code < 400 else "not_working",
                }
        except urllib.error.HTTPError as he:
            ms = int((_time.perf_counter() - t0) * 1000)
            code = int(he.code or 0)
            reason = str(he.reason or f"HTTP {code}")
            hdr_lower = {k.lower(): v.lower() for k, v in (he.headers.items() if he.headers else [])}
            return {
                "ok": False,
                "http_code": code,
                "response_ms": ms,
                "final_url": url,
                "frame_blocked": True,
                "page_title": _extract_html_title(he, hdr_lower),
                "server_cdn": _extract_server_cdn(hdr_lower),
                "error": f"HTTP {code}: {reason}",
                "category": "not_working",
            }
        except ssl.SSLError as se:
            ms = int((_time.perf_counter() - t0) * 1000)
            return {
                "ok": False,
                "http_code": 0,
                "response_ms": ms,
                "final_url": url,
                "frame_blocked": True,
                "error": f"SSL Error: {str(se.reason or se)[:120]}",
                "category": "connection_issue",
            }
        except urllib.error.URLError as ue:
            ms = int((_time.perf_counter() - t0) * 1000)
            reason = ue.reason
            if isinstance(reason, ssl.SSLError):
                return {
                    "ok": False,
                    "http_code": 0,
                    "response_ms": ms,
                    "final_url": url,
                    "frame_blocked": True,
                    "error": f"SSL Error: {str(reason.reason or reason)[:120]}",
                    "category": "connection_issue",
                }
            if isinstance(reason, socket.gaierror):
                return {
                    "ok": False,
                    "http_code": 0,
                    "response_ms": ms,
                    "final_url": url,
                    "frame_blocked": True,
                    "error": f"DNS Error: {str(reason)[:120]}",
                    "category": "connection_issue",
                }
            if isinstance(reason, TimeoutError) or "timed out" in str(reason).lower():
                return {
                    "ok": False,
                    "http_code": 0,
                    "response_ms": ms,
                    "final_url": url,
                    "frame_blocked": True,
                    "error": f"Timeout ({req_timeout}s): {str(reason)[:100]}",
                    "category": "connection_issue",
                }
            return {
                "ok": False,
                "http_code": 0,
                "response_ms": ms,
                "final_url": url,
                "frame_blocked": True,
                "error": f"Connection Error: {str(reason)[:120]}",
                "category": "connection_issue",
            }
        except TimeoutError:
            ms = int((_time.perf_counter() - t0) * 1000)
            return {
                "ok": False,
                "http_code": 0,
                "response_ms": ms,
                "final_url": url,
                "frame_blocked": True,
                "error": f"Timeout after {req_timeout}s",
                "category": "connection_issue",
            }
        except Exception as exc:
            ms = int((_time.perf_counter() - t0) * 1000)
            msg = str(exc).strip() or type(exc).__name__
            low = msg.lower()
            if "getaddrinfo" in low or "name or service not known" in low or "dns" in low:
                err_fmt = f"DNS Error: {msg[:120]}"
                cat = "connection_issue"
            elif "ssl" in low or "certificate" in low:
                err_fmt = f"SSL Error: {msg[:120]}"
                cat = "connection_issue"
            elif "timed out" in low or "timeout" in low:
                err_fmt = f"Timeout: {msg[:120]}"
                cat = "connection_issue"
            else:
                err_fmt = f"Error: {msg[:120]}"
                cat = "connection_issue"
            return {
                "ok": False,
                "http_code": 0,
                "response_ms": ms,
                "final_url": url,
                "frame_blocked": True,
                "error": err_fmt,
                "category": cat,
            }

    def _check_domain_sync(domain: str) -> dict:
        resolved_ip = ""
        try:
            resolved_ip = socket.gethostbyname(domain)
        except socket.gaierror as ge:
            return {
                "domain": domain,
                "ok": False,
                "status_label": "Connection Issue",
                "status_color": "yellow",
                "http_code": 0,
                "response_ms": 0,
                "resolved_ip": "",
                "page_title": "",
                "server_cdn": "",
                "ssl_expiry": "",
                "ssl_days_left": None,
                "error": f"DNS Error: {str(ge)[:120]}",
                "preview_url": "",
                "frame_blocked": True,
            }
        except Exception:
            pass

        strict_ctx = ssl.create_default_context()
        https_res = _probe_single_url(f"https://{domain}{check_path}", strict_ctx)
        if https_res["category"] == "working":
            ssl_exp, ssl_days = _get_ssl_cert_expiry(domain, strict_ctx)
            return {
                "domain": domain,
                "ok": True,
                "status_label": "Working",
                "status_color": "green",
                "http_code": https_res["http_code"],
                "response_ms": https_res["response_ms"],
                "resolved_ip": resolved_ip,
                "page_title": https_res.get("page_title", ""),
                "server_cdn": https_res.get("server_cdn", ""),
                "ssl_expiry": ssl_exp,
                "ssl_days_left": ssl_days,
                "error": "",
                "preview_url": https_res["final_url"],
                "frame_blocked": https_res["frame_blocked"],
            }

        http_res = _probe_single_url(f"http://{domain}{check_path}", strict_ctx)
        if http_res["category"] == "working":
            return {
                "domain": domain,
                "ok": True,
                "status_label": "Working (HTTP Only)",
                "status_color": "green",
                "http_code": http_res["http_code"],
                "response_ms": http_res["response_ms"],
                "resolved_ip": resolved_ip,
                "page_title": http_res.get("page_title", ""),
                "server_cdn": http_res.get("server_cdn", ""),
                "ssl_expiry": "",
                "ssl_days_left": None,
                "error": https_res["error"] if https_res["error"] else "HTTPS unavailable, HTTP active",
                "preview_url": http_res["final_url"],
                "frame_blocked": http_res["frame_blocked"],
            }

        best = https_res if https_res["http_code"] >= 400 else (http_res if http_res["http_code"] >= 400 else https_res)
        if best["category"] == "not_working":
            ssl_exp, ssl_days = _get_ssl_cert_expiry(domain, strict_ctx) if best is https_res else ("", None)
            return {
                "domain": domain,
                "ok": False,
                "status_label": "Not Working",
                "status_color": "red",
                "http_code": best["http_code"],
                "response_ms": best["response_ms"],
                "resolved_ip": resolved_ip,
                "page_title": best.get("page_title", ""),
                "server_cdn": best.get("server_cdn", ""),
                "ssl_expiry": ssl_exp,
                "ssl_days_left": ssl_days,
                "error": best["error"],
                "preview_url": best["final_url"] if best["http_code"] in (404, 403, 500, 502, 503) else "",
                "frame_blocked": best["frame_blocked"],
            }

        return {
            "domain": domain,
            "ok": False,
            "status_label": "Connection Issue",
            "status_color": "yellow",
            "http_code": best["http_code"],
            "response_ms": best["response_ms"],
            "resolved_ip": resolved_ip,
            "page_title": "",
            "server_cdn": "",
            "ssl_expiry": "",
            "ssl_days_left": None,
            "error": best["error"],
            "preview_url": "",
            "frame_blocked": True,
        }

    async def _run_with_sem(dom: str) -> dict:
        async with sem:
            return await asyncio.to_thread(_check_domain_sync, dom)

    try:
        results = await asyncio.gather(*(_run_with_sem(d) for d in domains))
        working_cnt = sum(1 for r in results if r["status_color"] == "green")
        not_working_cnt = sum(1 for r in results if r["status_color"] == "red")
        conn_issue_cnt = sum(1 for r in results if r["status_color"] == "yellow")
        failed_cnt = not_working_cnt + conn_issue_cnt
        return {
            "ok": True,
            "total": len(results),
            "working": working_cnt,
            "failed": failed_cnt,
            "not_working": not_working_cnt,
            "connection_issue": conn_issue_cnt,
            "results": results,
        }
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Server error in bulk_site_check: {exc}"}, status_code=500)


# ==========================================
# TAB 17: AWS SES REPORTS DOWNLOAD & MANAGEMENT
# ==========================================
import threading

SES_REPORT_CSV_COLUMNS = [
    "timestamp",
    "event_type",
    "bounce_type",
    "bounce_subtype",
    "message_id",
    "source_arn",
    "sending_account_id",
    "from_address",
    "recipient",
    "subject",
    "smtp_response",
    "remote_mta_ip",
    "reporting_mta",
    "diagnostic_code",
    "user_agent",
    "link_url",
    "region",
    "configuration_set",
]

SES_ALL_CATEGORIES = [
    "Send",
    "Delivery",
    "Bounce",
    "Permanent Bounce",
    "Transient Bounce",
    "Delivery Delay",
    "Complaint",
    "Reject",
    "Rendering Failure",
    "Open",
    "Click",
    "Subscription",
]


def _normalize_ses_category(raw_cat: str, bounce_type: str = "") -> str:
    c = (raw_cat or "").strip().lower().replace("_", " ").replace("-", " ")
    bt = (bounce_type or "").strip().lower()
    if c in ("transient bounce", "transist bounce", "transient"):
        return "Transient Bounce"
    if c in ("permanent bounce", "permanent", "undetermined bounce"):
        return "Permanent Bounce"
    if c == "bounce" and bt == "transient":
        return "Transient Bounce"
    if c in ("delivery delay", "deliverydelay", "delay"):
        return "Delivery Delay"
    if c in ("rendering failure", "renderingfailure"):
        return "Rendering Failure"
    mapping = {
        "send": "Send",
        "delivery": "Delivery",
        "bounce": "Bounce",
        "complaint": "Complaint",
        "reject": "Reject",
        "open": "Open",
        "click": "Click",
        "subscription": "Subscription",
    }
    return mapping.get(c, (raw_cat or "Send").strip().title())


def _build_exact_ses_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=SES_REPORT_CSV_COLUMNS,
        extrasaction="ignore",
        lineterminator="\r\n",
    )
    writer.writeheader()
    for r in rows:
        writer.writerow({col: (r.get(col) if r.get(col) is not None else "") for col in SES_REPORT_CSV_COLUMNS})
    return buf.getvalue()


def _query_ses_events(
    start_date: str = "",
    end_date: str = "",
    categories: Optional[list[str]] = None,
    email_filter: str = "",
    message_id_filter: str = "",
    region_filter: str = "",
    account_ids: Optional[list[str]] = None,
) -> list[dict]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    sql = f"SELECT {', '.join(SES_REPORT_CSV_COLUMNS)}, event_date FROM ses_event_records WHERE 1=1"
    params = []

    if start_date:
        sql += " AND event_date >= ?"
        params.append(start_date[:10])
    if end_date:
        sql += " AND event_date <= ?"
        params.append(end_date[:10])
    if region_filter and region_filter.lower() != "all":
        sql += " AND lower(region) = ?"
        params.append(region_filter.strip().lower())
    clean_acct_ids = [str(a).strip() for a in (account_ids or []) if str(a).strip()]
    if clean_acct_ids:
        ph = ",".join("?" for _ in clean_acct_ids)
        sql += f" AND (sending_account_id IN ({ph}) OR sending_account_id = '')"
        params.extend(clean_acct_ids)
    if email_filter:
        ef = f"%{email_filter.strip().lower()}%"
        sql += " AND (lower(recipient) LIKE ? OR lower(from_address) LIKE ?)"
        params.extend([ef, ef])
    if message_id_filter:
        mf = f"%{message_id_filter.strip().lower()}%"
        sql += " AND lower(message_id) LIKE ?"
        params.append(mf)

    sql += " ORDER BY timestamp ASC, id ASC"
    raw_rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
    conn.close()

    allowed_cats = None
    if categories:
        allowed_cats = {_normalize_ses_category(c) for c in categories if str(c).strip()}
        if "Permanent Bounce" in allowed_cats:
            allowed_cats.add("Bounce")
        if "Bounce" in allowed_cats:
            allowed_cats.add("Permanent Bounce")

    deduped = []
    seen_keys = set()
    for row in raw_rows:
        cat_norm = _normalize_ses_category(row.get("event_type", ""), row.get("bounce_type", ""))
        row["event_type"] = cat_norm
        if allowed_cats is not None and allowed_cats and cat_norm not in allowed_cats:
            continue
        k = f"{row.get('message_id','')}|{cat_norm}|{row.get('recipient','')}|{row.get('timestamp','')}"
        if k in seen_keys:
            continue
        seen_keys.add(k)
        deduped.append(row)

    return deduped


def _record_ses_download_history(
    report_date: str,
    filename: str,
    categories: list[str],
    record_count: int,
    status: str = "Completed",
    error_message: str = "",
):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO ses_report_downloads
        (created_at, report_date, filename, categories_json, record_count, status, error_message)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            datetime.now().strftime("%Y-%m-%d %I:%M:%S %p"),
            report_date or datetime.now().strftime("%Y-%m-%d"),
            filename,
            json.dumps(categories or SES_ALL_CATEGORIES),
            int(record_count),
            status,
            str(error_message)[:300],
        ),
    )
    conn.commit()
    conn.close()


def _sanitize_file_token(val: str, fallback: str = "SESAccount") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", (val or "").strip()).strip("_.")
    return cleaned or fallback


def _build_ses_report_filename(
    account_label: str,
    ses_original_account: str,
    generation_date: str = "",
    ext: str = "csv",
) -> str:
    now_dt = datetime.now()
    default_date = f"{now_dt.day}-{now_dt.strftime('%b-%Y')}"
    p_label = _sanitize_file_token(account_label, "SES_Account")
    p_orig = _sanitize_file_token(ses_original_account, p_label)
    p_date = _sanitize_file_token(generation_date or default_date, default_date)
    return f"{p_label}_{p_orig}_{p_date}.{ext.lstrip('.')}"


def _format_ses_report_date_token(dt: Optional[datetime] = None) -> str:
    d = dt or datetime.now()
    return f"{d.day}-{d.strftime('%b-%Y')}"


def _normalize_aws_region(raw_region: str, fallback: str = "us-east-1") -> str:
    txt = (raw_region or "").strip().lower()
    m = re.search(r"\b(eusc-[a-z]+-[a-z]+-\d+|[a-z]{2}(?:-gov)?-[a-z]+-\d+)\b", txt)
    if m:
        return m.group(1)
    if re.fullmatch(r"[a-z0-9-]+", txt):
        return txt
    return fallback


def _resolve_ses_original_account_name(acc_obj: dict) -> str:
    explicit = (acc_obj.get("ses_original_account") or acc_obj.get("original_account_name") or acc_obj.get("account_alias") or "").strip()
    if explicit:
        return explicit
    ak = (acc_obj.get("access_key") or "").strip()
    sk = (acc_obj.get("secret_key") or "").strip()
    reg = _normalize_aws_region(acc_obj.get("region") or "us-east-1")
    if ak and sk:
        if ak in _IAM_ALIAS_CACHE:
            cached_al = _IAM_ALIAS_CACHE[ak]
            if cached_al:
                return cached_al
        else:
            try:
                iam = boto3.client("iam", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
                aliases = (iam.list_account_aliases() or {}).get("AccountAliases") or []
                alias_v = str(aliases[0]).strip() if aliases and str(aliases[0]).strip() else ""
                _IAM_ALIAS_CACHE[ak] = alias_v
                if alias_v:
                    return alias_v
            except Exception:
                _IAM_ALIAS_CACHE[ak] = ""
        try:
            acct_id = _resolve_sts_account_id_cached(ak, sk, reg)
            if acct_id:
                return acct_id
        except Exception:
            pass
    explicit_id = (acc_obj.get("account_id") or "").strip()
    if explicit_id:
        return explicit_id
    return _sanitize_file_token(acc_obj.get("label") or "SES_Account", "SES_Account")


SES_STATS_CSV_COLUMNS = [
    "date",
    "timestamp",
    "account_id",
    "account_label",
    "region",
    "source",
    "send",
    "delivery",
    "bounce",
    "transient_bounce",
    "complaint",
    "reject",
    "open",
    "click",
    "bounce_rate_pct",
    "complaint_rate_pct",
]

SES_SUPPRESSION_CSV_COLUMNS = [
    "last_update_time",
    "account_id",
    "account_label",
    "region",
    "email_address",
    "reason",
    "message_id",
    "feedback_id",
]

SES_IDENTITIES_CSV_COLUMNS = [
    "account_id",
    "account_label",
    "region",
    "identity",
    "identity_type",
    "sending_enabled",
    "verification_status",
    "dkim_status",
    "mail_from_domain",
    "configuration_set",
    "account_mode",
    "max_24h_send",
    "sent_last_24h",
    "max_send_rate",
]

SES_VDM_INSIGHTS_CSV_COLUMNS = [
    "messageid",
    "sendtimestamp",
    "isp",
    "fromaddress",
    "destination",
    "subject",
    "last_delivery_event",
    "last_engagement_event",
    "last_delivery_event_timestamp",
    "last_engagement_event_timestamp",
    "bounce_sub_type",
    "diagnostic_code",
    "opened",
    "clicked",
    "delivered",
    "bounced",
    "complained",
    "source_ip",
    "remote_mta_ip",
    "outgoing_ip",
    "configuration_set",
]


def _csv_quote_aws_ses_cell(val) -> str:
    """Format a cell to match native AWS SES Message Insights CSV quoting."""
    if val is None:
        return ""
    s = str(val)
    if s == "":
        return ""
    return '"' + s.replace('"', '""') + '"'


def _build_vdm_insights_csv(rows: list[dict]) -> str:
    """Build exact 21-column AWS SES VDM Message Insights CSV."""
    lines = [",".join(_csv_quote_aws_ses_cell(col) for col in SES_VDM_INSIGHTS_CSV_COLUMNS)]
    for r in rows:
        lines.append(",".join(_csv_quote_aws_ses_cell(r.get(col, "")) for col in SES_VDM_INSIGHTS_CSV_COLUMNS))
    return "\r\n".join(lines) + "\r\n"


def _save_vdm_insights_rows_to_db(
    rows: list[dict],
    account_id: str = "",
    account_label: str = "",
    region: str = "us-east-1",
) -> Tuple[int, int]:
    """Upsert 21-column AWS SES VDM Message Insights rows into SQLite."""
    if not rows:
        return 0, 0
    params_list = []
    fallback_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for r in rows:
        if not isinstance(r, dict):
            continue
        norm_row = {str(k).strip().lower(): ("" if v is None else str(v)) for k, v in r.items() if k is not None}
        msg_id = norm_row.get("messageid", "").strip()
        dest = norm_row.get("destination", "").strip()
        send_ts = norm_row.get("sendtimestamp", "").strip()
        if not msg_id and not dest:
            continue
        ev_date = send_ts[:10] if len(send_ts) >= 10 else fallback_date
        dkey = hashlib.sha256(f"{account_id}|{region}|{msg_id}|{dest}|{send_ts}".encode("utf-8")).hexdigest()
        col_vals = [norm_row.get(col, "") for col in SES_VDM_INSIGHTS_CSV_COLUMNS]
        params_list.append([dkey, account_id, account_label, region, ev_date, *col_vals])
    if not params_list:
        return 0, 0
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.executemany(
            f"""
            INSERT INTO ses_vdm_insights
            (dedup_key, account_id, account_label, region, event_date, {', '.join(SES_VDM_INSIGHTS_CSV_COLUMNS)})
            VALUES (?, ?, ?, ?, ?, {', '.join('?' for _ in SES_VDM_INSIGHTS_CSV_COLUMNS)})
            ON CONFLICT(dedup_key) DO UPDATE SET
                account_label = CASE WHEN excluded.account_label != '' THEN excluded.account_label ELSE ses_vdm_insights.account_label END,
                last_delivery_event = excluded.last_delivery_event,
                last_engagement_event = excluded.last_engagement_event,
                last_delivery_event_timestamp = excluded.last_delivery_event_timestamp,
                last_engagement_event_timestamp = excluded.last_engagement_event_timestamp,
                bounce_sub_type = excluded.bounce_sub_type,
                diagnostic_code = excluded.diagnostic_code,
                opened = excluded.opened,
                clicked = excluded.clicked,
                delivered = excluded.delivered,
                bounced = excluded.bounced,
                complained = excluded.complained,
                source_ip = excluded.source_ip,
                remote_mta_ip = excluded.remote_mta_ip,
                outgoing_ip = excluded.outgoing_ip,
                configuration_set = excluded.configuration_set
            """,
            params_list,
        )
        conn.commit()
    finally:
        conn.close()
    saved = len(params_list)
    updated = 0
    return saved, updated


def _filter_vdm_insights_rows_by_categories(rows: list[dict], categories: Optional[list[str]] = None) -> list[dict]:
    """Filter 21-column AWS SES VDM rows using UI Report Categories."""
    if not categories:
        return rows
    allowed = {_normalize_ses_category(c) for c in categories if str(c).strip()}
    if not allowed or len(allowed) >= len(SES_ALL_CATEGORIES):
        return rows

    filtered = []
    for r in rows:
        lde = str(r.get("last_delivery_event") or "").strip().upper()
        lee = str(r.get("last_engagement_event") or "").strip().upper()
        is_deliv = str(r.get("delivered") or "").strip().lower() == "true" or lde == "DELIVERY"
        is_tbounce = lde == "TRANSIENT_BOUNCE"
        is_bounce = str(r.get("bounced") or "").strip().lower() == "true" or lde in (
            "PERMANENT_BOUNCE",
            "UNDETERMINED_BOUNCE",
            "TRANSIENT_BOUNCE",
            "BOUNCE",
        )
        is_pbounce = (lde in ("PERMANENT_BOUNCE", "UNDETERMINED_BOUNCE")) or (is_bounce and not is_tbounce)
        is_delay = "DELAY" in lde
        is_comp = str(r.get("complained") or "").strip().lower() == "true" or lde == "COMPLAINT"
        is_open = str(r.get("opened") or "").strip().lower() == "true" or lee == "OPEN"
        is_click = str(r.get("clicked") or "").strip().lower() == "true" or lee == "CLICK"
        is_reject = lde == "REJECT"
        is_render_fail = "RENDERING" in lde
        is_sub = "SUBSCRIPTION" in lde or "SUBSCRIPTION" in lee
        is_send = bool(r.get("sendtimestamp") or lde == "SEND")

        match = False
        if "Send" in allowed and is_send:
            match = True
        elif "Delivery" in allowed and is_deliv:
            match = True
        elif "Bounce" in allowed and is_bounce:
            match = True
        elif "Permanent Bounce" in allowed and is_pbounce:
            match = True
        elif "Transient Bounce" in allowed and is_tbounce:
            match = True
        elif "Delivery Delay" in allowed and is_delay:
            match = True
        elif "Complaint" in allowed and is_comp:
            match = True
        elif "Reject" in allowed and is_reject:
            match = True
        elif "Rendering Failure" in allowed and is_render_fail:
            match = True
        elif "Open" in allowed and is_open:
            match = True
        elif "Click" in allowed and is_click:
            match = True
        elif "Subscription" in allowed and is_sub:
            match = True
        if match:
            filtered.append(r)
    return filtered


def _query_vdm_insights(
    start_date: str = "",
    end_date: str = "",
    categories: Optional[list[str]] = None,
    email_filter: str = "",
    message_id_filter: str = "",
    region_filter: str = "all",
    account_id_filter: str = "",
    account_ids: Optional[list[str]] = None,
    account_labels: Optional[list[str]] = None,
    limit: Optional[int] = None,
) -> list[dict]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    sql = f"SELECT {', '.join(SES_VDM_INSIGHTS_CSV_COLUMNS)}, account_id, account_label, region, event_date FROM ses_vdm_insights WHERE 1=1"
    params = []
    if start_date:
        sql += " AND event_date >= ?"
        params.append(start_date[:10])
    if end_date:
        sql += " AND event_date <= ?"
        params.append(end_date[:10])
    if region_filter and region_filter.lower() != "all":
        sql += " AND lower(region) = ?"
        params.append(region_filter.strip().lower())
    clean_ids = [str(x).strip() for x in (account_ids or []) if str(x).strip()]
    clean_lbls = [str(x).strip() for x in (account_labels or []) if str(x).strip()]
    if account_id_filter and account_id_filter.strip() not in clean_ids:
        clean_ids.append(account_id_filter.strip())
    if clean_ids or clean_lbls:
        clauses = ["account_id = ''"]
        if clean_ids:
            clauses.append(f"account_id IN ({','.join('?' for _ in clean_ids)})")
            params.extend(clean_ids)
        if clean_lbls:
            clauses.append(f"account_label IN ({','.join('?' for _ in clean_lbls)})")
            params.extend(clean_lbls)
        sql += f" AND ({' OR '.join(clauses)})"
    if email_filter:
        ef = f"%{email_filter.strip().lower()}%"
        sql += " AND (lower(destination) LIKE ? OR lower(fromaddress) LIKE ?)"
        params.extend([ef, ef])
    if message_id_filter:
        mf = f"%{message_id_filter.strip().lower()}%"
        sql += " AND lower(messageid) LIKE ?"
        params.append(mf)
    sql += " ORDER BY sendtimestamp DESC, id DESC"
    if limit and int(limit) > 0 and (not categories or len(categories) >= len(SES_ALL_CATEGORIES)):
        sql += f" LIMIT {int(limit)}"
    rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
    conn.close()
    return _filter_vdm_insights_rows_by_categories(rows, categories)


def _fetch_sesv2_message_insights_export(
    ses_v2,
    reg: str,
    label: str,
    aws_account_id: str,
    start_dt: datetime,
    end_dt: datetime,
    max_wait_secs: int = 15,
    delivery_events: Optional[list[str]] = None,
    return_raw_csv: bool = False,
) -> tuple:
    """Call SESv2 CreateExportJob (MessageInsightsDataSource) to pull live 21-column CSV."""
    import time as _time

    warnings = []
    now_utc = datetime.now(timezone.utc) - timedelta(seconds=5)
    q_end = min(end_dt, now_utc)
    if start_dt >= q_end:
        return ([], "", warnings) if return_raw_csv else ([], warnings)

    ds_cfg: dict = {
        "StartDate": start_dt,
        "EndDate": q_end,
        "MaxResults": 10000,
    }
    clean_ev = [str(x).strip().upper() for x in (delivery_events or []) if str(x).strip()]
    if clean_ev:
        ds_cfg["Include"] = {"LastDeliveryEvent": clean_ev}

    s3_url = ""
    try:
        create_res = ses_v2.create_export_job(
            ExportDataSource={"MessageInsightsDataSource": ds_cfg},
            ExportDestination={"DataFormat": "CSV"},
        )
        job_id = create_res.get("JobId") or ""
        if job_id:
            start_mono = _time.monotonic()
            deadline = start_mono + max_wait_secs
            while _time.monotonic() < deadline:
                job_info = ses_v2.get_export_job(JobId=job_id)
                st = str(job_info.get("JobStatus") or "").upper()
                if st == "COMPLETED":
                    s3_url = str((job_info.get("ExportDestination") or {}).get("S3Url") or "").strip()
                    break
                if st in ("FAILED", "CANCELLED"):
                    fail_msg = str((job_info.get("FailureInfo") or {}).get("ErrorMessage") or st)
                    warnings.append(f"VDM Export Job {st}: {fail_msg[:120]}")
                    break
                _time.sleep(0.5 if (_time.monotonic() - start_mono) < 4.0 else 1.0)
            else:
                warnings.append(f"VDM Export Job {job_id} still running after {max_wait_secs}s; retry shortly for full message logs.")
    except Exception as exc:
        err_str = str(exc)
        warnings.append(f"SESv2 CreateExportJob: {err_str[:140]}")
        # Fallback: only reuse a completed MESSAGE_INSIGHTS job whose date window overlaps our range
        if not clean_ev:
            try:
                jobs = (ses_v2.list_export_jobs(ExportSourceType="MESSAGE_INSIGHTS", JobStatus="COMPLETED", PageSize=5) or {}).get("ExportJobs") or []
                for j_item in jobs:
                    latest_id = j_item.get("JobId") or ""
                    if not latest_id:
                        continue
                    job_info = ses_v2.get_export_job(JobId=latest_id)
                    ds = (job_info.get("ExportDataSource") or {}).get("MessageInsightsDataSource") or {}
                    j_start = ds.get("StartDate")
                    j_end = ds.get("EndDate")
                    if j_start and j_end and not ds.get("Include"):
                        j_s_utc = j_start.astimezone(timezone.utc) if hasattr(j_start, "astimezone") else start_dt
                        j_e_utc = j_end.astimezone(timezone.utc) if hasattr(j_end, "astimezone") else q_end
                        if j_s_utc <= start_dt and j_e_utc >= q_end - timedelta(minutes=10):
                            s3_url = str((job_info.get("ExportDestination") or {}).get("S3Url") or "").strip()
                            if s3_url:
                                break
            except Exception:
                pass

    if not s3_url:
        return ([], "", warnings) if return_raw_csv else ([], warnings)

    try:
        dl = requests.get(s3_url, timeout=30)
        if dl.status_code != 200:
            warnings.append(f"VDM Export Download HTTP {dl.status_code}")
            return ([], "", warnings) if return_raw_csv else ([], warnings)
        raw_bytes = dl.content
        if raw_bytes[:2] == b"\x1f\x8b":
            raw_bytes = gzip.decompress(raw_bytes)
        csv_text = raw_bytes.decode("utf-8", errors="ignore")
        parsed = list(csv.DictReader(io.StringIO(csv_text)))
        norm_rows = []
        for row in parsed:
            clean = {str(k).strip().lower(): ("" if v is None else str(v)) for k, v in row.items() if k is not None}
            out_row = {col: clean.get(col, "") for col in SES_VDM_INSIGHTS_CSV_COLUMNS}
            if out_row.get("messageid") or out_row.get("destination"):
                norm_rows.append(out_row)
        if norm_rows:
            _save_vdm_insights_rows_to_db(
                norm_rows,
                account_id=aws_account_id,
                account_label=label,
                region=reg,
            )
            if len(norm_rows) >= 10000:
                warnings.append("VDM Export returned 10,000 rows (AWS SES single-export limit); narrow date range for complete logs.")
        return (norm_rows, csv_text, warnings) if return_raw_csv else (norm_rows, warnings)
    except Exception as exc:
        warnings.append(f"VDM Export CSV Parse: {str(exc)[:120]}")
        return ([], "", warnings) if return_raw_csv else ([], warnings)


def _build_csv_from_columns(rows: list[dict], columns: list[str]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=columns,
        extrasaction="ignore",
        lineterminator="\r\n",
    )
    writer.writeheader()
    for r in rows:
        writer.writerow({col: (r.get(col) if r.get(col) is not None else "") for col in columns})
    return buf.getvalue()


def _clamp_tz_offset_minutes(raw_offset) -> int:
    try:
        val = int(raw_offset)
    except Exception:
        return 0
    return max(-840, min(840, val))


def _utc_ts_to_local_date(ts_val, tz_offset_minutes: int = 0) -> str:
    tz_off = _clamp_tz_offset_minutes(tz_offset_minutes)
    if isinstance(ts_val, datetime):
        dt_u = ts_val.astimezone(timezone.utc) if ts_val.tzinfo else ts_val.replace(tzinfo=timezone.utc)
        return (dt_u - timedelta(minutes=tz_off)).strftime("%Y-%m-%d")
    s = str(ts_val or "").strip()
    if not s:
        return ""
    if len(s) >= 19:
        try:
            iso = s[:-1] + "+00:00" if s.endswith("Z") else s
            dt_u = datetime.fromisoformat(iso)
            if dt_u.tzinfo is None:
                dt_u = dt_u.replace(tzinfo=timezone.utc)
            else:
                dt_u = dt_u.astimezone(timezone.utc)
            return (dt_u - timedelta(minutes=tz_off)).strftime("%Y-%m-%d")
        except Exception:
            pass
    return s[:10]


def _parse_date_range_utc(from_date: str, to_date: str, tz_offset_minutes: int = 0) -> Tuple[datetime, datetime]:
    tz_off = _clamp_tz_offset_minutes(tz_offset_minutes)
    now_local = (datetime.now(timezone.utc) - timedelta(minutes=tz_off)).date()
    try:
        sd = datetime.strptime((from_date or "")[:10], "%Y-%m-%d").date()
    except Exception:
        sd = now_local
    try:
        ed = datetime.strptime((to_date or "")[:10], "%Y-%m-%d").date()
    except Exception:
        ed = sd
    if sd > ed:
        sd, ed = ed, sd
    offset_delta = timedelta(minutes=tz_off)
    start_dt = datetime(sd.year, sd.month, sd.day, 0, 0, 0, tzinfo=timezone.utc) + offset_delta
    end_dt = datetime(ed.year, ed.month, ed.day, 23, 59, 59, tzinfo=timezone.utc) + offset_delta
    return start_dt, end_dt


def _flatten_aws_ses_sns_event(raw_obj: dict, default_region: str = "us-east-1", default_account_id: str = "") -> list[dict]:
    if not isinstance(raw_obj, dict):
        return []
    # Unwrap SNS envelope if present
    if "Records" in raw_obj and isinstance(raw_obj["Records"], list):
        out = []
        for item in raw_obj["Records"]:
            if isinstance(item, dict) and isinstance(item.get("Sns"), dict):
                msg_str = item["Sns"].get("Message") or ""
                try:
                    inner = json.loads(msg_str)
                    out.extend(_flatten_aws_ses_sns_event(inner, default_region, default_account_id))
                except Exception:
                    pass
        if out:
            return out
    if "Message" in raw_obj and isinstance(raw_obj["Message"], str) and "mail" not in raw_obj:
        try:
            inner = json.loads(raw_obj["Message"])
            return _flatten_aws_ses_sns_event(inner, default_region, default_account_id)
        except Exception:
            pass

    # Already in flat OCC 18-col format
    if "message_id" in raw_obj and "mail" not in raw_obj:
        return [raw_obj]

    mail = raw_obj.get("mail") if isinstance(raw_obj.get("mail"), dict) else {}
    if not mail:
        return []

    ev_raw = raw_obj.get("eventType") or raw_obj.get("notificationType") or "Send"
    ev_type = _normalize_ses_category(str(ev_raw))
    msg_id = str(mail.get("messageId") or "").strip()
    if not msg_id:
        return []

    mail_ts = str(mail.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")).strip()
    source_arn = str(mail.get("sourceArn") or "").strip()
    region = default_region
    if source_arn.startswith("arn:aws:ses:"):
        parts = source_arn.split(":")
        if len(parts) > 3 and parts[3]:
            region = parts[3]

    tags = mail.get("tags") if isinstance(mail.get("tags"), dict) else {}
    cfg_list = tags.get("ses:configuration-set") or []
    cfg_set = str(cfg_list[0]) if isinstance(cfg_list, list) and cfg_list else str(tags.get("configuration_set") or "")
    common_hdrs = mail.get("commonHeaders") if isinstance(mail.get("commonHeaders"), dict) else {}
    subject = str(common_hdrs.get("subject") or "").strip()
    from_addr = str(mail.get("source") or "").strip()
    acct_id = str(mail.get("sendingAccountId") or default_account_id or "").strip()
    dests = [str(d).strip() for d in (mail.get("destination") or []) if str(d).strip()]

    base = {
        "timestamp": mail_ts,
        "event_type": ev_type,
        "bounce_type": "",
        "bounce_subtype": "",
        "message_id": msg_id,
        "source_arn": source_arn,
        "sending_account_id": acct_id,
        "from_address": from_addr,
        "recipient": dests[0] if dests else "",
        "subject": subject,
        "smtp_response": "",
        "remote_mta_ip": "",
        "reporting_mta": "",
        "diagnostic_code": "",
        "user_agent": "",
        "link_url": "",
        "region": region,
        "configuration_set": cfg_set,
    }

    rows_out = []
    if ev_raw.lower() == "bounce" and isinstance(raw_obj.get("bounce"), dict):
        b = raw_obj["bounce"]
        bt = str(b.get("bounceType") or "").strip()
        bst = str(b.get("bounceSubType") or "").strip()
        ts = str(b.get("timestamp") or mail_ts).strip()
        rep_mta = str(b.get("reportingMTA") or "").strip()
        rem_ip = str(b.get("remoteMtaIp") or "").strip()
        norm_ev = _normalize_ses_category("Bounce", bt)
        brecips = b.get("bouncedRecipients") or []
        if brecips:
            for br in brecips:
                r_obj = dict(base)
                r_obj.update({
                    "timestamp": ts,
                    "event_type": norm_ev,
                    "bounce_type": bt,
                    "bounce_subtype": bst,
                    "recipient": str(br.get("emailAddress") or base["recipient"]).strip(),
                    "smtp_response": str(br.get("status") or "").strip(),
                    "diagnostic_code": str(br.get("diagnosticCode") or "").strip(),
                    "reporting_mta": rep_mta,
                    "remote_mta_ip": rem_ip,
                })
                rows_out.append(r_obj)
        else:
            r_obj = dict(base)
            r_obj.update({"timestamp": ts, "event_type": norm_ev, "bounce_type": bt, "bounce_subtype": bst, "reporting_mta": rep_mta, "remote_mta_ip": rem_ip})
            rows_out.append(r_obj)
    elif ev_raw.lower() == "complaint" and isinstance(raw_obj.get("complaint"), dict):
        c = raw_obj["complaint"]
        ts = str(c.get("timestamp") or mail_ts).strip()
        fb_type = str(c.get("complaintFeedbackType") or "").strip()
        crecips = c.get("complainedRecipients") or []
        if crecips:
            for cr in crecips:
                r_obj = dict(base)
                r_obj.update({
                    "timestamp": ts,
                    "event_type": "Complaint",
                    "recipient": str(cr.get("emailAddress") or base["recipient"]).strip(),
                    "diagnostic_code": fb_type,
                })
                rows_out.append(r_obj)
        else:
            r_obj = dict(base)
            r_obj.update({"timestamp": ts, "event_type": "Complaint", "diagnostic_code": fb_type})
            rows_out.append(r_obj)
    elif ev_raw.lower() == "delivery" and isinstance(raw_obj.get("delivery"), dict):
        d = raw_obj["delivery"]
        ts = str(d.get("timestamp") or mail_ts).strip()
        drecips = d.get("recipients") or dests or [""]
        for dr in drecips:
            r_obj = dict(base)
            r_obj.update({
                "timestamp": ts,
                "event_type": "Delivery",
                "recipient": str(dr).strip(),
                "smtp_response": str(d.get("smtpResponse") or "").strip(),
                "remote_mta_ip": str(d.get("remoteMtaIp") or "").strip(),
                "reporting_mta": str(d.get("reportingMTA") or "").strip(),
            })
            rows_out.append(r_obj)
    elif ev_raw.lower() == "reject" and isinstance(raw_obj.get("reject"), dict):
        rej = raw_obj["reject"]
        for dr in (dests or [""]):
            r_obj = dict(base)
            r_obj.update({"event_type": "Reject", "recipient": dr, "diagnostic_code": str(rej.get("reason") or "").strip()})
            rows_out.append(r_obj)
    elif ev_raw.lower() == "open" and isinstance(raw_obj.get("open"), dict):
        op = raw_obj["open"]
        r_obj = dict(base)
        r_obj.update({
            "timestamp": str(op.get("timestamp") or mail_ts).strip(),
            "event_type": "Open",
            "user_agent": str(op.get("userAgent") or "").strip(),
            "remote_mta_ip": str(op.get("ipAddress") or "").strip(),
        })
        rows_out.append(r_obj)
    elif ev_raw.lower() == "click" and isinstance(raw_obj.get("click"), dict):
        cl = raw_obj["click"]
        r_obj = dict(base)
        r_obj.update({
            "timestamp": str(cl.get("timestamp") or mail_ts).strip(),
            "event_type": "Click",
            "user_agent": str(cl.get("userAgent") or "").strip(),
            "link_url": str(cl.get("link") or "").strip(),
            "remote_mta_ip": str(cl.get("ipAddress") or "").strip(),
        })
        rows_out.append(r_obj)
    else:
        for dr in (dests or [""]):
            r_obj = dict(base)
            r_obj["recipient"] = dr
            rows_out.append(r_obj)
    return rows_out


def _ingest_ses_records_to_db(records: list[dict], default_region: str = "us-east-1", default_account_id: str = "") -> Tuple[int, int]:
    inserted = 0
    duplicates_skipped = 0
    conn = sqlite3.connect(DB_PATH)
    for raw_rec in records:
        if not isinstance(raw_rec, dict):
            continue
        expanded = _flatten_aws_ses_sns_event(raw_rec, default_region=default_region, default_account_id=default_account_id)
        for rec in expanded:
            ts = str(rec.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")).strip()
            ev_date = ts[:10] if len(ts) >= 10 else datetime.now().strftime("%Y-%m-%d")
            bounce_t = str(rec.get("bounce_type") or "").strip()
            ev_type = _normalize_ses_category(str(rec.get("event_type") or "Send"), bounce_t)
            msg_id = str(rec.get("message_id") or "").strip()
            recip = str(rec.get("recipient") or "").strip()
            if not msg_id:
                continue
            dedup_key = hashlib.sha256(f"{msg_id}|{ev_type}|{recip}|{ts}".encode("utf-8")).hexdigest()
            try:
                conn.execute(
                    f"""
                    INSERT INTO ses_event_records
                    (dedup_key, event_date, {', '.join(SES_REPORT_CSV_COLUMNS)})
                    VALUES (?, ?, {', '.join('?' for _ in SES_REPORT_CSV_COLUMNS)})
                    """,
                    [
                        dedup_key,
                        ev_date,
                        ts,
                        ev_type,
                        bounce_t,
                        str(rec.get("bounce_subtype") or "").strip(),
                        msg_id,
                        str(rec.get("source_arn") or "").strip(),
                        str(rec.get("sending_account_id") or default_account_id or "").strip(),
                        str(rec.get("from_address") or "").strip(),
                        recip,
                        str(rec.get("subject") or "").strip(),
                        str(rec.get("smtp_response") or "").strip(),
                        str(rec.get("remote_mta_ip") or "").strip(),
                        str(rec.get("reporting_mta") or "").strip(),
                        str(rec.get("diagnostic_code") or "").strip(),
                        str(rec.get("user_agent") or "").strip(),
                        str(rec.get("link_url") or "").strip(),
                        str(rec.get("region") or default_region or "us-east-1").strip(),
                        str(rec.get("configuration_set") or "").strip(),
                    ],
                )
                inserted += 1
            except sqlite3.IntegrityError:
                duplicates_skipped += 1
    conn.commit()
    conn.close()
    return inserted, duplicates_skipped


def _save_ses_aws_metrics_to_db(metric_rows: list[dict], replace_windows: Optional[list[tuple]] = None) -> int:
    if not metric_rows and not replace_windows:
        return 0
    saved = 0
    conn = sqlite3.connect(DB_PATH)
    for acct_id, reg, src, win_start_iso, win_end_iso in (replace_windows or []):
        if acct_id and reg and src and win_start_iso and win_end_iso:
            conn.execute(
                """
                DELETE FROM ses_aws_metrics
                WHERE account_id = ? AND lower(region) = ? AND source = ?
                  AND timestamp >= ? AND timestamp <= ?
                """,
                (acct_id, str(reg).strip().lower(), src, win_start_iso, win_end_iso),
            )
    for m in metric_rows:
        acct_id = str(m.get("account_id") or "")
        reg = str(m.get("region") or "us-east-1")
        ts = str(m.get("timestamp") or "")
        src = str(m.get("source") or "ses_api")
        dkey = hashlib.sha256(f"{acct_id}|{reg}|{ts}|{src}".encode("utf-8")).hexdigest()
        conn.execute(
            """
            INSERT INTO ses_aws_metrics
            (dedup_key, account_id, account_label, region, metric_date, timestamp, source,
             sends, deliveries, bounces, transient_bounces, complaints, rejects, opens, clicks,
             bounce_rate, complaint_rate, delivery_opens, delivery_clicks, delivery_complaints)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(dedup_key) DO UPDATE SET
                account_label = excluded.account_label,
                delivery_opens = excluded.delivery_opens,
                delivery_clicks = excluded.delivery_clicks,
                delivery_complaints = excluded.delivery_complaints,
                sends = excluded.sends,
                deliveries = excluded.deliveries,
                bounces = excluded.bounces,
                transient_bounces = excluded.transient_bounces,
                complaints = excluded.complaints,
                rejects = excluded.rejects,
                opens = excluded.opens,
                clicks = excluded.clicks,
                bounce_rate = excluded.bounce_rate,
                complaint_rate = excluded.complaint_rate
            """,
            (
                dkey,
                acct_id,
                str(m.get("account_label") or ""),
                reg,
                str(m.get("metric_date") or ts[:10]),
                ts,
                src,
                int(m.get("sends") or 0),
                int(m.get("deliveries") or 0),
                int(m.get("bounces") or 0),
                int(m.get("transient_bounces") or 0),
                int(m.get("complaints") or 0),
                int(m.get("rejects") or 0),
                int(m.get("opens") or 0),
                int(m.get("clicks") or 0),
                float(m.get("bounce_rate") or 0.0),
                float(m.get("complaint_rate") or 0.0),
                int(m.get("delivery_opens") or 0),
                int(m.get("delivery_clicks") or 0),
                int(m.get("delivery_complaints") or 0),
            ),
        )
        saved += 1
    conn.commit()
    conn.close()
    return saved


_STS_ACCOUNT_ID_CACHE: dict[str, str] = {}
_IAM_ALIAS_CACHE: dict[str, str] = {}
_SES_DIM_CATALOG_CACHE: dict[tuple[str, str], tuple[float, list[str], list[str], list[str]]] = {}
_SES_DIM_CATALOG_TTL_SECS = 180.0


def _make_boto_v2_config() -> BotoConfig:
    return BotoConfig(
        max_pool_connections=16,
        retries={"max_attempts": 4, "mode": "adaptive"},
        connect_timeout=5,
        read_timeout=15,
    )


def _resolve_sts_account_id_cached(ak: str, sk: str, reg: str) -> str:
    ak_clean = (ak or "").strip()
    if not ak_clean or not sk:
        return ""
    if ak_clean in _STS_ACCOUNT_ID_CACHE:
        return _STS_ACCOUNT_ID_CACHE[ak_clean]
    sts = boto3.client("sts", region_name=reg, aws_access_key_id=ak_clean, aws_secret_access_key=sk)
    acct_id = str(sts.get_caller_identity().get("Account") or "").strip()
    if acct_id:
        _STS_ACCOUNT_ID_CACHE[ak_clean] = acct_id
    return acct_id


def _query_ses_aws_metrics(
    start_date: str = "",
    end_date: str = "",
    region_filter: str = "all",
    account_id_filter: str = "",
    account_ids: Optional[list[str]] = None,
    account_labels: Optional[list[str]] = None,
    start_ts: str = "",
    end_ts: str = "",
) -> list[dict]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    sql = "SELECT * FROM ses_aws_metrics WHERE 1=1"
    params = []
    if start_ts and end_ts:
        sql += " AND timestamp >= ? AND timestamp <= ?"
        params.extend([start_ts, end_ts])
    else:
        if start_date:
            sql += " AND metric_date >= ?"
            params.append(start_date[:10])
        if end_date:
            sql += " AND metric_date <= ?"
            params.append(end_date[:10])
    if region_filter and region_filter.lower() != "all":
        sql += " AND lower(region) = ?"
        params.append(region_filter.strip().lower())
    clean_ids = [str(x).strip() for x in (account_ids or []) if str(x).strip()]
    clean_lbls = [str(x).strip() for x in (account_labels or []) if str(x).strip()]
    if account_id_filter and account_id_filter.strip() not in clean_ids:
        clean_ids.append(account_id_filter.strip())
    if clean_ids or clean_lbls:
        clauses = []
        if clean_ids:
            clauses.append(f"account_id IN ({','.join('?' for _ in clean_ids)})")
            params.extend(clean_ids)
        if clean_lbls:
            clauses.append(f"account_label IN ({','.join('?' for _ in clean_lbls)})")
            params.extend(clean_lbls)
        sql += f" AND ({' OR '.join(clauses)})"
    sql += " ORDER BY timestamp ASC, id ASC"
    rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
    conn.close()
    return rows


def _save_ses_vdm_dimensions_to_db(dim_rows: list[dict], clear_scope: Optional[tuple] = None) -> int:
    if not dim_rows and not clear_scope:
        return 0
    conn = sqlite3.connect(DB_PATH)
    if clear_scope:
        c_acct = clear_scope[0]
        c_reg = clear_scope[1]
        c_start = clear_scope[2]
        c_end = clear_scope[3]
        c_dtypes = [str(x).strip().upper() for x in (clear_scope[4] if len(clear_scope) > 4 else []) if str(x).strip()]
        if c_acct and c_reg and c_start and c_end:
            sql_del = """
                DELETE FROM ses_vdm_dimensions
                WHERE account_id = ? AND lower(region) = ?
                  AND metric_date >= ? AND metric_date <= ?
            """
            del_params: list = [c_acct, str(c_reg).strip().lower(), c_start[:10], c_end[:10]]
            if c_dtypes:
                sql_del += f" AND upper(dim_type) IN ({','.join('?' for _ in c_dtypes)})"
                del_params.extend(c_dtypes)
            conn.execute(sql_del, del_params)
    saved = 0
    for row in dim_rows:
        acc_id = str(row.get("account_id") or "").strip()
        lbl = str(row.get("account_label") or "").strip()
        reg = _normalize_aws_region(row.get("region") or "us-east-1")
        mdate = str(row.get("metric_date") or "").strip()[:10]
        dtype = str(row.get("dim_type") or "").strip().upper()
        dval = str(row.get("dim_value") or "").strip()
        if not mdate or not dtype or not dval:
            continue
        dkey = hashlib.sha256(f"{acc_id}|{reg}|{mdate}|{dtype}|{dval}".encode("utf-8")).hexdigest()
        conn.execute(
            """
            INSERT INTO ses_vdm_dimensions
            (dedup_key, account_id, account_label, region, metric_date, dim_type, dim_value, sends, deliveries, permanent_bounces, transient_bounces, complaints, opens, clicks)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(dedup_key) DO UPDATE SET
                account_label = CASE WHEN excluded.account_label != '' THEN excluded.account_label ELSE ses_vdm_dimensions.account_label END,
                sends = MAX(ses_vdm_dimensions.sends, excluded.sends),
                deliveries = MAX(ses_vdm_dimensions.deliveries, excluded.deliveries),
                permanent_bounces = MAX(ses_vdm_dimensions.permanent_bounces, excluded.permanent_bounces),
                transient_bounces = MAX(ses_vdm_dimensions.transient_bounces, excluded.transient_bounces),
                complaints = MAX(ses_vdm_dimensions.complaints, excluded.complaints),
                opens = MAX(ses_vdm_dimensions.opens, excluded.opens),
                clicks = MAX(ses_vdm_dimensions.clicks, excluded.clicks)
            """,
            (
                dkey, acc_id, lbl, reg, mdate, dtype, dval,
                int(row.get("sends") or 0),
                int(row.get("deliveries") or 0),
                int(row.get("permanent_bounces") or 0),
                int(row.get("transient_bounces") or 0),
                int(row.get("complaints") or 0),
                int(row.get("opens") or 0),
                int(row.get("clicks") or 0),
            ),
        )
        saved += 1
    conn.commit()
    conn.close()
    return saved


def _query_ses_vdm_dimensions(
    start_date: str = "",
    end_date: str = "",
    region_filter: str = "all",
    dim_type: str = "",
    account_ids: Optional[list[str]] = None,
    account_labels: Optional[list[str]] = None,
) -> list[dict]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    sql = "SELECT * FROM ses_vdm_dimensions WHERE 1=1"
    params = []
    if start_date:
        sql += " AND metric_date >= ?"
        params.append(start_date[:10])
    if end_date:
        sql += " AND metric_date <= ?"
        params.append(end_date[:10])
    if region_filter and region_filter.lower() != "all":
        sql += " AND lower(region) = ?"
        params.append(region_filter.strip().lower())
    if dim_type:
        sql += " AND upper(dim_type) = ?"
        params.append(dim_type.strip().upper())
    clean_ids = [str(x).strip() for x in (account_ids or []) if str(x).strip()]
    clean_lbls = [str(x).strip() for x in (account_labels or []) if str(x).strip()]
    if clean_ids or clean_lbls:
        clauses = []
        if clean_ids:
            clauses.append(f"account_id IN ({','.join('?' for _ in clean_ids)})")
            params.extend(clean_ids)
        if clean_lbls:
            clauses.append(f"account_label IN ({','.join('?' for _ in clean_lbls)})")
            params.extend(clean_lbls)
        sql += f" AND ({' OR '.join(clauses)})"
    rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
    conn.close()
    return rows


def _batch_get_vdm_metrics_chunked(ses_v2, queries: list[dict], max_workers: int = 8) -> list[dict]:
    expanded: list[dict] = []
    orig_id_map: dict[str, str] = {}
    for idx, q in enumerate(queries):
        s_dt = q.get("StartDate")
        e_dt = q.get("EndDate")
        orig_id = str(q.get("Id") or f"q{idx}")
        if isinstance(s_dt, datetime) and isinstance(e_dt, datetime) and (e_dt - s_dt) > timedelta(days=60):
            cur_s = s_dt
            w_idx = 0
            while cur_s < e_dt:
                cur_e = min(cur_s + timedelta(days=60), e_dt)
                sub_id = f"{orig_id}_w{w_idx}"
                expanded.append({**q, "Id": sub_id, "StartDate": cur_s, "EndDate": cur_e})
                orig_id_map[sub_id] = orig_id
                cur_s = cur_e
                w_idx += 1
        else:
            expanded.append(q)
            orig_id_map[orig_id] = orig_id

    chunks = [expanded[i : i + 10] for i in range(0, len(expanded), 10)]
    if not chunks:
        return []
    raw_results: list[dict] = []
    if len(chunks) == 1:
        resp = ses_v2.batch_get_metric_data(Queries=chunks[0])
        raw_results.extend(resp.get("Results") or [])
    else:
        with ThreadPoolExecutor(max_workers=min(max_workers, len(chunks))) as pool:
            futs = [pool.submit(ses_v2.batch_get_metric_data, Queries=ch) for ch in chunks]
            for fut in as_completed(futs):
                try:
                    resp = fut.result() or {}
                    raw_results.extend(resp.get("Results") or [])
                except Exception as exc:
                    err_s = str(exc)
                    if "BadRequestException" in err_s and len(chunks) > 1:
                        continue
                    raise
    for item in raw_results:
        rid = item.get("Id")
        if rid in orig_id_map:
            item["Id"] = orig_id_map[rid]
    return raw_results


def _fetch_aws_ses_account_features(
    acc_obj: dict,
    from_date: str,
    to_date: str,
    sync_s3: bool = False,
    include_vdm_export: bool = True,
    include_suppression: bool = True,
    include_identities: bool = True,
    tz_offset_minutes: int = 0,
    include_dimensions: Optional[bool] = None,
    dim_scope: str = "all",
) -> dict:
    ak = (acc_obj.get("access_key") or "").strip()
    sk = (acc_obj.get("secret_key") or "").strip()
    reg = _normalize_aws_region(acc_obj.get("region") or "us-east-1")
    label = (acc_obj.get("label") or "SES Account").strip()
    s3_bucket = (acc_obj.get("s3_bucket") or "").strip()
    s3_prefix = (acc_obj.get("s3_prefix") or "").strip().lstrip("/")
    tz_off = _clamp_tz_offset_minutes(tz_offset_minutes)
    if include_dimensions is None:
        include_dimensions = bool(include_identities)

    if not ak or not sk:
        return {
            "ok": False,
            "label": label,
            "region": reg,
            "account_id": (acc_obj.get("ses_original_account") or "").strip(),
            "error": "Missing AWS Access Key ID or Secret Access Key.",
            "warnings": [],
            "quota": {},
            "totals": {},
            "metrics_rows": [],
            "suppression_rows": [],
            "identities_rows": [],
            "config_sets": [],
        }

    start_dt, end_dt = _parse_date_range_utc(from_date, to_date, tz_off)
    now_utc = datetime.now(timezone.utc) - timedelta(seconds=5)
    clamped_end_dt = min(end_dt, now_utc)
    start_iso = start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    end_iso = end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    warnings = []
    aws_account_id = (acc_obj.get("ses_original_account") or "").strip()

    try:
        resolved_id = _resolve_sts_account_id_cached(ak, sk, reg)
        if resolved_id:
            aws_account_id = resolved_id
    except Exception as exc:
        warnings.append(f"STS GetCallerIdentity: {str(exc)[:100]}")

    account_alias = (acc_obj.get("ses_original_account") or acc_obj.get("original_account_name") or "").strip()
    if not account_alias and include_identities:
        if ak in _IAM_ALIAS_CACHE:
            account_alias = _IAM_ALIAS_CACHE[ak]
        else:
            try:
                iam = boto3.client("iam", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
                aliases = (iam.list_account_aliases() or {}).get("AccountAliases") or []
                if aliases and str(aliases[0]).strip():
                    account_alias = str(aliases[0]).strip()
                _IAM_ALIAS_CACHE[ak] = account_alias
            except Exception:
                _IAM_ALIAS_CACHE[ak] = ""

    try:
        v2_cfg = _make_boto_v2_config()
        ses_v2 = boto3.client("sesv2", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk, config=v2_cfg)
        ses_v1 = boto3.client("ses", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
    except Exception as exc:
        return {
            "ok": False,
            "label": label,
            "region": reg,
            "account_id": aws_account_id or label,
            "error": f"Invalid AWS SES client/region ({reg}): {str(exc)[:140]}",
            "warnings": warnings,
            "quota": {},
            "totals": {},
            "metrics_rows": [],
            "suppression_rows": [],
            "identities_rows": [],
            "config_sets": [],
        }

    # Align AWS SES VDM Message Insights Export to exact UTC 00:00:00Z .. 23:59:59Z
    try:
        vdm_sd_d = datetime.strptime((from_date or "")[:10], "%Y-%m-%d").date()
        vdm_ed_d = datetime.strptime((to_date or from_date or "")[:10], "%Y-%m-%d").date()
        if vdm_ed_d < vdm_sd_d:
            vdm_sd_d, vdm_ed_d = vdm_ed_d, vdm_sd_d
    except Exception:
        vdm_sd_d = vdm_ed_d = datetime.now(timezone.utc).date()
    vdm_ins_start_utc = datetime(vdm_sd_d.year, vdm_sd_d.month, vdm_sd_d.day, 0, 0, 0, tzinfo=timezone.utc)
    vdm_ins_end_utc = datetime(vdm_ed_d.year, vdm_ed_d.month, vdm_ed_d.day, 23, 59, 59, tzinfo=timezone.utc)

    vdm_export_pool = ThreadPoolExecutor(max_workers=1) if include_vdm_export else None
    vdm_export_future = (
        vdm_export_pool.submit(
            _fetch_sesv2_message_insights_export,
            ses_v2,
            reg,
            label,
            aws_account_id or label,
            vdm_ins_start_utc,
            vdm_ins_end_utc,
        )
        if vdm_export_pool
        else None
    )

    # 1. Account Status & Quota
    quota = {
        "account_mode": "Unknown",
        "sending_enabled": None,
        "enforcement_status": "",
        "vdm_enabled": None,
        "max_24h_send": 0,
        "sent_last_24h": 0,
        "max_send_rate": 0,
    }
    try:
        acc_info = ses_v2.get_account()
        sq = acc_info.get("SendQuota") or {}
        vdm_attrs = acc_info.get("VdmAttributes") or {}
        quota["account_mode"] = "Production" if acc_info.get("ProductionAccessEnabled") else "Sandbox"
        quota["sending_enabled"] = bool(acc_info.get("SendingEnabled"))
        quota["enforcement_status"] = str(acc_info.get("EnforcementStatus") or "")
        if vdm_attrs.get("VdmEnabled"):
            quota["vdm_enabled"] = str(vdm_attrs.get("VdmEnabled")).upper() == "ENABLED"
        quota["max_24h_send"] = float(sq.get("Max24HourSend") or 0)
        quota["sent_last_24h"] = float(sq.get("SentLast24Hours") or 0)
        quota["max_send_rate"] = float(sq.get("MaxSendRate") or 0)
    except Exception as exc:
        warnings.append(f"SESv2 GetAccount: {str(exc)[:100]}")
        try:
            q1 = ses_v1.get_send_quota()
            quota["max_24h_send"] = float(q1.get("Max24HourSend") or 0)
            quota["sent_last_24h"] = float(q1.get("SentLast24Hours") or 0)
            quota["max_send_rate"] = float(q1.get("MaxSendRate") or 0)
        except Exception as exc2:
            warnings.append(f"SESv1 GetSendQuota: {str(exc2)[:100]}")

    # 2. Metrics: try SESv2 VDM BatchGetMetricData, CloudWatch AWS/SES, and SESv1 GetSendStatistics
    bucket_by_ts: dict[str, dict] = {}

    def _ensure_bucket(ts_str: str, source_name: str, force_utc_date: bool = False) -> dict:
        key = f"{source_name}|{ts_str}"
        if key not in bucket_by_ts:
            mdate_str = ts_str[:10] if force_utc_date else _utc_ts_to_local_date(ts_str, tz_off)
            bucket_by_ts[key] = {
                "account_id": aws_account_id or label,
                "account_label": label,
                "region": reg,
                "metric_date": mdate_str,
                "timestamp": ts_str,
                "source": source_name,
                "sends": 0,
                "deliveries": 0,
                "bounces": 0,
                "transient_bounces": 0,
                "complaints": 0,
                "rejects": 0,
                "opens": 0,
                "clicks": 0,
                "delivery_opens": 0,
                "delivery_clicks": 0,
                "delivery_complaints": 0,
                "bounce_rate": 0.0,
                "complaint_rate": 0.0,
            }
        return bucket_by_ts[key]

    # 2a. SESv2 VDM BatchGetMetricData (AWS strictly requires 00:00:00Z -> 00:00:00Z UTC boundaries)
    try:
        sd_utc_d = datetime.strptime((from_date or "")[:10], "%Y-%m-%d").date()
        ed_utc_d = datetime.strptime((to_date or from_date or "")[:10], "%Y-%m-%d").date()
        if ed_utc_d < sd_utc_d:
            sd_utc_d, ed_utc_d = ed_utc_d, sd_utc_d
    except Exception:
        sd_utc_d = ed_utc_d = datetime.now(timezone.utc).date()
    span_days = min(45, max(1, (ed_utc_d - sd_utc_d).days + 1))
    now_utc_date = datetime.now(timezone.utc).date()
    tomorrow_utc_midnight = datetime(now_utc_date.year, now_utc_date.month, now_utc_date.day, 0, 0, 0, tzinfo=timezone.utc) + timedelta(days=1)
    cur_vdm_start_utc = datetime(sd_utc_d.year, sd_utc_d.month, sd_utc_d.day, 0, 0, 0, tzinfo=timezone.utc)
    cur_vdm_end_utc = min(
        datetime(ed_utc_d.year, ed_utc_d.month, ed_utc_d.day, 0, 0, 0, tzinfo=timezone.utc) + timedelta(days=1),
        tomorrow_utc_midnight,
    )
    vdm_start = cur_vdm_start_utc - timedelta(days=span_days)
    vdm_end = cur_vdm_end_utc
    fetch_start_dt = vdm_start
    start_utc_iso = cur_vdm_start_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    end_utc_iso = f"{ed_utc_d.strftime('%Y-%m-%d')}T23:59:59Z"
    vdm_has_data = False
    acct_metric_totals = {"sends": 0, "deliveries": 0, "bounces": 0, "transient_bounces": 0, "complaints": 0, "opens": 0, "clicks": 0}
    if vdm_start < vdm_end:
        try:
            vdm_metrics = [
                ("q_send", "SEND", "sends"),
                ("q_deliv", "DELIVERY", "deliveries"),
                ("q_pbounce", "PERMANENT_BOUNCE", "bounces"),
                ("q_tbounce", "TRANSIENT_BOUNCE", "transient_bounces"),
                ("q_comp", "COMPLAINT", "complaints"),
                ("q_open", "OPEN", "opens"),
                ("q_click", "CLICK", "clicks"),
            ]
            vdm_queries = [
                {
                    "Id": qid,
                    "Namespace": "VDM",
                    "Metric": mname,
                    "StartDate": vdm_start,
                    "EndDate": vdm_end,
                }
                for qid, mname, _ in vdm_metrics
            ]
            vdm_results = _batch_get_vdm_metrics_chunked(ses_v2, vdm_queries)
            id_to_field = {qid: fld for qid, _, fld in vdm_metrics}
            for res_item in vdm_results:
                fld = id_to_field.get(res_item.get("Id"))
                if not fld:
                    continue
                tss = res_item.get("Timestamps") or []
                vals = res_item.get("Values") or []
                for t_obj, v_num in zip(tss, vals):
                    ts_iso = t_obj.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(t_obj, "astimezone") else str(t_obj)
                    b = _ensure_bucket(ts_iso, "sesv2_vdm", force_utc_date=True)
                    val_i = int(round(float(v_num or 0)))
                    b[fld] += val_i
                    if ts_iso >= start_utc_iso and ts_iso <= end_utc_iso:
                        acct_metric_totals[fld] = acct_metric_totals.get(fld, 0) + val_i
                        if val_i > 0:
                            vdm_has_data = True
        except Exception as exc:
            warnings.append(f"SESv2 VDM Metrics: {str(exc)[:140]}")

        # Denominators the SES console (VDM dashboard) uses for its rates:
        #   complaint rate = COMPLAINT / DELIVERY_COMPLAINT (deliveries to ISPs with a feedback loop)
        #   open rate      = OPEN / DELIVERY_OPEN, click rate = CLICK / DELIVERY_CLICK
        # Fetched separately so a failure here never drops the main counts.
        if vdm_has_data:
            try:
                den_metrics = [
                    ("q_dcomp", "DELIVERY_COMPLAINT", "delivery_complaints"),
                    ("q_dopen", "DELIVERY_OPEN", "delivery_opens"),
                    ("q_dclick", "DELIVERY_CLICK", "delivery_clicks"),
                ]
                den_queries = [
                    {"Id": qid, "Namespace": "VDM", "Metric": mname, "StartDate": vdm_start, "EndDate": vdm_end}
                    for qid, mname, _ in den_metrics
                ]
                den_field = {qid: fld for qid, _, fld in den_metrics}
                for res_item in _batch_get_vdm_metrics_chunked(ses_v2, den_queries):
                    fld = den_field.get(res_item.get("Id"))
                    if not fld:
                        continue
                    for t_obj, v_num in zip(res_item.get("Timestamps") or [], res_item.get("Values") or []):
                        ts_iso = t_obj.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(t_obj, "astimezone") else str(t_obj)
                        b = _ensure_bucket(ts_iso, "sesv2_vdm", force_utc_date=True)
                        b[fld] += int(round(float(v_num or 0)))
            except Exception as exc:
                warnings.append(f"SESv2 VDM rate denominators: {str(exc)[:120]}")

    # 2b & 2c. Fall back to CloudWatch AWS/SES + SESv1 GetSendStatistics only when VDM returned no data
    cw_has_data = False
    if not vdm_has_data:
        try:
            cw = boto3.client("cloudwatch", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
            cw_defs = [
                ("cw_send", "Send", "Sum", "sends"),
                ("cw_deliv", "Delivery", "Sum", "deliveries"),
                ("cw_bounce", "Bounce", "Sum", "bounces"),
                ("cw_comp", "Complaint", "Sum", "complaints"),
                ("cw_rej", "Reject", "Sum", "rejects"),
                ("cw_open", "Open", "Sum", "opens"),
                ("cw_click", "Click", "Sum", "clicks"),
                ("cw_brate", "Reputation.BounceRate", "Average", "bounce_rate"),
                ("cw_crate", "Reputation.ComplaintRate", "Average", "complaint_rate"),
            ]
            cw_queries = [
                {
                    "Id": cid,
                    "MetricStat": {
                        "Metric": {"Namespace": "AWS/SES", "MetricName": mname},
                        "Period": 86400,
                        "Stat": stat,
                    },
                    "ReturnData": True,
                }
                for cid, mname, stat, _ in cw_defs
            ]
            cw_resp = cw.get_metric_data(
                MetricDataQueries=cw_queries,
                StartTime=fetch_start_dt,
                EndTime=end_dt + timedelta(seconds=1),
            )
            cw_field = {cid: fld for cid, _, _, fld in cw_defs}
            for res_item in cw_resp.get("MetricDataResults") or []:
                fld = cw_field.get(res_item.get("Id"))
                if not fld:
                    continue
                for t_obj, v_num in zip(res_item.get("Timestamps") or [], res_item.get("Values") or []):
                    ts_iso = t_obj.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(t_obj, "astimezone") else str(t_obj)
                    b = _ensure_bucket(ts_iso, "cloudwatch")
                    if fld in ("bounce_rate", "complaint_rate"):
                        b[fld] = round(float(v_num or 0.0) * 100.0, 4)
                    else:
                        val_int = int(round(float(v_num or 0)))
                        b[fld] += val_int
                        if val_int > 0 and ts_iso >= start_iso:
                            cw_has_data = True
        except Exception as exc:
            warnings.append(f"CloudWatch AWS/SES: {str(exc)[:100]}")

        try:
            stats_resp = ses_v1.get_send_statistics()
            for dp in stats_resp.get("SendDataPoints") or []:
                ts_obj = dp.get("Timestamp")
                if not ts_obj:
                    continue
                ts_utc = ts_obj.astimezone(timezone.utc) if hasattr(ts_obj, "astimezone") else start_dt
                if ts_utc < start_dt or ts_utc > end_dt:
                    continue
                ts_iso = ts_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
                b = _ensure_bucket(ts_iso, "sesv1_stats")
                b["sends"] += int(dp.get("DeliveryAttempts") or 0)
                b["bounces"] += int(dp.get("Bounces") or 0)
                b["complaints"] += int(dp.get("Complaints") or 0)
                b["rejects"] += int(dp.get("Rejects") or 0)
        except Exception as exc:
            warnings.append(f"SESv1 GetSendStatistics: {str(exc)[:100]}")

    all_metric_rows = list(bucket_by_ts.values())
    for mr in all_metric_rows:
        if mr["sends"] > 0 and mr["bounce_rate"] == 0.0 and (mr["bounces"] or mr["transient_bounces"]):
            mr["bounce_rate"] = round(((mr["bounces"] + mr["transient_bounces"]) / mr["sends"]) * 100.0, 4)
        if mr["complaint_rate"] == 0.0 and mr["complaints"]:
            c_den = mr.get("delivery_complaints") or mr["deliveries"] or mr["sends"]
            if c_den > 0:
                mr["complaint_rate"] = round((mr["complaints"] / c_den) * 100.0, 4)

    acct_key_db = aws_account_id or label
    vdm_win_end_iso = (vdm_end - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ") if vdm_end > vdm_start else vdm_end.strftime("%Y-%m-%dT%H:%M:%SZ")
    replace_wins = [
        (acct_key_db, reg, "sesv2_vdm", vdm_start.strftime("%Y-%m-%dT%H:%M:%SZ"), vdm_win_end_iso),
        (acct_key_db, reg, "cloudwatch", fetch_start_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), (end_dt + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")),
    ]
    _save_ses_aws_metrics_to_db(all_metric_rows, replace_windows=replace_wins)

    # Choose preferred non-overlapping source for summary totals (VDM > CloudWatch > SESv1)
    pref_src = "sesv2_vdm" if vdm_has_data else ("cloudwatch" if cw_has_data else "sesv1_stats")
    if pref_src == "sesv2_vdm":
        pref_rows = [
            r for r in all_metric_rows
            if r["source"] == "sesv2_vdm" and r["timestamp"] >= start_utc_iso and r["timestamp"] <= end_utc_iso
        ]
    else:
        in_range_rows = [
            r for r in all_metric_rows
            if r["timestamp"] >= start_iso and r["timestamp"] <= end_iso
        ]
        pref_rows = [r for r in in_range_rows if r["source"] == pref_src] or in_range_rows
    totals = {
        "source": pref_src,
        "sent": sum(r["sends"] for r in pref_rows),
        "delivered": sum(r["deliveries"] for r in pref_rows),
        "bounced": sum(r["bounces"] + r["transient_bounces"] for r in pref_rows),
        "permanent_bounced": sum(r["bounces"] for r in pref_rows),
        "transient_bounced": sum(r["transient_bounces"] for r in pref_rows),
        "complaints": sum(r["complaints"] for r in pref_rows),
        "rejected": sum(r["rejects"] for r in pref_rows),
        "opens": sum(r["opens"] for r in pref_rows),
        "clicks": sum(r["clicks"] for r in pref_rows),
        "delivery_opens": sum(r.get("delivery_opens", 0) for r in pref_rows),
        "delivery_clicks": sum(r.get("delivery_clicks", 0) for r in pref_rows),
        "delivery_complaints": sum(r.get("delivery_complaints", 0) for r in pref_rows),
    }

    # 3. SESv2 Account Suppression List (Bounce & Complaint recipients)
    suppression_rows = []
    supp_events_to_ingest = []
    if include_suppression:
        try:
            def _collect_suppressions(use_dates: bool):
                out = []
                next_tok = None
                fetched_cnt = 0
                while fetched_cnt < 500:
                    kwargs = {
                        "Reasons": ["BOUNCE", "COMPLAINT"],
                        "PageSize": 100,
                    }
                    if use_dates and start_dt < clamped_end_dt:
                        kwargs["StartDate"] = start_dt
                        kwargs["EndDate"] = clamped_end_dt
                    if next_tok:
                        kwargs["NextToken"] = next_tok
                    s_resp = ses_v2.list_suppressed_destinations(**kwargs)
                    summaries = s_resp.get("SuppressedDestinationSummaries") or []
                    for item in summaries:
                        out.append(item)
                        fetched_cnt += 1
                        if fetched_cnt >= 500:
                            break
                    next_tok = s_resp.get("NextToken")
                    if not next_tok:
                        break
                return out

            supp_items = _collect_suppressions(use_dates=True) if start_dt < clamped_end_dt else []
            if not supp_items:
                supp_items = _collect_suppressions(use_dates=False)

            for idx_s, item in enumerate(supp_items):
                email_addr = str(item.get("EmailAddress") or "").strip()
                reason = str(item.get("Reason") or "BOUNCE").strip().upper()
                lut = item.get("LastUpdateTime")
                ts_iso = lut.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(lut, "astimezone") else str(lut or "")
                msg_id = ""
                fb_id = ""
                if idx_s < 100 and email_addr:
                    try:
                        det = ses_v2.get_suppressed_destination(EmailAddress=email_addr).get("SuppressedDestination") or {}
                        attrs = det.get("Attributes") or {}
                        msg_id = str(attrs.get("MessageId") or "").strip()
                        fb_id = str(attrs.get("FeedbackId") or "").strip()
                    except Exception:
                        pass
                suppression_rows.append({
                    "last_update_time": ts_iso,
                    "account_id": aws_account_id or label,
                    "account_label": label,
                    "region": reg,
                    "email_address": email_addr,
                    "reason": reason,
                    "message_id": msg_id,
                    "feedback_id": fb_id,
                })
                ev_cat = "Complaint" if reason == "COMPLAINT" else "Bounce"
                synth_msg_id = msg_id or fb_id or f"supp-{hashlib.sha1(f'{email_addr}|{reason}|{ts_iso}'.encode('utf-8')).hexdigest()[:16]}"
                supp_events_to_ingest.append({
                    "timestamp": ts_iso or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "event_type": ev_cat,
                    "bounce_type": "Permanent" if ev_cat == "Bounce" else "",
                    "bounce_subtype": "Suppressed" if ev_cat == "Bounce" else "",
                    "message_id": synth_msg_id,
                    "sending_account_id": aws_account_id or label,
                    "recipient": email_addr,
                    "diagnostic_code": f"AWS SES Suppression ({reason})" + (f" FeedbackId={fb_id}" if fb_id else ""),
                    "region": reg,
                })
            if supp_events_to_ingest:
                _ingest_ses_records_to_db(supp_events_to_ingest, default_region=reg, default_account_id=aws_account_id or label)
        except Exception as exc:
            warnings.append(f"SESv2 Suppression List: {str(exc)[:100]}")

    # 4. SESv2 Email Identities & SESv1 Fallback + Quota
    identities_rows = []
    config_sets = []
    if include_identities:
        try:
            next_id_tok = None
            raw_v2_ids = []
            while len(raw_v2_ids) < 500:
                kw = {"PageSize": 100}
                if next_id_tok:
                    kw["NextToken"] = next_id_tok
                id_resp = ses_v2.list_email_identities(**kw)
                raw_v2_ids.extend(id_resp.get("EmailIdentities") or [])
                next_id_tok = id_resp.get("NextToken")
                if not next_id_tok:
                    break
            id_targets = raw_v2_ids[:500]
            det_map: dict[str, dict] = {}
            head_names = [str(it.get("IdentityName") or "") for it in id_targets[:100] if str(it.get("IdentityName") or "")]
            if head_names:
                def _fetch_id_detail(nm: str):
                    try:
                        return nm, ses_v2.get_email_identity(EmailIdentity=nm)
                    except Exception:
                        return nm, {}
                with ThreadPoolExecutor(max_workers=min(12, len(head_names))) as id_pool:
                    for nm_r, det_r in id_pool.map(_fetch_id_detail, head_names):
                        if det_r:
                            det_map[nm_r] = det_r
            for id_item in id_targets:
                iname = str(id_item.get("IdentityName") or "")
                itype = str(id_item.get("IdentityType") or "")
                is_send = bool(id_item.get("SendingEnabled"))
                vstatus = str(id_item.get("VerificationStatus") or "")
                det = det_map.get(iname) or {}
                dkim_st = str((det.get("DkimAttributes") or {}).get("Status") or "")
                mf_dom = str((det.get("MailFromAttributes") or {}).get("MailFromDomain") or "")
                cfg_name = str(det.get("ConfigurationSetName") or "")
                if det.get("VerificationStatus"):
                    vstatus = str(det.get("VerificationStatus"))
                identities_rows.append({
                    "account_id": aws_account_id or label,
                    "account_label": label,
                    "region": reg,
                    "identity": iname,
                    "identity_type": itype,
                    "sending_enabled": str(is_send),
                    "verification_status": vstatus,
                    "dkim_status": dkim_st,
                    "mail_from_domain": mf_dom,
                    "configuration_set": cfg_name,
                    "account_mode": quota.get("account_mode", ""),
                    "max_24h_send": quota.get("max_24h_send", 0),
                    "sent_last_24h": quota.get("sent_last_24h", 0),
                    "max_send_rate": quota.get("max_send_rate", 0),
                })
        except Exception as exc:
            warnings.append(f"SESv2 Identities: {str(exc)[:100]}")

        if not identities_rows:
            try:
                v1_ids = (ses_v1.list_identities(MaxItems=500).get("Identities") or [])[:500]
                if v1_ids:
                    for offset in range(0, len(v1_ids), 100):
                        chunk = v1_ids[offset:offset + 100]
                        ver_attrs = ses_v1.get_identity_verification_attributes(Identities=chunk).get("VerificationAttributes") or {}
                        dkim_attrs = ses_v1.get_identity_dkim_attributes(Identities=chunk).get("DkimAttributes") or {}
                        for iname in chunk:
                            va = ver_attrs.get(iname) or {}
                            da = dkim_attrs.get(iname) or {}
                            identities_rows.append({
                                "account_id": aws_account_id or label,
                                "account_label": label,
                                "region": reg,
                                "identity": iname,
                                "identity_type": "EMAIL_ADDRESS" if "@" in iname else "DOMAIN",
                                "sending_enabled": str(quota.get("sending_enabled")),
                                "verification_status": str(va.get("VerificationStatus") or ""),
                                "dkim_status": str(da.get("DkimVerificationStatus") or ""),
                                "mail_from_domain": "",
                                "configuration_set": "",
                                "account_mode": quota.get("account_mode", ""),
                                "max_24h_send": quota.get("max_24h_send", 0),
                                "sent_last_24h": quota.get("sent_last_24h", 0),
                                "max_send_rate": quota.get("max_send_rate", 0),
                            })
            except Exception as exc:
                warnings.append(f"SESv1 Identities: {str(exc)[:100]}")

        if not identities_rows:
            identities_rows.append({
                "account_id": aws_account_id or label,
                "account_label": label,
                "region": reg,
                "identity": "(Account Quota Summary)",
                "identity_type": "ACCOUNT",
                "sending_enabled": str(quota.get("sending_enabled")),
                "verification_status": quota.get("enforcement_status") or "",
                "dkim_status": "",
                "mail_from_domain": "",
                "configuration_set": "",
                "account_mode": quota.get("account_mode", ""),
                "max_24h_send": quota.get("max_24h_send", 0),
                "sent_last_24h": quota.get("sent_last_24h", 0),
                "max_send_rate": quota.get("max_send_rate", 0),
            })

        try:
            cs_resp = ses_v2.list_configuration_sets(PageSize=50)
            for cs_name in (cs_resp.get("ConfigurationSets") or [])[:50]:
                dests = []
                try:
                    ed = ses_v2.get_configuration_set_event_destinations(ConfigurationSetName=cs_name)
                    dests = [d.get("Name") for d in (ed.get("EventDestinations") or []) if d.get("Enabled", True)]
                except Exception:
                    pass
                config_sets.append({"name": cs_name, "destinations": dests})
        except Exception as exc:
            warnings.append(f"SESv2 ConfigSets: {str(exc)[:100]}")

    # 5. Collect Live SESv2 VDM Message Insights CSV Export (started earlier in parallel)
    vdm_rows, vdm_warns = ([], [])
    if vdm_export_future is not None:
        try:
            vdm_rows, vdm_warns = vdm_export_future.result()
        except Exception as exc:
            vdm_warns = [f"VDM Export: {str(exc)[:100]}"]
        finally:
            if vdm_export_pool is not None:
                vdm_export_pool.shutdown(wait=False)
    if vdm_warns:
        warnings.extend(vdm_warns)

    # 4b. VDM Dimension Breakdowns (ISP, Sending Identities, Configuration Sets, Tenants)
    scope_clean = (dim_scope or "all").strip().lower()
    scope_map = {
        "all": ["ISP", "EMAIL_IDENTITY", "CONFIGURATION_SET", "TENANT_NAME"],
        "isp": ["ISP"],
        "identities": ["EMAIL_IDENTITY"],
        "configuration_sets": ["CONFIGURATION_SET"],
        "tenants": ["TENANT_NAME"],
        "accounts": [],
        "none": [],
        "messages": [],
    }
    wanted_dim_types = scope_map.get(scope_clean, ["ISP", "EMAIL_IDENTITY", "CONFIGURATION_SET", "TENANT_NAME"])
    if include_dimensions and wanted_dim_types and (vdm_has_data or quota.get("vdm_enabled") is not False):
        try:
            cur_vdm_start = cur_vdm_start_utc
            cur_vdm_end = cur_vdm_end_utc
            if cur_vdm_start < cur_vdm_end:
                # Gather candidate identity, config set, and tenant names (cached + parallelized)
                cand_identities: list[str] = []
                seen_id_names: set[str] = set()
                for id_row in identities_rows:
                    iname = str(id_row.get("identity") or "").strip()
                    if iname and not iname.startswith("(") and iname not in seen_id_names:
                        seen_id_names.add(iname)
                        cand_identities.append(iname)

                cand_cfg_sets: list[str] = [str(c.get("name") or "").strip() for c in config_sets if str(c.get("name") or "").strip()]
                cand_tenants: list[str] = []

                cat_key = (aws_account_id or ak[:12], reg)
                cached_cat = _SES_DIM_CATALOG_CACHE.get(cat_key)
                if not cand_identities and cached_cat and (time.monotonic() - cached_cat[0]) < _SES_DIM_CATALOG_TTL_SECS:
                    for iname in cached_cat[1]:
                        if iname not in seen_id_names:
                            seen_id_names.add(iname)
                            cand_identities.append(iname)
                    if not cand_cfg_sets:
                        cand_cfg_sets = list(cached_cat[2])
                    cand_tenants = list(cached_cat[3])
                elif not cand_identities and any(dt in wanted_dim_types for dt in ("EMAIL_IDENTITY", "CONFIGURATION_SET", "TENANT_NAME")):
                    def _list_ids_fast() -> list[str]:
                        out_ids: list[str] = []
                        nxt = None
                        while len(out_ids) < 250:
                            kw = {"PageSize": 100}
                            if nxt:
                                kw["NextToken"] = nxt
                            resp_i = ses_v2.list_email_identities(**kw)
                            for it in resp_i.get("EmailIdentities") or []:
                                nm = str(it.get("IdentityName") or "").strip()
                                if nm and nm not in out_ids:
                                    out_ids.append(nm)
                            nxt = resp_i.get("NextToken")
                            if not nxt:
                                break
                        return out_ids

                    def _list_cfgs_fast() -> list[str]:
                        try:
                            resp_c = ses_v2.list_configuration_sets(PageSize=50)
                            return [str(x).strip() for x in (resp_c.get("ConfigurationSets") or [])[:50] if str(x).strip()]
                        except Exception:
                            return []

                    def _list_tenants_fast() -> list[str]:
                        try:
                            if hasattr(ses_v2, "list_tenants"):
                                resp_t = ses_v2.list_tenants(PageSize=50)
                                return [str(ti.get("TenantName") or "").strip() for ti in (resp_t.get("Tenants") or [])[:50] if str(ti.get("TenantName") or "").strip()]
                        except Exception:
                            pass
                        return []

                    with ThreadPoolExecutor(max_workers=3) as cat_pool:
                        f_ids = cat_pool.submit(_list_ids_fast)
                        f_cfgs = cat_pool.submit(_list_cfgs_fast) if not cand_cfg_sets else None
                        f_tens = cat_pool.submit(_list_tenants_fast)
                        try:
                            for iname in f_ids.result():
                                if iname not in seen_id_names:
                                    seen_id_names.add(iname)
                                    cand_identities.append(iname)
                        except Exception:
                            pass
                        if f_cfgs:
                            cand_cfg_sets = f_cfgs.result()
                        cand_tenants = f_tens.result()
                    _SES_DIM_CATALOG_CACHE[cat_key] = (
                        time.monotonic(),
                        list(cand_identities),
                        list(cand_cfg_sets),
                        list(cand_tenants),
                    )
                elif "TENANT_NAME" in wanted_dim_types:
                    try:
                        if hasattr(ses_v2, "list_tenants"):
                            t_resp = ses_v2.list_tenants(PageSize=50)
                            cand_tenants = [str(t_item.get("TenantName") or "").strip() for t_item in (t_resp.get("Tenants") or [])[:50] if str(t_item.get("TenantName") or "").strip()]
                    except Exception:
                        pass

                for vr in vdm_rows:
                    fa = str(vr.get("fromaddress") or "").strip()
                    if "@" in fa:
                        dom_p = fa.split("@")[-1].strip()
                        if dom_p and dom_p not in seen_id_names:
                            seen_id_names.add(dom_p)
                            cand_identities.append(dom_p)

                # Validated AWS SESv2 VDM ISP dimension names (no Mail.ru / AT&T which cause BadRequestException)
                isp_list = [
                    "Gmail", "Yahoo", "Outlook", "Hotmail", "Live", "AOL", "iCloud",
                    "Apple", "Comcast", "Proton", "ProtonMail", "Zoho", "GMX",
                    "Yandex", "MailRu", "ATT", "Verizon", "Cox", "Other",
                ]
                pass1_targets: list[tuple[str, str]] = []
                if "ISP" in wanted_dim_types:
                    pass1_targets.extend(("ISP", x) for x in isp_list)
                if "EMAIL_IDENTITY" in wanted_dim_types:
                    pass1_targets.extend(("EMAIL_IDENTITY", x) for x in cand_identities[:250])
                if "CONFIGURATION_SET" in wanted_dim_types:
                    pass1_targets.extend(("CONFIGURATION_SET", x) for x in cand_cfg_sets[:50])
                if "TENANT_NAME" in wanted_dim_types:
                    pass1_targets.extend(("TENANT_NAME", x) for x in cand_tenants[:50])

                # Pass 1: query SEND only (10 targets per API call in parallel) to discover every active target
                p1_queries = []
                p1_meta = {}
                for d_idx, (d_type, d_val) in enumerate(pass1_targets):
                    qid = f"p1_{d_idx}"
                    p1_queries.append({
                        "Id": qid,
                        "Namespace": "VDM",
                        "Metric": "SEND",
                        "Dimensions": {d_type: d_val},
                        "StartDate": cur_vdm_start,
                        "EndDate": cur_vdm_end,
                    })
                    p1_meta[qid] = (d_type, d_val)

                dim_buckets: dict[tuple[str, str, str], dict] = {}
                active_targets: list[tuple[str, str]] = []
                seen_active: set[tuple[str, str]] = set()
                p1_send_totals: dict[tuple[str, str], int] = {}

                if p1_queries:
                    for res_item in _batch_get_vdm_metrics_chunked(ses_v2, p1_queries):
                        meta = p1_meta.get(res_item.get("Id"))
                        if not meta:
                            continue
                        d_type, d_val = meta
                        t_sum = 0
                        for t_obj, v_num in zip(res_item.get("Timestamps") or [], res_item.get("Values") or []):
                            val_i = int(round(float(v_num or 0)))
                            t_sum += val_i
                            if val_i <= 0:
                                continue
                            m_date = t_obj.astimezone(timezone.utc).strftime("%Y-%m-%d") if hasattr(t_obj, "astimezone") else str(t_obj)[:10]
                            bkey = (m_date, d_type, d_val)
                            if bkey not in dim_buckets:
                                dim_buckets[bkey] = {
                                    "account_id": acct_key_db,
                                    "account_label": label,
                                    "region": reg,
                                    "metric_date": m_date,
                                    "dim_type": d_type,
                                    "dim_value": d_val,
                                    "sends": 0, "deliveries": 0, "permanent_bounces": 0,
                                    "transient_bounces": 0, "complaints": 0, "opens": 0, "clicks": 0,
                                }
                            dim_buckets[bkey]["sends"] += val_i
                        p1_send_totals[(d_type, d_val)] = t_sum
                        if t_sum > 0 and (d_type, d_val) not in seen_active:
                            seen_active.add((d_type, d_val))
                            active_targets.append((d_type, d_val))

                # Record 0-send identities too so inactive identities appear below active ones
                if "EMAIL_IDENTITY" in wanted_dim_types:
                    zero_id_added = 0
                    end_utc_str = ed_utc_d.strftime("%Y-%m-%d")
                    for iname in cand_identities:
                        if zero_id_added >= 150:
                            break
                        if p1_send_totals.get(("EMAIL_IDENTITY", iname), 0) == 0:
                            bkey = (end_utc_str, "EMAIL_IDENTITY", iname)
                            if bkey not in dim_buckets:
                                dim_buckets[bkey] = {
                                    "account_id": acct_key_db,
                                    "account_label": label,
                                    "region": reg,
                                    "metric_date": end_utc_str,
                                    "dim_type": "EMAIL_IDENTITY",
                                    "dim_value": iname,
                                    "sends": 0, "deliveries": 0, "permanent_bounces": 0,
                                    "transient_bounces": 0, "complaints": 0, "opens": 0, "clicks": 0,
                                }
                                zero_id_added += 1

                # Pass 2: query ONLY metrics that had non-zero account totals (skips Opens/Clicks/Complaints when 0!)
                all_dim_metrics = [
                    ("DELIVERY", "deliveries", "deliveries"),
                    ("PERMANENT_BOUNCE", "permanent_bounces", "bounces"),
                    ("TRANSIENT_BOUNCE", "transient_bounces", "transient_bounces"),
                    ("COMPLAINT", "complaints", "complaints"),
                    ("OPEN", "opens", "opens"),
                    ("CLICK", "clicks", "clicks"),
                ]
                dim_metrics_def = [
                    (m_api, m_fld)
                    for m_api, m_fld, acct_fld in all_dim_metrics
                    if (m_api == "DELIVERY") or (not vdm_has_data) or (acct_metric_totals.get(acct_fld, 0) > 0)
                ]
                active_capped = (
                    [t for t in active_targets if t[0] == "ISP"]
                    + sorted([t for t in active_targets if t[0] == "EMAIL_IDENTITY"], key=lambda x: -p1_send_totals.get(x, 0))[:60]
                    + [t for t in active_targets if t[0] == "CONFIGURATION_SET"][:30]
                    + [t for t in active_targets if t[0] == "TENANT_NAME"][:30]
                )
                q_list = []
                q_meta = {}
                for d_idx, (d_type, d_val) in enumerate(active_capped):
                    for m_idx, (m_api, m_fld) in enumerate(dim_metrics_def):
                        qid = f"d{d_idx}_{m_idx}"
                        q_list.append({
                            "Id": qid,
                            "Namespace": "VDM",
                            "Metric": m_api,
                            "Dimensions": {d_type: d_val},
                            "StartDate": cur_vdm_start,
                            "EndDate": cur_vdm_end,
                        })
                        q_meta[qid] = (d_type, d_val, m_fld)

                if q_list:
                    for res_item in _batch_get_vdm_metrics_chunked(ses_v2, q_list):
                        meta = q_meta.get(res_item.get("Id"))
                        if not meta:
                            continue
                        d_type, d_val, m_fld = meta
                        for t_obj, v_num in zip(res_item.get("Timestamps") or [], res_item.get("Values") or []):
                            val_i = int(round(float(v_num or 0)))
                            if val_i <= 0:
                                continue
                            m_date = t_obj.astimezone(timezone.utc).strftime("%Y-%m-%d") if hasattr(t_obj, "astimezone") else str(t_obj)[:10]
                            bkey = (m_date, d_type, d_val)
                            if bkey not in dim_buckets:
                                dim_buckets[bkey] = {
                                    "account_id": acct_key_db,
                                    "account_label": label,
                                    "region": reg,
                                    "metric_date": m_date,
                                    "dim_type": d_type,
                                    "dim_value": d_val,
                                    "sends": 0, "deliveries": 0, "permanent_bounces": 0,
                                    "transient_bounces": 0, "complaints": 0, "opens": 0, "clicks": 0,
                                }
                            dim_buckets[bkey][m_fld] += val_i

                _save_ses_vdm_dimensions_to_db(
                    list(dim_buckets.values()),
                    clear_scope=(acct_key_db, reg, sd_utc_d.strftime("%Y-%m-%d"), ed_utc_d.strftime("%Y-%m-%d"), wanted_dim_types),
                )
        except Exception as exc:
            warnings.append(f"SESv2 VDM Dimensions: {str(exc)[:140]}")

    # 6. Optional S3 Raw SES Event Log Pull (for Firehose/SNS->S3 full 18-col logs)
    s3_ingested = 0
    if sync_s3 and s3_bucket:
        try:
            s3 = boto3.client("s3", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
            paginator = s3.get_paginator("list_objects_v2")
            list_kwargs = {"Bucket": s3_bucket}
            if s3_prefix:
                list_kwargs["Prefix"] = s3_prefix
            s3_recs = []
            objs_checked = 0
            for page in paginator.paginate(**list_kwargs):
                for obj in page.get("Contents") or []:
                    lm = obj.get("LastModified")
                    if lm and hasattr(lm, "astimezone"):
                        lm_u = lm.astimezone(timezone.utc)
                        if lm_u < (start_dt - timedelta(days=1)) or lm_u > (end_dt + timedelta(days=1)):
                            continue
                    key = obj.get("Key") or ""
                    if not key or key.endswith("/"):
                        continue
                    objs_checked += 1
                    if objs_checked > 50:
                        break
                    body_bytes = s3.get_object(Bucket=s3_bucket, Key=key)["Body"].read()
                    if key.endswith(".gz"):
                        body_bytes = gzip.decompress(body_bytes)
                    text = body_bytes.decode("utf-8", errors="ignore")
                    for line in text.splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            parsed = json.loads(line)
                            if isinstance(parsed, list):
                                s3_recs.extend(parsed)
                            elif isinstance(parsed, dict):
                                s3_recs.append(parsed)
                        except Exception:
                            continue
                if objs_checked > 50:
                    break
            if s3_recs:
                ins, _ = _ingest_ses_records_to_db(s3_recs, default_region=reg, default_account_id=aws_account_id)
                s3_ingested = ins
        except Exception as exc:
            warnings.append(f"S3 Event Logs ({s3_bucket}): {str(exc)[:100]}")

    return {
        "ok": True,
        "label": label,
        "account_id": aws_account_id or label,
        "account_alias": account_alias or aws_account_id or label,
        "region": reg,
        "quota": quota,
        "totals": totals,
        "metrics_rows": all_metric_rows,
        "suppression_rows": suppression_rows,
        "identities_rows": identities_rows,
        "config_sets": config_sets,
        "suppression_count": len(suppression_rows),
        "identities_count": len(identities_rows),
        "metrics_points": len(all_metric_rows),
        "vdm_rows": vdm_rows,
        "vdm_count": len(vdm_rows),
        "s3_ingested": s3_ingested,
        "warnings": warnings,
    }


def _get_ses_email_settings_from_db() -> dict:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM ses_email_settings WHERE id = 1").fetchone()
    conn.close()
    if row:
        d = dict(row)
        return {
            "mode": str(d.get("mode") or "auto"),
            "from_email": str(d.get("from_email") or "").strip(),
            "smtp_host": str(d.get("smtp_host") or "").strip(),
            "smtp_port": int(d.get("smtp_port") or 587),
            "smtp_user": str(d.get("smtp_user") or "").strip(),
            "smtp_pass": str(d.get("smtp_pass") or ""),
            "use_ssl": bool(d.get("use_ssl")),
            "updated_at": str(d.get("updated_at") or ""),
        }
    return {
        "mode": "auto",
        "from_email": "",
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_user": "",
        "smtp_pass": "",
        "use_ssl": False,
        "updated_at": "",
    }


def _discover_ses_verified_sender_emails(ak: str, sk: str, reg: str) -> list[str]:
    """Find verified EMAIL_ADDRESS or reports@<verified_domain> senders on an AWS SES account."""
    email_senders = []
    domain_senders = []
    try:
        ses_v2 = boto3.client("sesv2", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
        resp = ses_v2.list_email_identities(PageSize=100) or {}
        for item in resp.get("EmailIdentities") or []:
            ident_name = str(item.get("IdentityName") or "").strip()
            ident_type = str(item.get("IdentityType") or "").upper()
            v_status = str(item.get("VerificationStatus") or "").upper()
            sending_ok = item.get("SendingEnabled")
            is_verified = (v_status == "SUCCESS") or (sending_ok is True)
            if not ident_name or not is_verified:
                continue
            if ident_type == "EMAIL_ADDRESS" or "@" in ident_name:
                email_senders.append(ident_name)
            elif ident_type == "DOMAIN" or "." in ident_name:
                domain_senders.append(f"reports@{ident_name.lstrip('*.')}")
    except Exception:
        pass

    if not email_senders and not domain_senders:
        try:
            ses_v1 = boto3.client("ses", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
            for addr in (ses_v1.list_verified_email_addresses() or {}).get("VerifiedEmailAddresses") or []:
                if addr and "@" in str(addr):
                    email_senders.append(str(addr).strip())
            all_ids = (ses_v1.list_identities(MaxItems=100) or {}).get("Identities") or []
            if all_ids:
                attrs = (ses_v1.get_identity_verification_attributes(Identities=all_ids[:100]) or {}).get("VerificationAttributes") or {}
                for id_name in all_ids:
                    if str((attrs.get(id_name) or {}).get("VerificationStatus") or "").lower() == "success":
                        if "@" in id_name:
                            email_senders.append(id_name)
                        elif "." in id_name:
                            domain_senders.append(f"reports@{id_name.lstrip('*.')}")
        except Exception:
            pass

    seen = set()
    ordered = []
    for s in email_senders + domain_senders:
        sl = s.lower()
        if sl not in seen:
            seen.add(sl)
            ordered.append(s)
    return ordered[:6]


def _deliver_report_email(
    recipients: list[str],
    subject: str,
    body_text: str,
    attachments: list[tuple[str, bytes]],
    ses_accounts: Optional[list[dict]] = None,
    from_email_override: str = "",
) -> Tuple[bool, str]:
    import smtplib
    from email.message import EmailMessage

    clean_recips = [r.strip() for r in recipients if r and "@" in r.strip()]
    if not clean_recips:
        return False, "No valid recipient email address provided."

    db_cfg = _get_ses_email_settings_from_db()
    mode = str(db_cfg.get("mode") or "auto").lower()
    if mode not in ("auto", "aws_ses", "smtp"):
        mode = "auto"

    smtp_host = (db_cfg.get("smtp_host") or os.environ.get("SES_REPORT_SMTP_HOST", "") or os.environ.get("SMTP_HOST", "")).strip()
    smtp_port = int(db_cfg.get("smtp_port") or os.environ.get("SES_REPORT_SMTP_PORT", os.environ.get("SMTP_PORT", "587")) or "587")
    smtp_user = (db_cfg.get("smtp_user") or os.environ.get("SES_REPORT_SMTP_USER", os.environ.get("SMTP_USER", ""))).strip()
    smtp_pass = (db_cfg.get("smtp_pass") or os.environ.get("SES_REPORT_SMTP_PASS", os.environ.get("SMTP_PASS", ""))).strip()
    use_ssl = bool(db_cfg.get("use_ssl")) or smtp_port == 465
    cfg_from = (
        (from_email_override or "").strip()
        or db_cfg.get("from_email")
        or os.environ.get("SES_REPORT_FROM_EMAIL", "").strip()
        or smtp_user
    )

    def _build_mime(from_addr: str) -> EmailMessage:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = from_addr
        msg["To"] = ", ".join(clean_recips)
        msg.set_content(body_text)
        for fname, raw_bytes in attachments:
            msg.add_attachment(
                raw_bytes,
                maintype="application",
                subtype="octet-stream",
                filename=fname,
            )
        return msg

    smtp_err = ""
    if mode in ("smtp", "auto") and smtp_host:
        try:
            msg = _build_mime(cfg_from or "reports@operations-control-center.local")
            if use_ssl:
                with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=20) as server:
                    server.ehlo()
                    if smtp_user and smtp_pass:
                        server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(smtp_host, smtp_port, timeout=20) as server:
                    server.ehlo()
                    if smtp_port != 25:
                        try:
                            server.starttls()
                            server.ehlo()
                        except Exception:
                            pass
                    if smtp_user and smtp_pass:
                        server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            return True, f"Sent via SMTP ({smtp_host}) to {', '.join(clean_recips)}"
        except Exception as exc:
            smtp_err = f"SMTP failed ({smtp_host}:{smtp_port}): {str(exc)[:180]}"
            if mode == "smtp":
                return False, smtp_err

    ses_errors = []
    valid_accounts = [
        a for a in (ses_accounts or [])
        if isinstance(a, dict) and (a.get("access_key") or "").strip() and (a.get("secret_key") or "").strip()
    ]
    if mode in ("aws_ses", "auto") and valid_accounts:
        for acc in valid_accounts:
            ak = (acc.get("access_key") or "").strip()
            sk = (acc.get("secret_key") or "").strip()
            reg = _normalize_aws_region(acc.get("region") or "us-east-1")
            lbl = (acc.get("label") or reg).strip()

            cand_senders = [cfg_from] if (cfg_from and "@" in cfg_from) else _discover_ses_verified_sender_emails(ak, sk, reg)
            if not cand_senders:
                ses_errors.append(f"{lbl} ({reg}): No verified From email or domain found in SES.")
                continue

            for sender_addr in cand_senders:
                msg = _build_mime(sender_addr)
                raw_bytes = msg.as_bytes()
                try:
                    ses_v2 = boto3.client("sesv2", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
                    ses_v2.send_email(
                        FromEmailAddress=sender_addr,
                        Destination={"ToAddresses": clean_recips},
                        Content={"Raw": {"Data": raw_bytes}},
                    )
                    return True, f"Sent via AWS SES ({sender_addr} • {lbl}/{reg}) to {', '.join(clean_recips)}"
                except Exception as exc_v2:
                    try:
                        ses_v1 = boto3.client("ses", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
                        ses_v1.send_raw_email(
                            Source=sender_addr,
                            Destinations=clean_recips,
                            RawMessage={"Data": raw_bytes},
                        )
                        return True, f"Sent via AWS SES ({sender_addr} • {lbl}/{reg}) to {', '.join(clean_recips)}"
                    except Exception as exc_v1:
                        ses_errors.append(f"{lbl} ({sender_addr}): {str(exc_v1 or exc_v2)[:150]}")

    if smtp_err:
        return False, smtp_err
    if ses_errors:
        return False, f"AWS SES email failed: {' | '.join(ses_errors[:2])}. You can also configure SMTP under Mail Setup."
    return False, "No email sender configured. Select an AWS SES account above OR click 'Mail Setup' in the report bar to save SMTP credentials."


def _convert_vdm_rows_to_18col_events(
    vdm_rows: list[dict],
    categories: Optional[list[str]] = None,
) -> list[dict]:
    """Convert 21-column AWS SES VDM Insights rows into exact 18-column SES CSV event rows."""
    allowed = {_normalize_ses_category(c) for c in (categories or SES_ALL_CATEGORIES) if str(c).strip()}
    if not allowed:
        allowed = set(SES_ALL_CATEGORIES)

    out = []
    for r in vdm_rows:
        lde = str(r.get("last_delivery_event") or "").strip().upper()
        lee = str(r.get("last_engagement_event") or "").strip().upper()
        send_ts = str(r.get("sendtimestamp") or "").strip()
        deliv_ts = str(r.get("last_delivery_event_timestamp") or send_ts).strip()
        eng_ts = str(r.get("last_engagement_event_timestamp") or deliv_ts or send_ts).strip()

        base = {
            "timestamp": send_ts,
            "event_type": "Send",
            "bounce_type": "",
            "bounce_subtype": "",
            "message_id": str(r.get("messageid") or "").strip(),
            "source_arn": "",
            "sending_account_id": str(r.get("account_id") or "").strip(),
            "from_address": str(r.get("fromaddress") or "").strip(),
            "recipient": str(r.get("destination") or "").strip(),
            "subject": str(r.get("subject") or "").strip(),
            "smtp_response": "",
            "remote_mta_ip": str(r.get("remote_mta_ip") or r.get("source_ip") or "").strip(),
            "reporting_mta": str(r.get("outgoing_ip") or "").strip(),
            "diagnostic_code": str(r.get("diagnostic_code") or "").strip(),
            "user_agent": "",
            "link_url": "",
            "region": str(r.get("region") or "").strip(),
            "configuration_set": str(r.get("configuration_set") or "").strip(),
        }

        if "Send" in allowed and (send_ts or lde == "SEND"):
            ev = dict(base)
            ev["event_type"] = "Send"
            ev["timestamp"] = send_ts or deliv_ts
            out.append(ev)

        is_deliv = str(r.get("delivered") or "").strip().lower() == "true" or lde == "DELIVERY"
        if "Delivery" in allowed and is_deliv:
            ev = dict(base)
            ev["event_type"] = "Delivery"
            ev["timestamp"] = deliv_ts or send_ts
            out.append(ev)

        is_tbounce = lde == "TRANSIENT_BOUNCE"
        is_bounce = str(r.get("bounced") or "").strip().lower() == "true" or lde in (
            "PERMANENT_BOUNCE",
            "UNDETERMINED_BOUNCE",
            "TRANSIENT_BOUNCE",
            "BOUNCE",
        )
        if is_tbounce and ("Transient Bounce" in allowed or "Bounce" in allowed):
            ev = dict(base)
            ev["event_type"] = "Transient Bounce"
            ev["bounce_type"] = "Transient"
            ev["bounce_subtype"] = str(r.get("bounce_sub_type") or "").strip()
            ev["timestamp"] = deliv_ts or send_ts
            out.append(ev)
        elif is_bounce and not is_tbounce and ("Permanent Bounce" in allowed or "Bounce" in allowed):
            ev = dict(base)
            ev["event_type"] = "Permanent Bounce" if "Permanent Bounce" in allowed and "Bounce" not in allowed else "Bounce"
            ev["bounce_type"] = "Permanent"
            ev["bounce_subtype"] = str(r.get("bounce_sub_type") or "").strip()
            ev["timestamp"] = deliv_ts or send_ts
            out.append(ev)

        if "Delivery Delay" in allowed and "DELAY" in lde:
            ev = dict(base)
            ev["event_type"] = "Delivery Delay"
            ev["timestamp"] = deliv_ts or send_ts
            out.append(ev)

        is_comp = str(r.get("complained") or "").strip().lower() == "true" or lde == "COMPLAINT"
        if "Complaint" in allowed and is_comp:
            ev = dict(base)
            ev["event_type"] = "Complaint"
            ev["timestamp"] = deliv_ts or send_ts
            out.append(ev)

        if "Reject" in allowed and lde == "REJECT":
            ev = dict(base)
            ev["event_type"] = "Reject"
            ev["timestamp"] = deliv_ts or send_ts
            out.append(ev)

        if "Rendering Failure" in allowed and "RENDERING" in lde:
            ev = dict(base)
            ev["event_type"] = "Rendering Failure"
            ev["timestamp"] = deliv_ts or send_ts
            out.append(ev)

        is_open = str(r.get("opened") or "").strip().lower() == "true" or lee == "OPEN"
        if "Open" in allowed and is_open:
            ev = dict(base)
            ev["event_type"] = "Open"
            ev["timestamp"] = eng_ts or deliv_ts or send_ts
            out.append(ev)

        is_click = str(r.get("clicked") or "").strip().lower() == "true" or lee == "CLICK"
        if "Click" in allowed and is_click:
            ev = dict(base)
            ev["event_type"] = "Click"
            ev["timestamp"] = eng_ts or deliv_ts or send_ts
            out.append(ev)

        if "Subscription" in allowed and ("SUBSCRIPTION" in lde or "SUBSCRIPTION" in lee):
            ev = dict(base)
            ev["event_type"] = "Subscription"
            ev["timestamp"] = eng_ts or deliv_ts or send_ts
            out.append(ev)

    return out


def _build_ses_category_filename(
    account_label: str,
    ses_original_account: str,
    date_tag: str,
    categories: Optional[list[str]] = None,
) -> str:
    """Build descriptive CSV filename including selected AWS SES category slug."""
    cats = [c for c in (categories or []) if str(c).strip()]
    norm_set = {_normalize_ses_category(c) for c in cats}
    if not cats or len(norm_set) >= len(SES_ALL_CATEGORIES):
        cat_tag = "All_Categories"
    else:
        cat_tag = "_".join(_sanitize_file_token(c, "Cat") for c in cats[:3])
        if len(cats) > 3:
            cat_tag += f"_plus{len(cats) - 3}"
    lbl = _sanitize_file_token(account_label, "")
    base_lbl = f"{lbl}_{cat_tag}" if lbl else f"SES_{cat_tag}"
    return _build_ses_report_filename(base_lbl, ses_original_account or cat_tag, date_tag, "csv")


def _collect_ses_category_event_rows(
    start_date: str,
    end_date: str,
    categories: list[str],
    email_filter: str = "",
    message_id_filter: str = "",
    region_filter: str = "all",
    account_id_filter: str = "",
    orig_acct: str = "",
    m_rows: Optional[list[dict]] = None,
    account_ids: Optional[list[str]] = None,
    account_labels: Optional[list[str]] = None,
) -> Tuple[list[dict], str]:
    """Gather exact 18-col category rows from ses_event_records, ses_vdm_insights, and ses_aws_metrics."""
    cat_list = categories if categories else list(SES_ALL_CATEGORIES)
    eff_ids = list(account_ids or [])
    if account_id_filter and account_id_filter.strip() not in eff_ids:
        eff_ids.append(account_id_filter.strip())
    rows = _query_ses_events(
        start_date=start_date,
        end_date=end_date,
        categories=cat_list,
        email_filter=email_filter,
        message_id_filter=message_id_filter,
        region_filter=region_filter or "all",
        account_ids=eff_ids,
    )
    filtered_rows = []
    seen_keys = set()
    for r in rows:
        if eff_ids and r.get("sending_account_id") and str(r.get("sending_account_id")).strip() not in eff_ids:
            continue
        k = f"{r.get('message_id','')}|{r.get('event_type','')}|{r.get('recipient','')}|{r.get('timestamp','')}"
        if k not in seen_keys:
            seen_keys.add(k)
            filtered_rows.append(r)

    vdm_rows = _query_vdm_insights(
        start_date=start_date,
        end_date=end_date,
        categories=cat_list,
        email_filter=email_filter,
        message_id_filter=message_id_filter,
        region_filter=region_filter or "all",
        account_id_filter=account_id_filter,
        account_ids=eff_ids,
        account_labels=account_labels,
    )
    for ev in _convert_vdm_rows_to_18col_events(vdm_rows, categories=cat_list):
        k = f"{ev.get('message_id','')}|{ev.get('event_type','')}|{ev.get('recipient','')}|{ev.get('timestamp','')}"
        if k not in seen_keys:
            seen_keys.add(k)
            filtered_rows.append(ev)

    info_note = ""
    if not email_filter and not message_id_filter:
        present_cats = {r.get("event_type") for r in filtered_rows}
        if "Bounce" in present_cats:
            present_cats.add("Permanent Bounce")
        if "Permanent Bounce" in present_cats:
            present_cats.add("Bounce")
        missing_cats = [c for c in cat_list if _normalize_ses_category(c) not in present_cats]
        if missing_cats:
            metrics_src = m_rows if m_rows is not None else _query_ses_aws_metrics(
                start_date=start_date,
                end_date=end_date,
                region_filter=region_filter or "all",
                account_id_filter=account_id_filter,
                account_ids=eff_ids,
                account_labels=account_labels,
            )
            if metrics_src:
                extra_rows = _build_metric_fallback_event_rows(
                    metrics_src,
                    categories=missing_cats,
                    region_fallback=(region_filter if region_filter and region_filter.lower() != "all" else "us-east-1"),
                    account_id_fallback=account_id_filter or orig_acct,
                )
                if extra_rows:
                    filtered_rows.extend(extra_rows)
                    info_note = "Includes AWS SES synced aggregate event counts (configure S3/SNS logs for per-recipient message rows)."

    return filtered_rows, info_note


def _build_metric_fallback_event_rows(
    metric_rows: list[dict],
    categories: list[str],
    region_fallback: str = "us-east-1",
    account_id_fallback: str = "",
) -> list[dict]:
    allowed = {_normalize_ses_category(c) for c in (categories or SES_ALL_CATEGORIES)}
    out = []
    field_map = [
        ("sends", "Send", "", ""),
        ("deliveries", "Delivery", "", ""),
        ("bounces", "Bounce", "Permanent", "General"),
        ("bounces", "Permanent Bounce", "Permanent", "General"),
        ("transient_bounces", "Transient Bounce", "Transient", "General"),
        ("complaints", "Complaint", "", ""),
        ("rejects", "Reject", "", ""),
        ("opens", "Open", "", ""),
        ("clicks", "Click", "", ""),
    ]
    for m in metric_rows:
        ts = str(m.get("timestamp") or m.get("metric_date") or "")
        src = str(m.get("source") or "ses_api")
        reg = str(m.get("region") or region_fallback)
        acct_id = str(m.get("account_id") or account_id_fallback or "")
        lbl = str(m.get("account_label") or acct_id or "AWS SES")
        for fld, cat_name, bt, bst in field_map:
            if cat_name not in allowed:
                continue
            if cat_name == "Permanent Bounce" and "Bounce" in allowed:
                continue
            cnt = int(m.get(fld) or 0)
            if cnt <= 0:
                continue
            out.append({
                "timestamp": ts,
                "event_type": cat_name,
                "bounce_type": bt,
                "bounce_subtype": bst,
                "message_id": f"aws-{src}-{ts[:10]}-{cat_name.lower().replace(' ', '_')}",
                "source_arn": "",
                "sending_account_id": acct_id,
                "from_address": lbl,
                "recipient": f"(AWS SES Aggregate: {cnt} events)",
                "subject": f"AWS SES {cat_name} Summary ({cnt})",
                "smtp_response": "",
                "remote_mta_ip": "",
                "reporting_mta": src,
                "diagnostic_code": f"Synced from {src}: {cnt} {cat_name} event(s)",
                "user_agent": "",
                "link_url": "",
                "region": reg,
                "configuration_set": "",
            })
    return out


_SES_GEN_LOCK = threading.Lock()
_SES_INFLIGHT_SIGS: set[str] = set()


def _execute_single_account_report(
    acc_obj: dict,
    from_date: str,
    to_date: str,
    categories: list[str],
    dashboard_account_name: str,
    email_filter: str = "",
    message_id_filter: str = "",
    allow_duplicate: bool = False,
    report_scope: str = "events",
    sync_aws: bool = True,
    prefetched_aws_sync: Optional[dict] = None,
) -> dict:
    label = (acc_obj.get("label") or "SES Account").strip()
    region = _normalize_aws_region(acc_obj.get("region") or "us-east-1")
    scope = (report_scope or "events").strip().lower()
    if scope not in ("vdm_insights", "events", "send_stats", "suppression", "identities", "all_bundle"):
        scope = "events"

    aws_sync_res = prefetched_aws_sync
    if aws_sync_res is None and sync_aws and (acc_obj.get("access_key") or "").strip() and (acc_obj.get("secret_key") or "").strip():
        aws_sync_res = _fetch_aws_ses_account_features(
            acc_obj,
            from_date=from_date,
            to_date=to_date,
            sync_s3=bool((acc_obj.get("s3_bucket") or "").strip()),
        )
    if aws_sync_res and not acc_obj.get("ses_original_account"):
        resolved_alias = (aws_sync_res.get("account_alias") or aws_sync_res.get("account_id") or "").strip()
        if resolved_alias:
            acc_obj = {**acc_obj, "ses_original_account": resolved_alias}

    orig_acct = _resolve_ses_original_account_name(acc_obj)
    dash_acct = (dashboard_account_name or DEFAULT_ADMIN_USER.get("display_name") or "Super_Admin").strip()
    cat_list = categories if categories else list(SES_ALL_CATEGORIES)

    if scope == "vdm_insights":
        report_type_tag = "SES_Message_Insights"
    elif scope == "send_stats":
        report_type_tag = "SES_Send_Statistics"
    elif scope == "suppression":
        report_type_tag = "SES_Suppression_List"
    elif scope == "identities":
        report_type_tag = "SES_Identities_Quota"
    else:
        report_type_tag = "All_Events" if len(cat_list) == len(SES_ALL_CATEGORIES) else "_".join(
            _sanitize_file_token(c, "Ev") for c in cat_list[:3]
        )

    gen_date_str = _format_ses_report_date_token()
    if scope == "events":
        filename = _build_ses_category_filename(label, orig_acct, gen_date_str, cat_list)
    else:
        filename = _build_ses_report_filename(label, orig_acct, gen_date_str, "csv")

    dedup_sig = hashlib.sha256(
        f"{scope}|{orig_acct}|{region}|{from_date}|{to_date}|{'|'.join(sorted(cat_list))}|{email_filter}|{message_id_filter}".encode("utf-8")
    ).hexdigest()

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    existing = conn.execute(
        "SELECT * FROM ses_generated_reports WHERE dedup_signature = ? ORDER BY id DESC LIMIT 1",
        (dedup_sig,),
    ).fetchone()
    if existing and not allow_duplicate:
        # Update the existing row in-place with latest live data (never pile up duplicate rows)
        if existing["status"] == "In Progress":
            conn.close()
            return {
                "id": existing["id"],
                "ses_account_label": existing["ses_account_label"],
                "ses_original_account": existing["ses_original_account"],
                "dashboard_account_name": existing["dashboard_account_name"],
                "region": existing["region"],
                "from_date": existing["from_date"],
                "to_date": existing["to_date"],
                "report_type": existing["report_type"],
                "filename": existing["filename"],
                "record_count": existing["record_count"],
                "status": existing["status"],
                "error_message": existing["error_message"] or "Report generation already in progress.",
                "duplicate_prevented": True,
            }

    now_ts = datetime.now().strftime("%Y-%m-%d %I:%M:%S %p")
    if existing and not allow_duplicate:
        report_id = int(existing["id"])
        conn.execute(
            """
            UPDATE ses_generated_reports
            SET created_at = ?, ses_account_label = ?, ses_original_account = ?,
                dashboard_account_name = ?, region = ?, filename = ?, status = 'In Progress', error_message = ''
            WHERE id = ?
            """,
            (now_ts, label, orig_acct, dash_acct, region, filename, report_id),
        )
        conn.commit()
    else:
        sig_to_store = f"{dedup_sig}:{secrets.token_hex(4)}" if (allow_duplicate or existing) else dedup_sig
        cur = conn.execute(
            """
            INSERT INTO ses_generated_reports
            (created_at, dedup_signature, ses_account_label, ses_original_account, dashboard_account_name,
             region, from_date, to_date, report_type, categories_json, filename, csv_content, record_count, status, error_message)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, 'In Progress', '')
            """,
            (
                now_ts,
                sig_to_store,
                label,
                orig_acct,
                dash_acct,
                region,
                from_date,
                to_date,
                report_type_tag,
                json.dumps(cat_list),
                filename,
            ),
        )
        report_id = cur.lastrowid
        conn.commit()

    try:
        info_note = ""
        if scope == "vdm_insights":
            raw_acct_id = (aws_sync_res or {}).get("account_id") or ""
            vdm_filtered = _query_vdm_insights(
                start_date=from_date,
                end_date=to_date,
                categories=cat_list,
                email_filter=email_filter,
                message_id_filter=message_id_filter,
                region_filter=region,
                account_id_filter=raw_acct_id,
            )
            if not vdm_filtered and (aws_sync_res or {}).get("vdm_rows"):
                cand = list(aws_sync_res["vdm_rows"])
                if email_filter:
                    ef = email_filter.lower()
                    cand = [
                        r for r in cand
                        if ef in str(r.get("destination") or "").lower()
                        or ef in str(r.get("fromaddress") or "").lower()
                    ]
                if message_id_filter:
                    mf = message_id_filter.lower()
                    cand = [r for r in cand if mf in str(r.get("messageid") or "").lower()]
                vdm_filtered = _filter_vdm_insights_rows_by_categories(cand, cat_list)
            row_count = len(vdm_filtered)
            csv_body = _build_vdm_insights_csv(vdm_filtered)
        elif scope == "send_stats":
            raw_acct_id = (aws_sync_res or {}).get("account_id") or ""
            metric_rows = (aws_sync_res or {}).get("metrics_rows") or _query_ses_aws_metrics(
                start_date=from_date,
                end_date=to_date,
                region_filter=region,
                account_id_filter=raw_acct_id,
            )
            stats_csv_rows = [
                {
                    "date": r.get("metric_date") or str(r.get("timestamp") or "")[:10],
                    "timestamp": r.get("timestamp") or "",
                    "account_id": r.get("account_id") or raw_acct_id or orig_acct,
                    "account_label": r.get("account_label") or label,
                    "region": r.get("region") or region,
                    "source": r.get("source") or "ses_api",
                    "send": r.get("sends") or 0,
                    "delivery": r.get("deliveries") or 0,
                    "bounce": r.get("bounces") or 0,
                    "transient_bounce": r.get("transient_bounces") or 0,
                    "complaint": r.get("complaints") or 0,
                    "reject": r.get("rejects") or 0,
                    "open": r.get("opens") or 0,
                    "click": r.get("clicks") or 0,
                    "bounce_rate_pct": r.get("bounce_rate") or 0.0,
                    "complaint_rate_pct": r.get("complaint_rate") or 0.0,
                }
                for r in metric_rows
            ]
            row_count = len(stats_csv_rows)
            csv_body = _build_csv_from_columns(stats_csv_rows, SES_STATS_CSV_COLUMNS)
        elif scope == "suppression":
            supp_rows = (aws_sync_res or {}).get("suppression_rows")
            if supp_rows is None:
                ev_supp = _query_ses_events(
                    start_date=from_date,
                    end_date=to_date,
                    categories=["Bounce", "Complaint"],
                    email_filter=email_filter,
                    message_id_filter=message_id_filter,
                    region_filter=region,
                )
                supp_rows = [
                    {
                        "last_update_time": r.get("timestamp") or "",
                        "account_id": r.get("sending_account_id") or orig_acct,
                        "account_label": label,
                        "region": r.get("region") or region,
                        "email_address": r.get("recipient") or "",
                        "reason": "COMPLAINT" if r.get("event_type") == "Complaint" else "BOUNCE",
                        "message_id": r.get("message_id") or "",
                        "feedback_id": r.get("diagnostic_code") or "",
                    }
                    for r in ev_supp
                ]
            if email_filter:
                ef = email_filter.lower()
                supp_rows = [r for r in supp_rows if ef in (r.get("email_address") or "").lower()]
            row_count = len(supp_rows)
            csv_body = _build_csv_from_columns(supp_rows, SES_SUPPRESSION_CSV_COLUMNS)
        elif scope == "identities":
            id_rows = (aws_sync_res or {}).get("identities_rows") or []
            if not id_rows and aws_sync_res and aws_sync_res.get("quota"):
                q = aws_sync_res["quota"]
                id_rows = [{
                    "account_id": aws_sync_res.get("account_id") or orig_acct,
                    "account_label": label,
                    "region": region,
                    "identity": "(Account Quota Summary)",
                    "identity_type": "ACCOUNT",
                    "sending_enabled": str(q.get("sending_enabled")),
                    "verification_status": q.get("enforcement_status") or "",
                    "dkim_status": "",
                    "mail_from_domain": "",
                    "configuration_set": "",
                    "account_mode": q.get("account_mode") or "",
                    "max_24h_send": q.get("max_24h_send") or 0,
                    "sent_last_24h": q.get("sent_last_24h") or 0,
                    "max_send_rate": q.get("max_send_rate") or 0,
                }]
            row_count = len(id_rows)
            csv_body = _build_csv_from_columns(id_rows, SES_IDENTITIES_CSV_COLUMNS)
        else:
            acct_num = (aws_sync_res or {}).get("account_id") or ""
            m_rows = (aws_sync_res or {}).get("metrics_rows")
            filtered_rows, cat_note = _collect_ses_category_event_rows(
                start_date=from_date,
                end_date=to_date,
                categories=cat_list,
                email_filter=email_filter,
                message_id_filter=message_id_filter,
                region_filter=region,
                account_id_filter=acct_num,
                orig_acct=orig_acct,
                m_rows=m_rows,
            )
            if cat_note:
                info_note = cat_note
            row_count = len(filtered_rows)
            csv_body = _build_exact_ses_csv(filtered_rows)

        if aws_sync_res and aws_sync_res.get("error") and not info_note:
            info_note = str(aws_sync_res["error"])[:220]
        elif aws_sync_res and aws_sync_res.get("warnings") and not info_note:
            info_note = " | ".join(aws_sync_res["warnings"][:2])[:220]

        conn.execute(
            """
            UPDATE ses_generated_reports
            SET csv_content = ?, record_count = ?, status = 'Success', error_message = ?
            WHERE id = ?
            """,
            (csv_body, row_count, info_note, report_id),
        )
        conn.commit()
        conn.close()
        return {
            "id": report_id,
            "ses_account_label": label,
            "ses_original_account": orig_acct,
            "dashboard_account_name": dash_acct,
            "region": region,
            "from_date": from_date,
            "to_date": to_date,
            "report_type": report_type_tag,
            "filename": filename,
            "record_count": row_count,
            "status": "Success",
            "error_message": info_note,
            "duplicate_prevented": False,
        }
    except Exception as exc:
        err_str = str(exc)[:220]
        conn.execute(
            """
            UPDATE ses_generated_reports
            SET status = 'Failed', error_message = ?
            WHERE id = ?
            """,
            (err_str, report_id),
        )
        conn.commit()
        conn.close()
        return {
            "id": report_id,
            "ses_account_label": label,
            "ses_original_account": orig_acct,
            "dashboard_account_name": dash_acct,
            "region": region,
            "from_date": from_date,
            "to_date": to_date,
            "report_type": report_type_tag,
            "filename": filename,
            "record_count": 0,
            "status": "Failed",
            "error_message": err_str,
            "duplicate_prevented": False,
        }


def _fetch_generated_reports_and_schedules(limit: int = 100) -> Tuple[list[dict], list[dict]]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rep_rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, created_at, ses_account_label, ses_original_account, dashboard_account_name,
                   region, from_date, to_date, report_type, categories_json, filename,
                   record_count, status, error_message
            FROM ses_generated_reports
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    ]
    sched_rows = [
        dict(s)
        for s in conn.execute("SELECT * FROM ses_report_schedules ORDER BY id DESC LIMIT 50").fetchall()
    ]
    conn.close()
    return rep_rows, sched_rows


@app.post("/api/ses-reports/sync-aws")
async def ses_reports_sync_aws(request: Request):
    try:
        data = await request.json()
        accounts = data.get("accounts") if isinstance(data.get("accounts"), list) else []
        if not accounts:
            accounts = [{
                "label": data.get("ses_account_label") or "SES Account",
                "ses_original_account": data.get("ses_original_account") or "",
                "access_key": data.get("aws_access_key") or "",
                "secret_key": data.get("aws_secret_key") or "",
                "region": data.get("aws_region") or data.get("region") or "us-east-1",
                "s3_bucket": data.get("s3_bucket") or "",
                "s3_prefix": data.get("s3_prefix") or "",
            }]

        tz_offset_minutes = _clamp_tz_offset_minutes(data.get("tz_offset_minutes", 0))
        local_today = (datetime.now(timezone.utc) - timedelta(minutes=tz_offset_minutes)).strftime("%Y-%m-%d")
        from_date = (data.get("from_date") or data.get("start_date") or local_today).strip()[:10]
        to_date = (data.get("to_date") or data.get("end_date") or from_date).strip()[:10]
        sync_s3 = bool(data.get("sync_s3", False))
        include_vdm_export = bool(data.get("include_vdm_export", True))
        include_suppression = bool(data.get("include_suppression", False))
        include_identities = bool(data.get("include_identities", False))

        valid_accs = [acc for acc in accounts if isinstance(acc, dict)]
        results_list = await asyncio.gather(
            *[
                asyncio.to_thread(
                    _fetch_aws_ses_account_features,
                    acc,
                    from_date,
                    to_date,
                    sync_s3,
                    include_vdm_export,
                    include_suppression,
                    include_identities,
                    tz_offset_minutes=tz_offset_minutes,
                    include_dimensions=True,
                )
                for acc in valid_accs
            ]
        )
        synced = [
            {
                "ok": res.get("ok"),
                "label": res.get("label"),
                "account_id": res.get("account_id"),
                "region": res.get("region"),
                "quota": res.get("quota") or {},
                "totals": res.get("totals") or {},
                "suppression_count": res.get("suppression_count", 0),
                "identities_count": res.get("identities_count", 0),
                "identities": res.get("identities_rows") or [],
                "config_sets": res.get("config_sets") or [],
                "metrics_points": res.get("metrics_points", 0),
                "vdm_count": res.get("vdm_count", 0),
                "s3_ingested": res.get("s3_ingested", 0),
                "warnings": res.get("warnings") or [],
                "error": res.get("error") or "",
            }
            for res in results_list
        ]

        return {"ok": True, "accounts": synced}
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"AWS SES sync failed: {exc}"}, status_code=500)


@app.post("/api/ses-reports/ingest")
async def ses_reports_ingest(request: Request):
    try:
        payload = await request.json()
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Invalid JSON: {exc}"}, status_code=400)

    records = []
    vdm_csv_rows = []
    if isinstance(payload, dict):
        if isinstance(payload.get("records"), list):
            records = payload["records"]
        elif isinstance(payload.get("raw_json"), str) and payload["raw_json"].strip():
            raw_txt = payload["raw_json"].strip()
            first_line = raw_txt.splitlines()[0].lower() if raw_txt.splitlines() else ""
            if "messageid" in first_line and "sendtimestamp" in first_line and not raw_txt.lstrip().startswith(("{", "[")):
                for row in csv.DictReader(io.StringIO(raw_txt)):
                    if isinstance(row, dict):
                        vdm_csv_rows.append(row)
            else:
                try:
                    parsed = json.loads(raw_txt)
                    records = parsed if isinstance(parsed, list) else [parsed]
                except Exception:
                    for ln in raw_txt.splitlines():
                        ln = ln.strip()
                        if ln:
                            try:
                                records.append(json.loads(ln))
                            except Exception:
                                pass
        elif "mail" in payload or "Message" in payload or "Records" in payload:
            records = [payload]
    elif isinstance(payload, list):
        records = payload

    if vdm_csv_rows:
        inserted, updated = _save_vdm_insights_rows_to_db(vdm_csv_rows)
        return {
            "ok": True,
            "inserted": inserted,
            "duplicates_skipped": updated,
            "format": "vdm_insights_csv",
        }

    if not records:
        return JSONResponse({"ok": False, "error": "Provide a non-empty JSON/SNS payload or 21-column AWS SES Message Insights CSV."}, status_code=400)

    inserted, duplicates_skipped = _ingest_ses_records_to_db(records)
    return {
        "ok": True,
        "inserted": inserted,
        "duplicates_skipped": duplicates_skipped,
    }


def _collect_account_filters(accounts: list[dict]) -> Tuple[list[str], list[str]]:
    acct_ids: list[str] = []
    acct_labels: list[str] = []
    for a in (accounts or []):
        if not isinstance(a, dict):
            continue
        lbl = str(a.get("label") or "").strip()
        orig = str(a.get("ses_original_account") or a.get("account_id") or "").strip()
        ak = str(a.get("access_key") or "").strip()
        sk = str(a.get("secret_key") or "").strip()
        reg = _normalize_aws_region(a.get("region") or "us-east-1")
        if lbl and lbl not in acct_labels:
            acct_labels.append(lbl)
        if orig and orig not in acct_ids:
            acct_ids.append(orig)
        if ak and sk:
            try:
                resolved = _resolve_sts_account_id_cached(ak, sk, reg)
                if resolved and resolved not in acct_ids:
                    acct_ids.append(resolved)
            except Exception:
                pass
        if lbl and lbl not in acct_ids:
            acct_ids.append(lbl)
    return acct_ids, acct_labels


def _aggregate_ses_period_metrics(
    start_date: str,
    end_date: str,
    email_filter: str = "",
    message_id_filter: str = "",
    region_filter: str = "all",
    acct_ids: Optional[list[str]] = None,
    acct_labels: Optional[list[str]] = None,
    tz_offset_minutes: int = 0,
) -> dict:
    has_msg_filter = bool(email_filter or message_id_filter)
    summary_rows = _query_ses_events(
        start_date=start_date,
        end_date=end_date,
        categories=SES_ALL_CATEGORIES,
        email_filter=email_filter,
        message_id_filter=message_id_filter,
        region_filter=region_filter,
        account_ids=acct_ids,
    )
    ev_sent = sum(1 for r in summary_rows if r.get("event_type") == "Send")
    ev_delivered = sum(1 for r in summary_rows if r.get("event_type") == "Delivery")
    ev_trans = sum(1 for r in summary_rows if r.get("event_type") == "Transient Bounce")
    ev_perm = sum(1 for r in summary_rows if r.get("event_type") in ("Bounce", "Permanent Bounce"))
    ev_bounced = ev_trans + ev_perm
    ev_complaints = sum(1 for r in summary_rows if r.get("event_type") == "Complaint")
    ev_rejected = sum(1 for r in summary_rows if r.get("event_type") == "Reject")
    ev_opens = sum(1 for r in summary_rows if r.get("event_type") == "Open")
    ev_clicks = sum(1 for r in summary_rows if r.get("event_type") == "Click")

    tz_off = _clamp_tz_offset_minutes(tz_offset_minutes)
    vdm_summary_rows: list[dict] = []
    vdm_sent = vdm_delivered = vdm_trans = vdm_bounced = vdm_perm = vdm_complaints = vdm_opens = vdm_clicks = vdm_rejected = 0

    agg_start_ts = f"{start_date[:10]}T00:00:00Z" if start_date else ""
    agg_end_ts = f"{(end_date or start_date)[:10]}T23:59:59Z" if start_date else ""

    aws_metrics = _query_ses_aws_metrics(
        start_date=start_date,
        end_date=end_date,
        region_filter=region_filter,
        account_ids=acct_ids,
        account_labels=acct_labels,
        start_ts=agg_start_ts,
        end_ts=agg_end_ts,
    )

    by_acc_src_check = sum(int(x.get("sends") or 0) for x in aws_metrics)
    if has_msg_filter or by_acc_src_check == 0:
        vdm_summary_rows = _query_vdm_insights(
            start_date=start_date,
            end_date=end_date,
            categories=SES_ALL_CATEGORIES,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
            account_ids=acct_ids,
            account_labels=acct_labels,
        )
        vdm_sent = len(vdm_summary_rows)
        vdm_delivered = sum(
            1 for r in vdm_summary_rows
            if str(r.get("delivered") or "").lower() == "true" or str(r.get("last_delivery_event") or "").upper() == "DELIVERY"
        )
        vdm_trans = sum(
            1 for r in vdm_summary_rows
            if "TRANSIENT" in str(r.get("last_delivery_event") or "").upper()
            or "TRANSIENT" in str(r.get("bounce_sub_type") or "").upper()
        )
        vdm_bounced = sum(
            1 for r in vdm_summary_rows
            if str(r.get("bounced") or "").lower() == "true" or "BOUNCE" in str(r.get("last_delivery_event") or "").upper()
        )
        vdm_perm = max(0, vdm_bounced - vdm_trans)
        vdm_complaints = sum(
            1 for r in vdm_summary_rows
            if str(r.get("complained") or "").lower() == "true" or str(r.get("last_delivery_event") or "").upper() == "COMPLAINT"
        )
        vdm_opens = sum(
            1 for r in vdm_summary_rows
            if str(r.get("opened") or "").lower() == "true" or str(r.get("last_engagement_event") or "").upper() == "OPEN"
        )
        vdm_clicks = sum(
            1 for r in vdm_summary_rows
            if str(r.get("clicked") or "").lower() == "true" or str(r.get("last_engagement_event") or "").upper() == "CLICK"
        )
        vdm_rejected = sum(1 for r in vdm_summary_rows if str(r.get("last_delivery_event") or "").upper() == "REJECT")
    by_acc_src: dict[tuple[str, str, str], list[dict]] = {}
    for m in aws_metrics:
        by_acc_src.setdefault((m["account_id"], m["region"], m["source"]), []).append(m)

    seen_ar: dict[tuple[str, str], str] = {}
    rank = {"sesv2_vdm": 3, "cloudwatch": 2, "sesv1_stats": 1}
    for acct_id, reg_v, src in by_acc_src:
        cur_p = seen_ar.get((acct_id, reg_v))
        if cur_p is None or rank.get(src, 0) > rank.get(cur_p, 0):
            has_nz = any(
                (x["sends"] + x["deliveries"] + x["bounces"] + x["transient_bounces"] + x["complaints"] + x["rejects"] + x["opens"] + x["clicks"]) > 0
                for x in by_acc_src[(acct_id, reg_v, src)]
            )
            if cur_p is None or has_nz:
                seen_ar[(acct_id, reg_v)] = src

    m_sent = m_delivered = m_perm = m_trans = m_complaints = m_rejected = m_opens = m_clicks = 0
    m_dopen = m_dclick = m_dcomp = 0
    by_date_m: dict[str, dict] = {}
    by_account: dict[tuple[str, str], dict] = {}
    for (acct_id, reg_v), src in seen_ar.items():
        for x in by_acc_src.get((acct_id, reg_v, src), []):
            s_v = int(x.get("sends") or 0)
            d_v = int(x.get("deliveries") or 0)
            pb_v = int(x.get("bounces") or 0)
            tb_v = int(x.get("transient_bounces") or 0)
            c_v = int(x.get("complaints") or 0)
            rj_v = int(x.get("rejects") or 0)
            o_v = int(x.get("opens") or 0)
            cl_v = int(x.get("clicks") or 0)
            dop_v = int(x.get("delivery_opens") or 0)
            dcl_v = int(x.get("delivery_clicks") or 0)
            dco_v = int(x.get("delivery_complaints") or 0)
            m_sent += s_v
            m_delivered += d_v
            m_perm += pb_v
            m_trans += tb_v
            m_complaints += c_v
            m_rejected += rj_v
            m_opens += o_v
            m_clicks += cl_v
            m_dopen += dop_v
            m_dclick += dcl_v
            m_dcomp += dco_v

            m_date = str(x.get("metric_date") or x.get("timestamp") or "")[:10]
            if m_date and not has_msg_filter:
                dbkt = by_date_m.setdefault(m_date, {
                    "sent": 0, "delivered": 0, "permanent_bounces": 0, "transient_bounces": 0,
                    "complaints": 0, "rejected": 0, "opens": 0, "clicks": 0,
                    "delivery_opens": 0, "delivery_clicks": 0, "delivery_complaints": 0,
                })
                dbkt["sent"] += s_v
                dbkt["delivered"] += d_v
                dbkt["permanent_bounces"] += pb_v
                dbkt["transient_bounces"] += tb_v
                dbkt["complaints"] += c_v
                dbkt["rejected"] += rj_v
                dbkt["opens"] += o_v
                dbkt["clicks"] += cl_v
                dbkt["delivery_opens"] += dop_v
                dbkt["delivery_clicks"] += dcl_v
                dbkt["delivery_complaints"] += dco_v

            abkt = by_account.setdefault((acct_id, reg_v), {
                "account_id": acct_id,
                "account_label": str(x.get("account_label") or acct_id or "AWS SES"),
                "region": reg_v,
                "source": src,
                "sent": 0, "delivered": 0, "permanent_bounces": 0, "transient_bounces": 0,
                "complaints": 0, "rejected": 0, "opens": 0, "clicks": 0,
                "delivery_opens": 0, "delivery_clicks": 0, "delivery_complaints": 0,
            })
            if not abkt["account_label"] and x.get("account_label"):
                abkt["account_label"] = str(x.get("account_label"))
            abkt["sent"] += s_v
            abkt["delivered"] += d_v
            abkt["permanent_bounces"] += pb_v
            abkt["transient_bounces"] += tb_v
            abkt["complaints"] += c_v
            abkt["rejected"] += rj_v
            abkt["opens"] += o_v
            abkt["clicks"] += cl_v
            abkt["delivery_opens"] += dop_v
            abkt["delivery_clicks"] += dcl_v
            abkt["delivery_complaints"] += dco_v

    if not has_msg_filter and m_sent > 0:
        # AWS account metrics exist for this window: report exactly those numbers, the same
        # source the SES console (VDM dashboard) uses. Mixing in locally ingested events or
        # message-insight samples via max() inflated counts beyond what SES shows.
        sent_cnt, delivered_cnt, perm_cnt, trans_cnt = m_sent, m_delivered, m_perm, m_trans
        complaints_cnt, rejected_cnt, opens_cnt, clicks_cnt = m_complaints, m_rejected, m_opens, m_clicks
    else:
        sent_cnt = max(ev_sent, vdm_sent) if has_msg_filter else max(ev_sent, vdm_sent, m_sent)
        delivered_cnt = max(ev_delivered, vdm_delivered) if has_msg_filter else max(ev_delivered, vdm_delivered, m_delivered)
        perm_cnt = max(ev_perm, vdm_perm) if has_msg_filter else max(ev_perm, vdm_perm, m_perm)
        trans_cnt = max(ev_trans, vdm_trans) if has_msg_filter else max(ev_trans, vdm_trans, m_trans)
        complaints_cnt = max(ev_complaints, vdm_complaints) if has_msg_filter else max(ev_complaints, vdm_complaints, m_complaints)
        rejected_cnt = max(ev_rejected, vdm_rejected) if has_msg_filter else max(ev_rejected, vdm_rejected, m_rejected)
        opens_cnt = max(ev_opens, vdm_opens) if has_msg_filter else max(ev_opens, vdm_opens, m_opens)
        clicks_cnt = max(ev_clicks, vdm_clicks) if has_msg_filter else max(ev_clicks, vdm_clicks, m_clicks)
        m_dopen = m_dclick = m_dcomp = 0
    bounced_cnt = perm_cnt + trans_cnt

    # Fill daily buckets with VDM/event row counts if no metric rows existed
    for r in (vdm_summary_rows if m_sent == 0 else []):
        ed = _utc_ts_to_local_date(r.get("sendtimestamp") or r.get("event_date"), tz_off)
        if not ed:
            continue
        dbkt = by_date_m.setdefault(ed, {
            "sent": 0, "delivered": 0, "permanent_bounces": 0, "transient_bounces": 0,
            "complaints": 0, "rejected": 0, "opens": 0, "clicks": 0,
        })
        if m_sent == 0:
            dbkt["sent"] += 1
            if str(r.get("delivered") or "").lower() == "true" or str(r.get("last_delivery_event") or "").upper() == "DELIVERY":
                dbkt["delivered"] += 1
            if str(r.get("complained") or "").lower() == "true" or str(r.get("last_delivery_event") or "").upper() == "COMPLAINT":
                dbkt["complaints"] += 1
            if "TRANSIENT" in str(r.get("last_delivery_event") or "").upper() or "TRANSIENT" in str(r.get("bounce_sub_type") or "").upper():
                dbkt["transient_bounces"] += 1
            elif str(r.get("bounced") or "").lower() == "true" or "BOUNCE" in str(r.get("last_delivery_event") or "").upper():
                dbkt["permanent_bounces"] += 1
            if str(r.get("opened") or "").lower() == "true" or str(r.get("last_engagement_event") or "").upper() == "OPEN":
                dbkt["opens"] += 1
            if str(r.get("clicked") or "").lower() == "true" or str(r.get("last_engagement_event") or "").upper() == "CLICK":
                dbkt["clicks"] += 1

    return {
        "sent": sent_cnt,
        "delivered": delivered_cnt,
        "permanent_bounces": perm_cnt,
        "transient_bounces": trans_cnt,
        "bounced": bounced_cnt,
        "complaints": complaints_cnt,
        "rejected": rejected_cnt,
        "opens": opens_cnt,
        "clicks": clicks_cnt,
        "delivery_opens": m_dopen,
        "delivery_clicks": m_dclick,
        "delivery_complaints": m_dcomp,
        "vdm_summary_rows": vdm_summary_rows,
        "summary_rows": summary_rows,
        "aws_metric_points": len(aws_metrics),
        "sources": sorted({s for (_, _), s in seen_ar.items()}),
        "by_date": by_date_m,
        "by_account": list(by_account.values()),
    }


def _safe_rate_pct(num: int, den: int) -> Optional[float]:
    if not den or den <= 0:
        return None
    return round((float(num) / float(den)) * 100.0, 2)


def _safe_vol_diff_pct(cur_v: int, prev_v: int) -> Optional[float]:
    if not prev_v or prev_v <= 0:
        return None
    return round(((float(cur_v) - float(prev_v)) / float(prev_v)) * 100.0, 2)


def _build_dim_breakdown_rows(
    dim_type: str,
    start_date: str,
    end_date: str,
    region_filter: str,
    acct_ids: list[str],
    acct_labels: list[str],
    vdm_summary_rows: list[dict],
) -> list[dict]:
    dim_db_rows = _query_ses_vdm_dimensions(
        start_date=start_date,
        end_date=end_date,
        region_filter=region_filter,
        dim_type=dim_type,
        account_ids=acct_ids,
        account_labels=acct_labels,
    )
    agg_db: dict[str, dict] = {}
    for r in dim_db_rows:
        k = str(r.get("dim_value") or "").strip() or "Other"
        b = agg_db.setdefault(k, {
            "name": k, "sent": 0, "delivered": 0, "complaints": 0,
            "transient_bounces": 0, "permanent_bounces": 0, "opens": 0, "clicks": 0,
        })
        b["sent"] += int(r.get("sends") or 0)
        b["delivered"] += int(r.get("deliveries") or 0)
        b["complaints"] += int(r.get("complaints") or 0)
        b["transient_bounces"] += int(r.get("transient_bounces") or 0)
        b["permanent_bounces"] += int(r.get("permanent_bounces") or 0)
        b["opens"] += int(r.get("opens") or 0)
        b["clicks"] += int(r.get("clicks") or 0)

    agg_ins: dict[str, dict] = {}
    for r in vdm_summary_rows:
        if dim_type == "ISP":
            k = str(r.get("isp") or "").strip() or "Unknown"
        elif dim_type == "EMAIL_IDENTITY":
            from_v = str(r.get("fromaddress") or "").strip()
            k = from_v.split("@")[-1] if "@" in from_v else (from_v or "Unknown")
        elif dim_type == "CONFIGURATION_SET":
            k = str(r.get("configuration_set") or "").strip() or "(Default)"
        else:
            continue
        b = agg_ins.setdefault(k, {
            "name": k, "sent": 0, "delivered": 0, "complaints": 0,
            "transient_bounces": 0, "permanent_bounces": 0, "opens": 0, "clicks": 0,
        })
        b["sent"] += 1
        if str(r.get("delivered") or "").lower() == "true" or str(r.get("last_delivery_event") or "").upper() == "DELIVERY":
            b["delivered"] += 1
        if str(r.get("complained") or "").lower() == "true" or str(r.get("last_delivery_event") or "").upper() == "COMPLAINT":
            b["complaints"] += 1
        if "TRANSIENT" in str(r.get("last_delivery_event") or "").upper() or "TRANSIENT" in str(r.get("bounce_sub_type") or "").upper():
            b["transient_bounces"] += 1
        elif str(r.get("bounced") or "").lower() == "true" or "BOUNCE" in str(r.get("last_delivery_event") or "").upper():
            b["permanent_bounces"] += 1
        if str(r.get("opened") or "").lower() == "true" or str(r.get("last_engagement_event") or "").upper() == "OPEN":
            b["opens"] += 1
        if str(r.get("clicked") or "").lower() == "true" or str(r.get("last_engagement_event") or "").upper() == "CLICK":
            b["clicks"] += 1

    merged = []
    for k in sorted(set(list(agg_db.keys()) + list(agg_ins.keys()))):
        a = agg_db.get(k, {})
        b = agg_ins.get(k, {})
        sent_v = max(int(a.get("sent") or 0), int(b.get("sent") or 0))
        deliv_v = max(int(a.get("delivered") or 0), int(b.get("delivered") or 0))
        comp_v = max(int(a.get("complaints") or 0), int(b.get("complaints") or 0))
        tb_v = max(int(a.get("transient_bounces") or 0), int(b.get("transient_bounces") or 0))
        pb_v = max(int(a.get("permanent_bounces") or 0), int(b.get("permanent_bounces") or 0))
        open_v = max(int(a.get("opens") or 0), int(b.get("opens") or 0))
        click_v = max(int(a.get("clicks") or 0), int(b.get("clicks") or 0))
        merged.append({
            "name": k,
            "sent": sent_v,
            "delivered": deliv_v,
            "delivery_rate": _safe_rate_pct(deliv_v, sent_v),
            "complaints": comp_v,
            "complaint_rate": _safe_rate_pct(comp_v, deliv_v),
            "transient_bounces": tb_v,
            "transient_bounce_rate": _safe_rate_pct(tb_v, sent_v),
            "permanent_bounces": pb_v,
            "permanent_bounce_rate": _safe_rate_pct(pb_v, sent_v),
            "opens": open_v,
            "open_rate": _safe_rate_pct(open_v, deliv_v),
            "clicks": click_v,
            "click_rate": _safe_rate_pct(click_v, deliv_v),
        })
    merged.sort(key=lambda x: (-x["sent"], x["name"].lower()))
    return merged[:250]


@app.post("/api/ses-reports/query")
async def ses_reports_query(request: Request):
    try:
        try:
            data = await request.json()
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}

        start_date = (data.get("start_date") or "").strip()[:10]
        end_date = (data.get("end_date") or start_date).strip()[:10]
        categories = data.get("categories") if isinstance(data.get("categories"), list) else SES_ALL_CATEGORIES
        email_filter = (data.get("email") or "").strip()
        message_id_filter = (data.get("message_id") or "").strip()
        region_filter = (data.get("region") or "all").strip()
        sync_metrics = bool(data.get("sync_metrics"))
        tz_offset_minutes = _clamp_tz_offset_minutes(data.get("tz_offset_minutes", 0))

        accounts = data.get("accounts") if isinstance(data.get("accounts"), list) else []
        if not accounts and (data.get("aws_access_key") or "").strip() and (data.get("aws_secret_key") or "").strip():
            accounts = [{
                "label": data.get("ses_account_label") or "SES Account",
                "access_key": data.get("aws_access_key") or "",
                "secret_key": data.get("aws_secret_key") or "",
                "region": data.get("aws_region") or region_filter or "us-east-1",
            }]

        sync_warnings: list[str] = []
        valid_live_accs = [
            a for a in accounts
            if isinstance(a, dict) and (a.get("access_key") or "").strip() and (a.get("secret_key") or "").strip()
        ]
        if sync_metrics and valid_live_accs and start_date:
            sync_messages = bool(data.get("sync_messages", False))
            dim_scope = (data.get("dim_scope") or "all").strip().lower()
            sync_tasks = [
                asyncio.to_thread(
                    _fetch_aws_ses_account_features,
                    acc,
                    start_date,
                    end_date or start_date,
                    False,
                    sync_messages,
                    False,
                    False,
                    tz_offset_minutes=tz_offset_minutes,
                    include_dimensions=(dim_scope not in ("none", "accounts", "messages")),
                    dim_scope=dim_scope,
                )
                for acc in valid_live_accs[:10]
            ]
            sync_results = await asyncio.gather(*sync_tasks, return_exceptions=True)
            for sr in sync_results:
                if isinstance(sr, dict):
                    if sr.get("error"):
                        sync_warnings.append(f"{sr.get('label', 'SES')}: {sr['error']}")
                    elif sr.get("warnings"):
                        sync_warnings.extend(sr["warnings"][:2])

        acct_ids, acct_labels = await asyncio.to_thread(_collect_account_filters, accounts)

        rows = _query_ses_events(
            start_date=start_date,
            end_date=end_date,
            categories=categories,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
            account_ids=acct_ids,
        )
        vdm_rows = _query_vdm_insights(
            start_date=start_date,
            end_date=end_date,
            categories=categories,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
            account_ids=acct_ids,
            account_labels=acct_labels,
            limit=None if (email_filter or message_id_filter) else 200,
        )

        cur_agg = _aggregate_ses_period_metrics(
            start_date=start_date,
            end_date=end_date,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
            acct_ids=acct_ids,
            acct_labels=acct_labels,
            tz_offset_minutes=tz_offset_minutes,
        )

        prev_start = ""
        prev_end = ""
        span_days = 1
        local_today_d = (datetime.now(timezone.utc) - timedelta(minutes=tz_offset_minutes)).date()
        try:
            sd_obj = datetime.strptime(start_date, "%Y-%m-%d").date() if start_date else local_today_d
            ed_obj = datetime.strptime(end_date, "%Y-%m-%d").date() if end_date else sd_obj
            if ed_obj < sd_obj:
                ed_obj = sd_obj
            span_days = max(1, (ed_obj - sd_obj).days + 1)
            prev_ed_obj = sd_obj - timedelta(days=1)
            prev_sd_obj = prev_ed_obj - timedelta(days=span_days - 1)
            prev_start = prev_sd_obj.strftime("%Y-%m-%d")
            prev_end = prev_ed_obj.strftime("%Y-%m-%d")
        except Exception:
            sd_obj = ed_obj = local_today_d

        prev_agg = _aggregate_ses_period_metrics(
            start_date=prev_start,
            end_date=prev_end,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
            acct_ids=acct_ids,
            acct_labels=acct_labels,
            tz_offset_minutes=tz_offset_minutes,
        ) if prev_start else {"sent": 0, "delivered": 0, "permanent_bounces": 0, "transient_bounces": 0, "bounced": 0, "complaints": 0, "opens": 0, "clicks": 0}

        # Chronological UTC daily timeseries across selected range
        by_date = cur_agg["by_date"]
        if start_date and end_date and span_days <= 93:
            date_keys = [(sd_obj + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(span_days)]
        else:
            date_keys = sorted(by_date.keys())
        timeseries = []
        for dk in date_keys:
            b = by_date.get(dk) or {}
            s_v = int(b.get("sent") or 0)
            d_v = int(b.get("delivered") or 0)
            c_v = int(b.get("complaints") or 0)
            tb_v = int(b.get("transient_bounces") or 0)
            pb_v = int(b.get("permanent_bounces") or 0)
            o_v = int(b.get("opens") or 0)
            cl_v = int(b.get("clicks") or 0)
            c_den = int(b.get("delivery_complaints") or 0) or d_v
            o_den = int(b.get("delivery_opens") or 0) or d_v
            cl_den = int(b.get("delivery_clicks") or 0) or d_v
            try:
                lbl_dt = datetime.strptime(dk, "%Y-%m-%d").strftime("%b %d").replace(" 0", " ")
            except Exception:
                lbl_dt = dk
            timeseries.append({
                "date": dk,
                "label": lbl_dt,
                "sent": s_v,
                "delivered": d_v,
                "complaints": c_v,
                "transient_bounces": tb_v,
                "permanent_bounces": pb_v,
                "opens": o_v,
                "clicks": cl_v,
                "delivered_rate": _safe_rate_pct(d_v, s_v) or 0.0,
                "complaint_rate": _safe_rate_pct(c_v, c_den) or 0.0,
                "transient_bounce_rate": _safe_rate_pct(tb_v, s_v) or 0.0,
                "permanent_bounce_rate": _safe_rate_pct(pb_v, s_v) or 0.0,
                "open_rate": _safe_rate_pct(o_v, o_den) or 0.0,
                "click_rate": _safe_rate_pct(cl_v, cl_den) or 0.0,
            })

        sent_cnt = cur_agg["sent"]
        delivered_cnt = cur_agg["delivered"]
        perm_cnt = cur_agg["permanent_bounces"]
        trans_cnt = cur_agg["transient_bounces"]
        bounced_cnt = cur_agg["bounced"]
        complaints_cnt = cur_agg["complaints"]
        rejected_cnt = cur_agg["rejected"]
        opens_cnt = cur_agg["opens"]
        clicks_cnt = cur_agg["clicks"]

        prev_sent = int(prev_agg.get("sent") or 0)
        prev_deliv = int(prev_agg.get("delivered") or 0)
        prev_comp = int(prev_agg.get("complaints") or 0)
        prev_trans = int(prev_agg.get("transient_bounces") or 0)
        prev_perm = int(prev_agg.get("permanent_bounces") or 0)
        prev_opens = int(prev_agg.get("opens") or 0)
        prev_clicks = int(prev_agg.get("clicks") or 0)

        # SES console denominators: complaints / DELIVERY_COMPLAINT, opens / DELIVERY_OPEN,
        # clicks / DELIVERY_CLICK (fall back to deliveries when VDM did not return them).
        comp_den = int(cur_agg.get("delivery_complaints") or 0) or delivered_cnt
        open_den = int(cur_agg.get("delivery_opens") or 0) or delivered_cnt
        click_den = int(cur_agg.get("delivery_clicks") or 0) or delivered_cnt
        prev_comp_den = int(prev_agg.get("delivery_complaints") or 0) or prev_deliv
        prev_open_den = int(prev_agg.get("delivery_opens") or 0) or prev_deliv
        prev_click_den = int(prev_agg.get("delivery_clicks") or 0) or prev_deliv

        def _rate_diff_pts(cur_num: int, cur_den: int, pre_num: int, pre_den: int) -> Optional[float]:
            cr = _safe_rate_pct(cur_num, cur_den)
            pr = _safe_rate_pct(pre_num, pre_den)
            if cr is None or pr is None or pre_den <= 0:
                return None
            return round(cr - pr, 2)

        account_stats = [
            {"key": "sent", "metric": "Sent", "volume": sent_cnt, "rate_pct": None, "diff_pct": _safe_vol_diff_pct(sent_cnt, prev_sent)},
            {"key": "delivered", "metric": "Delivered", "volume": delivered_cnt, "rate_pct": _safe_rate_pct(delivered_cnt, sent_cnt), "diff_pct": _rate_diff_pts(delivered_cnt, sent_cnt, prev_deliv, prev_sent)},
            {"key": "complaints", "metric": "Complaints", "volume": complaints_cnt, "rate_pct": _safe_rate_pct(complaints_cnt, comp_den), "diff_pct": _rate_diff_pts(complaints_cnt, comp_den, prev_comp, prev_comp_den)},
            {"key": "transient_bounces", "metric": "Transient bounces", "volume": trans_cnt, "rate_pct": _safe_rate_pct(trans_cnt, sent_cnt), "diff_pct": _rate_diff_pts(trans_cnt, sent_cnt, prev_trans, prev_sent)},
            {"key": "permanent_bounces", "metric": "Permanent bounces", "volume": perm_cnt, "rate_pct": _safe_rate_pct(perm_cnt, sent_cnt), "diff_pct": _rate_diff_pts(perm_cnt, sent_cnt, prev_perm, prev_sent)},
            {"key": "opens", "metric": "Opens", "volume": opens_cnt, "rate_pct": _safe_rate_pct(opens_cnt, open_den) if opens_cnt > 0 else None, "diff_pct": _rate_diff_pts(opens_cnt, open_den, prev_opens, prev_open_den) if opens_cnt > 0 and prev_opens > 0 else None},
            {"key": "clicks", "metric": "Clicks", "volume": clicks_cnt, "rate_pct": _safe_rate_pct(clicks_cnt, click_den) if clicks_cnt > 0 else None, "diff_pct": _rate_diff_pts(clicks_cnt, click_den, prev_clicks, prev_click_den) if clicks_cnt > 0 and prev_clicks > 0 else None},
        ]

        kpis = {
            "total_send_volume": {
                "volume": sent_cnt,
                "prev_volume": prev_sent,
                "diff_pct": _safe_vol_diff_pct(sent_cnt, prev_sent),
            },
            "open_rate": {
                "rate_pct": _safe_rate_pct(opens_cnt, open_den) if opens_cnt > 0 else None,
                "volume": opens_cnt,
                "delivered": open_den,
                "has_data": opens_cnt > 0,
                "diff_pct": _rate_diff_pts(opens_cnt, open_den, prev_opens, prev_open_den) if opens_cnt > 0 and prev_opens > 0 else None,
            },
            "click_rate": {
                "rate_pct": _safe_rate_pct(clicks_cnt, click_den) if clicks_cnt > 0 else None,
                "volume": clicks_cnt,
                "delivered": click_den,
                "has_data": clicks_cnt > 0,
                "diff_pct": _rate_diff_pts(clicks_cnt, click_den, prev_clicks, prev_click_den) if clicks_cnt > 0 and prev_clicks > 0 else None,
            },
        }

        acc_dim_rows = []
        for a in cur_agg["by_account"]:
            s_v = int(a.get("sent") or 0)
            d_v = int(a.get("delivered") or 0)
            acc_dim_rows.append({
                **a,
                "delivery_rate": _safe_rate_pct(d_v, s_v),
                "complaint_rate": _safe_rate_pct(int(a.get("complaints") or 0), int(a.get("delivery_complaints") or 0) or d_v),
                "transient_bounce_rate": _safe_rate_pct(int(a.get("transient_bounces") or 0), s_v),
                "permanent_bounce_rate": _safe_rate_pct(int(a.get("permanent_bounces") or 0), s_v),
                "open_rate": _safe_rate_pct(int(a.get("opens") or 0), int(a.get("delivery_opens") or 0) or d_v),
                "click_rate": _safe_rate_pct(int(a.get("clicks") or 0), int(a.get("delivery_clicks") or 0) or d_v),
            })

        vdm_sum_rows = cur_agg["vdm_summary_rows"]
        isp_dim_rows = _build_dim_breakdown_rows("ISP", start_date, end_date, region_filter, acct_ids, acct_labels, vdm_sum_rows)
        id_dim_rows = _build_dim_breakdown_rows("EMAIL_IDENTITY", start_date, end_date, region_filter, acct_ids, acct_labels, vdm_sum_rows)
        cs_dim_rows = _build_dim_breakdown_rows("CONFIGURATION_SET", start_date, end_date, region_filter, acct_ids, acct_labels, vdm_sum_rows)
        tenant_dim_rows = _build_dim_breakdown_rows("TENANT_NAME", start_date, end_date, region_filter, acct_ids, acct_labels, vdm_sum_rows)

        msg_preview_rows = []
        if vdm_rows:
            for r in vdm_rows[:200]:
                msg_preview_rows.append({
                    "messageid": r.get("messageid", ""),
                    "sendtimestamp": r.get("sendtimestamp", ""),
                    "isp": r.get("isp", ""),
                    "fromaddress": r.get("fromaddress", ""),
                    "destination": r.get("destination", ""),
                    "subject": r.get("subject", ""),
                    "last_delivery_event": r.get("last_delivery_event", ""),
                    "last_engagement_event": r.get("last_engagement_event", ""),
                    "configuration_set": r.get("configuration_set", ""),
                    "bounce_sub_type": r.get("bounce_sub_type", ""),
                    "diagnostic_code": r.get("diagnostic_code", ""),
                    "source_ip": r.get("source_ip", ""),
                    "outgoing_ip": r.get("outgoing_ip", ""),
                    "account_label": r.get("account_label", ""),
                    "region": r.get("region", ""),
                })
        else:
            for r in rows[:200]:
                msg_preview_rows.append({
                    "messageid": r.get("message_id", ""),
                    "sendtimestamp": r.get("timestamp", ""),
                    "isp": "",
                    "fromaddress": r.get("from_address", ""),
                    "destination": r.get("recipient", ""),
                    "subject": r.get("subject", ""),
                    "last_delivery_event": r.get("event_type", ""),
                    "last_engagement_event": "",
                    "configuration_set": r.get("configuration_set", ""),
                    "bounce_sub_type": r.get("bounce_subtype", "") or r.get("bounce_type", ""),
                    "diagnostic_code": r.get("diagnostic_code", ""),
                    "source_ip": r.get("remote_mta_ip", ""),
                    "outgoing_ip": "",
                    "account_label": r.get("sending_account_id", ""),
                    "region": r.get("region", ""),
                })

        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        history = [
            dict(h)
            for h in conn.execute(
                "SELECT id, created_at, report_date, filename, categories_json, record_count, status, error_message FROM ses_report_downloads ORDER BY id DESC LIMIT 50"
            ).fetchall()
        ]
        sched_row = conn.execute("SELECT * FROM ses_auto_schedule ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()

        schedule = dict(sched_row) if sched_row else {
            "enabled": 0,
            "run_time_ist": "00:15",
            "categories_json": json.dumps(SES_ALL_CATEGORIES),
            "region": "us-east-1",
            "last_run_at": "",
            "last_status": "Idle",
        }

        return JSONResponse({
            "ok": True,
            "summary": {
                "sent": sent_cnt,
                "delivered": delivered_cnt,
                "bounced": bounced_cnt,
                "permanent_bounces": perm_cnt,
                "transient_bounces": trans_cnt,
                "complaints": complaints_cnt,
                "rejected": rejected_cnt,
                "opens": opens_cnt,
                "clicks": clicks_cnt,
                "matching_rows": max(len(rows), len(vdm_rows)),
                "vdm_rows": len(vdm_rows),
                "aws_metric_points": cur_agg["aws_metric_points"],
                "sources": cur_agg["sources"],
                "sync_warnings": sync_warnings,
                "live_synced": bool(sync_metrics and valid_live_accs and start_date),
                "synced_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "rate_basis": "ses_console",
            },
            "period": {
                "start_date": start_date,
                "end_date": end_date,
                "prev_start_date": prev_start,
                "prev_end_date": prev_end,
                "span_days": span_days,
            },
            "kpis": kpis,
            "timeseries": timeseries,
            "account_stats": account_stats,
            "dimensions": {
                "accounts": acc_dim_rows,
                "isp": isp_dim_rows,
                "identities": id_dim_rows,
                "configuration_sets": cs_dim_rows,
                "tenants": tenant_dim_rows,
                "messages": msg_preview_rows,
            },
            "rows": rows[:200],
            "history": history,
            "schedule": schedule,
        })
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Failed to query SES reports: {exc}"}, status_code=500)


_XLSX_INVALID_CHARS_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")


def _xlsx_col_letter(col_idx: int) -> str:
    res = ""
    n = col_idx
    while n > 0:
        n, rem = divmod(n - 1, 26)
        res = chr(65 + rem) + res
    return res


def _xlsx_escape_text(val) -> str:
    s = "" if val is None else str(val)
    s = _XLSX_INVALID_CHARS_RE.sub("", s)
    return html.escape(s, quote=False)


def _xlsx_safe_sheet_name(name: str, fallback_idx: int, used: set[str]) -> str:
    cleaned = re.sub(r"[:\\/?*\[\]]+", " ", (name or "").strip()).strip()[:31] or f"Sheet{fallback_idx}"
    cand = cleaned
    n = 2
    while cand.lower() in used:
        sfx = f" ({n})"
        cand = cleaned[: max(1, 31 - len(sfx))] + sfx
        n += 1
    used.add(cand.lower())
    return cand


def _build_styled_xlsx(sheets: list[dict]) -> bytes:
    """Build native OOXML .xlsx workbook with full cell/font/border colors using stdlib zipfile."""
    if not sheets:
        sheets = [{"name": "Report", "headers": ["Info"], "rows": [[{"v": "No data", "s": 4}]]}]

    styles_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <numFmts count="2">
    <numFmt numFmtId="164" formatCode="#,##0"/>
    <numFmt numFmtId="165" formatCode="0.00&quot;%&quot;"/>
  </numFmts>
  <fonts count="13">
    <font><sz val="10"/><color rgb="FF0F172A"/><name val="Calibri"/></font>
    <font><b/><sz val="13"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><i/><sz val="9.5"/><color rgb="FF334155"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF059669"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FFE11D48"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF9333EA"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FFD97706"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF0D9488"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FFEA580C"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF166534"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF92400E"/><name val="Calibri"/></font>
    <font><b/><sz val="10"/><color rgb="FF0369A1"/><name val="Calibri"/></font>
  </fonts>
  <fills count="13">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFEA580C"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF1F5F9"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF0F172A"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFFFFFF"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF8FAFC"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFECFDF5"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFFF1F2"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFAF5FF"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFFFBEB"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFF0FDFA"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFFF7ED"/></patternFill></fill>
  </fills>
  <borders count="4">
    <border><left/><right/><top/><bottom/><diagonal/></border>
    <border>
      <left style="thin"><color rgb="FFE2E8F0"/></left>
      <right style="thin"><color rgb="FFE2E8F0"/></right>
      <top style="thin"><color rgb="FFE2E8F0"/></top>
      <bottom style="thin"><color rgb="FFE2E8F0"/></bottom>
    </border>
    <border>
      <left style="thin"><color rgb="FF1E293B"/></left>
      <right style="thin"><color rgb="FF1E293B"/></right>
      <top style="thin"><color rgb="FF1E293B"/></top>
      <bottom style="medium"><color rgb="FF38BDF8"/></bottom>
    </border>
    <border>
      <left style="thin"><color rgb="FFCBD5E1"/></left>
      <right style="thin"><color rgb="FFCBD5E1"/></right>
      <top style="medium"><color rgb="FF0284C7"/></top>
      <bottom style="medium"><color rgb="FF0284C7"/></bottom>
    </border>
  </borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="28">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
    <xf numFmtId="0" fontId="2" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
    <xf numFmtId="0" fontId="3" fillId="4" borderId="2" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1"/></xf>
    <xf numFmtId="0" fontId="0" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
    <xf numFmtId="0" fontId="0" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
    <xf numFmtId="164" fontId="0" fillId="5" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="164" fontId="0" fillId="6" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="0" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="164" fontId="4" fillId="7" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="4" fillId="7" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="164" fontId="5" fillId="8" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="5" fillId="8" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="164" fontId="6" fillId="9" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="6" fillId="9" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="164" fontId="7" fillId="10" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="7" fillId="10" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="164" fontId="8" fillId="11" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="8" fillId="11" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="164" fontId="9" fillId="12" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="9" fillId="12" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="10" fillId="7" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
    <xf numFmtId="0" fontId="11" fillId="10" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
    <xf numFmtId="0" fontId="5" fillId="8" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
    <xf numFmtId="0" fontId="8" fillId="11" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
    <xf numFmtId="164" fontId="12" fillId="3" borderId="3" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
    <xf numFmtId="0" fontId="12" fillId="3" borderId="3" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
    <xf numFmtId="0" fontId="3" fillId="4" borderId="2" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center" wrapText="1"/></xf>
  </cellXfs>
  <cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
</styleSheet>"""

    used_names: set[str] = set()
    prepared_sheets = []
    for idx, sh in enumerate(sheets, start=1):
        sname = _xlsx_safe_sheet_name(sh.get("name") or f"Sheet{idx}", idx, used_names)
        headers = list(sh.get("headers") or ["Value"])
        rows = list(sh.get("rows") or [])
        ncols = max(1, len(headers))
        col_widths = [max(len(str(h)) + 4, 11) for h in headers]
        for r in rows[:500]:
            for ci in range(min(len(r), ncols)):
                cell_v = r[ci].get("v") if isinstance(r[ci], dict) else r[ci]
                w = min(48, max(col_widths[ci], len(str(cell_v or "")) + 3))
                col_widths[ci] = w

        xml_rows = []
        merges = []
        row_num = 1
        title_txt = str(sh.get("title") or "").strip()
        subtitle_txt = str(sh.get("subtitle") or "").strip()
        if title_txt:
            last_col = _xlsx_col_letter(ncols)
            cells_t = [f'<c r="A{row_num}" s="1" t="inlineStr"><is><t xml:space="preserve">{_xlsx_escape_text(title_txt)}</t></is></c>']
            for ci in range(2, ncols + 1):
                cells_t.append(f'<c r="{_xlsx_col_letter(ci)}{row_num}" s="1"/>')
            xml_rows.append(f'<row r="{row_num}" ht="26" customHeight="1">{"".join(cells_t)}</row>')
            if ncols > 1:
                merges.append(f"A{row_num}:{last_col}{row_num}")
            row_num += 1
        if subtitle_txt:
            last_col = _xlsx_col_letter(ncols)
            cells_s = [f'<c r="A{row_num}" s="2" t="inlineStr"><is><t xml:space="preserve">{_xlsx_escape_text(subtitle_txt)}</t></is></c>']
            for ci in range(2, ncols + 1):
                cells_s.append(f'<c r="{_xlsx_col_letter(ci)}{row_num}" s="2"/>')
            xml_rows.append(f'<row r="{row_num}" ht="20" customHeight="1">{"".join(cells_s)}</row>')
            if ncols > 1:
                merges.append(f"A{row_num}:{last_col}{row_num}")
            row_num += 1
        if title_txt or subtitle_txt:
            row_num += 1

        hdr_row_num = row_num
        right_align_hdrs = set(sh.get("right_cols") or [])
        hdr_cells = []
        for ci, h in enumerate(headers, start=1):
            col_l = _xlsx_col_letter(ci)
            st_i = 27 if (ci - 1) in right_align_hdrs else 3
            hdr_cells.append(f'<c r="{col_l}{hdr_row_num}" s="{st_i}" t="inlineStr"><is><t xml:space="preserve">{_xlsx_escape_text(h)}</t></is></c>')
        xml_rows.append(f'<row r="{hdr_row_num}" ht="23" customHeight="1">{"".join(hdr_cells)}</row>')
        row_num += 1

        for r in rows:
            c_xml = []
            for ci in range(1, ncols + 1):
                col_l = _xlsx_col_letter(ci)
                raw_cell = r[ci - 1] if ci - 1 < len(r) else ""
                if isinstance(raw_cell, dict):
                    val = raw_cell.get("v", "")
                    st_id = int(raw_cell.get("s", 4))
                else:
                    val = raw_cell
                    st_id = 4
                if isinstance(val, bool):
                    c_xml.append(f'<c r="{col_l}{row_num}" s="{st_id}" t="inlineStr"><is><t>{"true" if val else "false"}</t></is></c>')
                elif isinstance(val, (int, float)):
                    c_xml.append(f'<c r="{col_l}{row_num}" s="{st_id}"><v>{val}</v></c>')
                else:
                    c_xml.append(f'<c r="{col_l}{row_num}" s="{st_id}" t="inlineStr"><is><t xml:space="preserve">{_xlsx_escape_text(val)}</t></is></c>')
            xml_rows.append(f'<row r="{row_num}" ht="19" customHeight="1">{"".join(c_xml)}</row>')
            row_num += 1

        cols_xml = "<cols>" + "".join(
            f'<col min="{ci}" max="{ci}" width="{min(52, max(10, col_widths[ci - 1]))}" customWidth="1"/>'
            for ci in range(1, ncols + 1)
        ) + "</cols>"
        merge_xml = f'<mergeCells count="{len(merges)}">' + "".join(f'<mergeCell ref="{m}"/>' for m in merges) + "</mergeCells>" if merges else ""
        last_col = _xlsx_col_letter(ncols)
        last_row = max(hdr_row_num, row_num - 1)
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetViews><sheetView workbookViewId="0"><pane ySplit="{hdr_row_num}" topLeftCell="A{hdr_row_num + 1}" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
            '<sheetFormatPr defaultRowHeight="19"/>'
            f'{cols_xml}'
            f'<sheetData>{"".join(xml_rows)}</sheetData>'
            f'<autoFilter ref="A{hdr_row_num}:{last_col}{last_row}"/>'
            f'{merge_xml}'
            '</worksheet>'
        )
        prepared_sheets.append({"id": idx, "name": sname, "xml": sheet_xml})

    ct_overrides = "".join(
        f'<Override PartName="/xl/worksheets/sheet{sh["id"]}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        for sh in prepared_sheets
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        f'{ct_overrides}</Types>'
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>'
    )
    wb_sheets = "".join(
        f'<sheet name="{_xlsx_escape_text(sh["name"])}" sheetId="{sh["id"]}" r:id="rId{sh["id"]}"/>'
        for sh in prepared_sheets
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets>{wb_sheets}</sheets></workbook>'
    )
    wb_rels_items = "".join(
        f'<Relationship Id="rId{sh["id"]}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{sh["id"]}.xml"/>'
        for sh in prepared_sheets
    )
    styles_rel_id = f"rId{len(prepared_sheets) + 1}"
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'{wb_rels_items}'
        f'<Relationship Id="{styles_rel_id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        '</Relationships>'
    )

    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types.encode("utf-8"))
        zf.writestr("_rels/.rels", root_rels.encode("utf-8"))
        zf.writestr("xl/workbook.xml", workbook_xml.encode("utf-8"))
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels.encode("utf-8"))
        zf.writestr("xl/styles.xml", styles_xml.encode("utf-8"))
        for sh in prepared_sheets:
            zf.writestr(f'xl/worksheets/sheet{sh["id"]}.xml', sh["xml"].encode("utf-8"))
    return out_buf.getvalue()


def _format_vdm_breakdown_xlsx_sheet(
    sheet_name: str,
    title: str,
    subtitle: str,
    entity_header: str,
    rows: list[dict],
) -> dict:
    headers = [
        entity_header,
        "Send volume",
        "Delivered",
        "Delivery %",
        "Complaints",
        "Complaint %",
        "Transient bounces",
        "Transient bounce %",
        "Permanent bounces",
        "Permanent bounce %",
        "Opens",
        "Open %",
        "Clicks",
        "Click %",
    ]
    right_cols = set(range(1, len(headers)))
    styled_rows = []
    tot_s = tot_d = tot_c = tot_tb = tot_pb = tot_o = tot_cl = 0
    for idx, r in enumerate(rows):
        zebra = (idx % 2 == 1)
        txt_s = 5 if zebra else 4
        num_s = 7 if zebra else 6
        s_v = int(r.get("sent") or 0)
        d_v = int(r.get("delivered") or 0)
        c_v = int(r.get("complaints") or 0)
        tb_v = int(r.get("transient_bounces") or 0)
        pb_v = int(r.get("permanent_bounces") or 0)
        o_v = int(r.get("opens") or 0)
        cl_v = int(r.get("clicks") or 0)
        tot_s += s_v; tot_d += d_v; tot_c += c_v; tot_tb += tb_v; tot_pb += pb_v; tot_o += o_v; tot_cl += cl_v
        deliv_r = f"{_safe_rate_pct(d_v, s_v)}%" if s_v > 0 and _safe_rate_pct(d_v, s_v) is not None else "-"
        comp_r = f"{_safe_rate_pct(c_v, d_v)}%" if d_v > 0 and _safe_rate_pct(c_v, d_v) is not None else "-"
        tb_r = f"{_safe_rate_pct(tb_v, s_v)}%" if s_v > 0 and _safe_rate_pct(tb_v, s_v) is not None else "-"
        pb_r = f"{_safe_rate_pct(pb_v, s_v)}%" if s_v > 0 and _safe_rate_pct(pb_v, s_v) is not None else "-"
        open_r = f"{_safe_rate_pct(o_v, d_v)}%" if o_v > 0 and d_v > 0 else "-"
        clk_r = f"{_safe_rate_pct(cl_v, d_v)}%" if cl_v > 0 and d_v > 0 else "-"
        styled_rows.append([
            {"v": r.get("name") or r.get("account_label") or "-", "s": txt_s},
            {"v": s_v, "s": num_s},
            {"v": d_v, "s": 9 if d_v > 0 else num_s},
            {"v": deliv_r, "s": 10 if d_v > 0 else 8},
            {"v": c_v, "s": 11 if c_v > 0 else num_s},
            {"v": comp_r, "s": 12 if c_v > 0 else 8},
            {"v": tb_v, "s": 13 if tb_v > 0 else num_s},
            {"v": tb_r, "s": 14 if tb_v > 0 else 8},
            {"v": pb_v, "s": 15 if pb_v > 0 else num_s},
            {"v": pb_r, "s": 16 if pb_v > 0 else 8},
            {"v": o_v, "s": 17 if o_v > 0 else num_s},
            {"v": open_r, "s": 18 if o_v > 0 else 8},
            {"v": cl_v, "s": 19 if cl_v > 0 else num_s},
            {"v": clk_r, "s": 20 if cl_v > 0 else 8},
        ])
    if len(rows) > 1:
        styled_rows.append([
            {"v": f"TOTAL ({len(rows)} items)", "s": 26},
            {"v": tot_s, "s": 25},
            {"v": tot_d, "s": 25},
            {"v": f"{_safe_rate_pct(tot_d, tot_s)}%" if tot_s > 0 else "-", "s": 25},
            {"v": tot_c, "s": 25},
            {"v": f"{_safe_rate_pct(tot_c, tot_d)}%" if tot_d > 0 else "-", "s": 25},
            {"v": tot_tb, "s": 25},
            {"v": f"{_safe_rate_pct(tot_tb, tot_s)}%" if tot_s > 0 else "-", "s": 25},
            {"v": tot_pb, "s": 25},
            {"v": f"{_safe_rate_pct(tot_pb, tot_s)}%" if tot_s > 0 else "-", "s": 25},
            {"v": tot_o, "s": 25},
            {"v": f"{_safe_rate_pct(tot_o, tot_d)}%" if tot_o > 0 and tot_d > 0 else "-", "s": 25},
            {"v": tot_cl, "s": 25},
            {"v": f"{_safe_rate_pct(tot_cl, tot_d)}%" if tot_cl > 0 and tot_d > 0 else "-", "s": 25},
        ])
    return {
        "name": sheet_name,
        "title": title,
        "subtitle": subtitle,
        "headers": headers,
        "right_cols": right_cols,
        "rows": styled_rows,
    }


def _build_vdm_messages_xlsx_sheet(title: str, subtitle: str, rows: list[dict]) -> dict:
    headers = list(SES_VDM_INSIGHTS_CSV_COLUMNS)
    styled_rows = []
    for idx, r in enumerate(rows[:25000]):
        zebra = (idx % 2 == 1)
        txt_s = 5 if zebra else 4
        lde = str(r.get("last_delivery_event") or "").strip().upper()
        lee = str(r.get("last_engagement_event") or "").strip().upper()
        row_cells = []
        for col in headers:
            v = r.get(col, "")
            st = txt_s
            if col == "last_delivery_event":
                if lde == "DELIVERY":
                    st = 21
                elif "TRANSIENT" in lde or "DELAY" in lde:
                    st = 22
                elif lde in ("PERMANENT_BOUNCE", "UNDETERMINED_BOUNCE", "COMPLAINT", "REJECT", "BOUNCE"):
                    st = 23
            elif col == "last_engagement_event" and lee:
                st = 24
            elif col == "delivered" and str(v).lower() == "true":
                st = 21
            elif col in ("bounced", "complained") and str(v).lower() == "true":
                st = 23
            elif col in ("opened", "clicked") and str(v).lower() == "true":
                st = 24
            row_cells.append({"v": v, "s": st})
        styled_rows.append(row_cells)
    return {
        "name": "Message Insights (21-Col)",
        "title": title,
        "subtitle": subtitle,
        "headers": headers,
        "right_cols": set(),
        "rows": styled_rows,
    }


def _dedup_ses_accounts_list(accounts: list) -> list[dict]:
    deduped: list[dict] = []
    seen: set[str] = set()
    for acc in (accounts or []):
        if not isinstance(acc, dict):
            continue
        ak_v = (acc.get("access_key") or "").strip()
        reg_v = _normalize_aws_region(acc.get("region") or "us-east-1")
        lbl_v = (acc.get("label") or "").strip().lower()
        k = f"{ak_v}|{reg_v}" if ak_v else f"lbl:{lbl_v}|{reg_v}"
        if k in seen:
            continue
        seen.add(k)
        deduped.append({**acc, "region": reg_v})
    return deduped


def _build_vdm_dimension_csv_rows(rows: list[dict], entity_header: str) -> str:
    cols = [
        entity_header,
        "Send volume",
        "Delivered",
        "Delivery %",
        "Complaints",
        "Complaint %",
        "Transient bounces",
        "Transient bounce %",
        "Permanent bounces",
        "Permanent bounce %",
        "Opens",
        "Open %",
        "Clicks",
        "Click %",
    ]
    out_rows = []
    for r in rows:
        s_v = int(r.get("sent") or 0)
        d_v = int(r.get("delivered") or 0)
        c_v = int(r.get("complaints") or 0)
        tb_v = int(r.get("transient_bounces") or 0)
        pb_v = int(r.get("permanent_bounces") or 0)
        o_v = int(r.get("opens") or 0)
        cl_v = int(r.get("clicks") or 0)
        out_rows.append({
            entity_header: r.get("name") or r.get("account_label") or r.get("account_id") or "-",
            "Send volume": s_v,
            "Delivered": d_v,
            "Delivery %": _safe_rate_pct(d_v, s_v) if s_v > 0 else "",
            "Complaints": c_v,
            "Complaint %": _safe_rate_pct(c_v, d_v) if d_v > 0 else "",
            "Transient bounces": tb_v,
            "Transient bounce %": _safe_rate_pct(tb_v, s_v) if s_v > 0 else "",
            "Permanent bounces": pb_v,
            "Permanent bounce %": _safe_rate_pct(pb_v, s_v) if s_v > 0 else "",
            "Opens": o_v,
            "Open %": _safe_rate_pct(o_v, d_v) if d_v > 0 else "",
            "Clicks": cl_v,
            "Click %": _safe_rate_pct(cl_v, d_v) if d_v > 0 else "",
        })
    return _build_csv_from_columns(out_rows, cols)


def _build_csv_for_scope(
    scope: str,
    start_date: str,
    end_date: str,
    categories: list[str],
    email_filter: str,
    message_id_filter: str,
    region_filter: str,
    acct_ids: list[str],
    acct_labels: list[str],
    synced_results: list[dict],
) -> Tuple[str, int]:
    sc = (scope or "vdm_insights").strip().lower()
    if sc in ("vdm_insights", "all_bundle"):
        v_rows = _query_vdm_insights(
            start_date=start_date,
            end_date=end_date,
            categories=categories,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
            account_ids=acct_ids,
            account_labels=acct_labels,
        )
        return _build_vdm_insights_csv(v_rows), len(v_rows)
    if sc in ("vdm_accounts", "vdm_isp", "vdm_identities", "sending_identities", "vdm_configuration_sets", "vdm_tenants", "vdm_daily_metrics"):
        agg = _aggregate_ses_period_metrics(
            start_date=start_date,
            end_date=end_date,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
            acct_ids=acct_ids,
            acct_labels=acct_labels,
        )
        if sc == "vdm_daily_metrics":
            by_d = agg.get("by_date") or {}
            d_cols = [
                "Date (UTC)", "Sent", "Delivered", "Delivery %",
                "Complaints", "Complaint %", "Transient bounces", "Transient bounce %",
                "Permanent bounces", "Permanent bounce %", "Opens", "Open %", "Clicks", "Click %",
            ]
            d_rows = []
            for dk in sorted(by_d.keys()):
                b = by_d[dk] or {}
                s_v = int(b.get("sent") or 0)
                d_v = int(b.get("delivered") or 0)
                c_v = int(b.get("complaints") or 0)
                tb_v = int(b.get("transient_bounces") or 0)
                pb_v = int(b.get("permanent_bounces") or 0)
                o_v = int(b.get("opens") or 0)
                cl_v = int(b.get("clicks") or 0)
                d_rows.append({
                    "Date (UTC)": dk,
                    "Sent": s_v,
                    "Delivered": d_v,
                    "Delivery %": _safe_rate_pct(d_v, s_v) if s_v > 0 else "",
                    "Complaints": c_v,
                    "Complaint %": _safe_rate_pct(c_v, d_v) if d_v > 0 else "",
                    "Transient bounces": tb_v,
                    "Transient bounce %": _safe_rate_pct(tb_v, s_v) if s_v > 0 else "",
                    "Permanent bounces": pb_v,
                    "Permanent bounce %": _safe_rate_pct(pb_v, s_v) if s_v > 0 else "",
                    "Opens": o_v,
                    "Open %": _safe_rate_pct(o_v, d_v) if d_v > 0 else "",
                    "Clicks": cl_v,
                    "Click %": _safe_rate_pct(cl_v, d_v) if d_v > 0 else "",
                })
            return _build_csv_from_columns(d_rows, d_cols), len(d_rows)
        if sc == "vdm_accounts":
            acc_rows = []
            for a in (agg.get("by_account") or []):
                acc_rows.append({
                    **a,
                    "name": f"{a.get('account_label') or a.get('account_id') or '-'} ({a.get('region') or ''} • {a.get('source') or ''})",
                })
            if not acc_rows and (agg.get("vdm_summary_rows") or []):
                v_by_acc: dict[tuple[str, str, str], dict] = {}
                for vr in agg["vdm_summary_rows"]:
                    aid_v = str(vr.get("account_id") or "")
                    albl_v = str(vr.get("account_label") or aid_v or "AWS SES")
                    reg_v = str(vr.get("region") or "")
                    b = v_by_acc.setdefault((aid_v, albl_v, reg_v), {
                        "name": f"{albl_v} ({reg_v} • sesv2_vdm)",
                        "sent": 0, "delivered": 0, "complaints": 0,
                        "transient_bounces": 0, "permanent_bounces": 0, "opens": 0, "clicks": 0,
                    })
                    b["sent"] += 1
                    if str(vr.get("delivered") or "").lower() == "true" or str(vr.get("last_delivery_event") or "").upper() == "DELIVERY":
                        b["delivered"] += 1
                    if str(vr.get("complained") or "").lower() == "true" or str(vr.get("last_delivery_event") or "").upper() == "COMPLAINT":
                        b["complaints"] += 1
                    if "TRANSIENT" in str(vr.get("last_delivery_event") or "").upper() or "TRANSIENT" in str(vr.get("bounce_sub_type") or "").upper():
                        b["transient_bounces"] += 1
                    elif str(vr.get("bounced") or "").lower() == "true" or "BOUNCE" in str(vr.get("last_delivery_event") or "").upper():
                        b["permanent_bounces"] += 1
                    if str(vr.get("opened") or "").lower() == "true" or str(vr.get("last_engagement_event") or "").upper() == "OPEN":
                        b["opens"] += 1
                    if str(vr.get("clicked") or "").lower() == "true" or str(vr.get("last_engagement_event") or "").upper() == "CLICK":
                        b["clicks"] += 1
                acc_rows = list(v_by_acc.values())
            if int(agg.get("sent") or 0) > 0:
                acc_rows.insert(0, {
                    "name": f"ALL SELECTED ACCOUNTS TOTAL ({start_date} -> {end_date} UTC)",
                    "sent": agg.get("sent") or 0,
                    "delivered": agg.get("delivered") or 0,
                    "complaints": agg.get("complaints") or 0,
                    "transient_bounces": agg.get("transient_bounces") or 0,
                    "permanent_bounces": agg.get("permanent_bounces") or 0,
                    "opens": agg.get("opens") or 0,
                    "clicks": agg.get("clicks") or 0,
                })
            return _build_vdm_dimension_csv_rows(acc_rows, "Account (Region • Source)"), len(acc_rows)
        dim_type_map = {
            "vdm_isp": ("ISP", "ISP"),
            "vdm_identities": ("EMAIL_IDENTITY", "Sending identity"),
            "sending_identities": ("EMAIL_IDENTITY", "Sending identity"),
            "vdm_configuration_sets": ("CONFIGURATION_SET", "Configuration set"),
            "vdm_tenants": ("TENANT_NAME", "Tenant"),
        }
        dt_key, hdr_name = dim_type_map[sc]
        d_list = _build_dim_breakdown_rows(dt_key, start_date, end_date, region_filter, acct_ids, acct_labels, agg.get("vdm_summary_rows") or [])
        return _build_vdm_dimension_csv_rows(d_list, hdr_name), len(d_list)
    if sc == "send_stats":
        m_rows = _query_ses_aws_metrics(
            start_date=start_date,
            end_date=end_date,
            region_filter=region_filter,
            account_ids=acct_ids,
            account_labels=acct_labels,
        )
        csv_rows = [
            {
                "date": r.get("metric_date") or str(r.get("timestamp") or "")[:10],
                "timestamp": r.get("timestamp") or "",
                "account_id": r.get("account_id") or "",
                "account_label": r.get("account_label") or "",
                "region": r.get("region") or "",
                "source": r.get("source") or "",
                "send": r.get("sends") or 0,
                "delivery": r.get("deliveries") or 0,
                "bounce": r.get("bounces") or 0,
                "transient_bounce": r.get("transient_bounces") or 0,
                "complaint": r.get("complaints") or 0,
                "reject": r.get("rejects") or 0,
                "open": r.get("opens") or 0,
                "click": r.get("clicks") or 0,
                "bounce_rate_pct": r.get("bounce_rate") or 0.0,
                "complaint_rate_pct": r.get("complaint_rate") or 0.0,
            }
            for r in m_rows
        ]
        return _build_csv_from_columns(csv_rows, SES_STATS_CSV_COLUMNS), len(csv_rows)
    if sc == "suppression":
        live_supp = []
        for sr in synced_results:
            live_supp.extend(sr.get("suppression_rows") or [])
        if live_supp:
            csv_rows = live_supp
        else:
            s_rows = _query_ses_events(
                start_date=start_date,
                end_date=end_date,
                categories=["Bounce", "Complaint"],
                email_filter=email_filter,
                message_id_filter=message_id_filter,
                region_filter=region_filter,
                account_ids=acct_ids,
            )
            csv_rows = [
                {
                    "last_update_time": r.get("timestamp") or "",
                    "account_id": r.get("sending_account_id") or "",
                    "account_label": "",
                    "region": r.get("region") or "",
                    "email_address": r.get("recipient") or "",
                    "reason": "COMPLAINT" if r.get("event_type") == "Complaint" else "BOUNCE",
                    "message_id": r.get("message_id") or "",
                    "feedback_id": r.get("diagnostic_code") or "",
                }
                for r in s_rows
            ]
        if email_filter:
            ef = email_filter.lower()
            csv_rows = [r for r in csv_rows if ef in str(r.get("email_address") or "").lower()]
        return _build_csv_from_columns(csv_rows, SES_SUPPRESSION_CSV_COLUMNS), len(csv_rows)
    if sc == "identities":
        all_id_rows = []
        for sr in synced_results:
            all_id_rows.extend(sr.get("identities_rows") or [])
        return _build_csv_from_columns(all_id_rows, SES_IDENTITIES_CSV_COLUMNS), len(all_id_rows)

    rows, _ = _collect_ses_category_event_rows(
        start_date=start_date,
        end_date=end_date,
        categories=categories,
        email_filter=email_filter,
        message_id_filter=message_id_filter,
        region_filter=region_filter,
        account_ids=acct_ids,
        account_labels=acct_labels,
    )
    return _build_exact_ses_csv(rows), len(rows)


async def _prepare_ses_download_context(data: dict) -> dict:
    start_date = (data.get("start_date") or data.get("from_date") or datetime.now().strftime("%Y-%m-%d")).strip()[:10]
    end_date = (data.get("end_date") or data.get("to_date") or start_date).strip()[:10]
    if end_date < start_date:
        start_date, end_date = end_date, start_date
    categories = data.get("categories") if isinstance(data.get("categories"), list) else SES_ALL_CATEGORIES
    email_filter = (data.get("email") or "").strip()
    message_id_filter = (data.get("message_id") or "").strip()
    region_filter = (data.get("region") or "all").strip()
    report_scope = (data.get("report_scope") or "events").strip().lower()
    tz_offset_minutes = _clamp_tz_offset_minutes(data.get("tz_offset_minutes", 0))
    accounts = _dedup_ses_accounts_list(data.get("accounts") if isinstance(data.get("accounts"), list) else [])
    snapshot = data.get("snapshot") if isinstance(data.get("snapshot"), dict) else None
    force_live = bool(data.get("force_live", False))

    raw_csv_override = ""
    raw_row_count = 0
    synced_results: list[dict] = []
    valid_accs = [a for a in accounts if a.get("access_key") and a.get("secret_key")]
    today_utc_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    # Fast zero-AWS path if caller passed matching dashboard snapshot for non-raw-CSV scopes
    if snapshot and report_scope in ("all_workbook", "vdm_accounts", "vdm_isp", "vdm_identities", "sending_identities", "vdm_configuration_sets", "vdm_tenants", "vdm_daily_metrics"):
        sp = snapshot.get("period") or {}
        if sp.get("start_date") == start_date and sp.get("end_date") == end_date and isinstance(snapshot.get("dimensions"), dict):
            acct_ids_s, acct_lbls_s = _collect_account_filters(accounts)
            date_tag = _format_ses_report_date_token()
            first_acc = accounts[0] if accounts else {}
            dl_label = (first_acc.get("label") or "").strip()
            dl_orig = _resolve_ses_original_account_name(first_acc) if first_acc else ""
            return {
                "start_date": start_date,
                "end_date": end_date,
                "categories": categories,
                "email_filter": email_filter,
                "message_id_filter": message_id_filter,
                "region_filter": region_filter,
                "report_scope": report_scope,
                "tz_offset_minutes": tz_offset_minutes,
                "accounts": accounts,
                "acct_ids": acct_ids_s,
                "acct_labels": acct_lbls_s,
                "synced_results": [],
                "raw_csv_override": "",
                "raw_row_count": 0,
                "date_tag": date_tag,
                "dl_label": dl_label,
                "dl_orig": dl_orig,
                "snapshot": snapshot,
            }

    if report_scope == "vdm_insights" and valid_accs:
        acct_ids_vi, acct_lbls_vi = await asyncio.to_thread(_collect_account_filters, accounts)
        cached_msgs = [] if force_live else await asyncio.to_thread(
            _query_vdm_insights,
            start_date, end_date, categories, email_filter, message_id_filter,
            region_filter, "", acct_ids_vi, acct_lbls_vi, 10000,
        )
        # Skip slow live CreateExportJob for closed historical UTC dates when DB already has synced rows
        if cached_msgs and end_date < today_utc_str and (data.get("prefer_cached", False) or len(cached_msgs) >= 1):
            pass
        else:
            sd_d = datetime.strptime(start_date, "%Y-%m-%d").date()
            ed_d = datetime.strptime(end_date, "%Y-%m-%d").date()
            utc_s = datetime(sd_d.year, sd_d.month, sd_d.day, 0, 0, 0, tzinfo=timezone.utc)
            utc_e = datetime(ed_d.year, ed_d.month, ed_d.day, 23, 59, 59, tzinfo=timezone.utc)

            def _pull_direct_vdm(acc_item: dict):
                ak = (acc_item.get("access_key") or "").strip()
                sk = (acc_item.get("secret_key") or "").strip()
                reg = _normalize_aws_region(acc_item.get("region") or "us-east-1")
                lbl = (acc_item.get("label") or "SES Account").strip()
                aid = (acc_item.get("ses_original_account") or "").strip()
                try:
                    aid = _resolve_sts_account_id_cached(ak, sk, reg) or aid
                except Exception:
                    pass
                ses_v2 = boto3.client("sesv2", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk, config=_make_boto_v2_config())
                rows_l, raw_txt, warns_l = _fetch_sesv2_message_insights_export(
                    ses_v2, reg, lbl, aid or lbl, utc_s, utc_e, max_wait_secs=30, return_raw_csv=True,
                )
                return {"account_id": aid or lbl, "label": lbl, "rows": rows_l, "raw_csv": raw_txt, "warnings": warns_l}

            def _run_all_direct():
                with ThreadPoolExecutor(max_workers=min(4, len(valid_accs))) as pool:
                    return list(pool.map(_pull_direct_vdm, valid_accs))

            direct_res = await asyncio.to_thread(_run_all_direct)
            for dr in direct_res:
                synced_results.append({"account_id": dr["account_id"], "label": dr["label"], "account_alias": dr["label"]})
            all_cats = (not categories) or len({_normalize_ses_category(c) for c in categories}) >= len(SES_ALL_CATEGORIES)
            if len(direct_res) == 1 and direct_res[0].get("raw_csv") and direct_res[0].get("rows") and all_cats and not email_filter and not message_id_filter:
                raw_csv_override = direct_res[0]["raw_csv"]
                raw_row_count = len(direct_res[0]["rows"])
    elif report_scope in ("all_workbook", "vdm_accounts", "vdm_isp", "vdm_identities", "sending_identities", "vdm_configuration_sets", "vdm_tenants", "vdm_daily_metrics"):
        acct_ids_chk, acct_lbls_chk = await asyncio.to_thread(_collect_account_filters, accounts)
        existing_agg = await asyncio.to_thread(
            _aggregate_ses_period_metrics,
            start_date, end_date, email_filter, message_id_filter,
            region_filter, acct_ids_chk, acct_lbls_chk, tz_offset_minutes,
        )
        need_live_sync = False
        req_dim_scope = "none"
        if report_scope == "all_workbook":
            has_acc = bool((existing_agg or {}).get("by_account"))
            has_ids = bool(_query_ses_vdm_dimensions("EMAIL_IDENTITY", start_date, end_date, region_filter, acct_ids_chk, acct_lbls_chk))
            need_live_sync = not (has_acc and has_ids)
            req_dim_scope = "all"
        elif report_scope in ("vdm_accounts", "vdm_daily_metrics"):
            need_live_sync = not bool((existing_agg or {}).get("by_account"))
        elif report_scope in ("vdm_isp", "vdm_identities", "sending_identities", "vdm_configuration_sets", "vdm_tenants"):
            dim_map = {
                "vdm_isp": ("ISP", "isp"),
                "vdm_identities": ("EMAIL_IDENTITY", "identities"),
                "sending_identities": ("EMAIL_IDENTITY", "identities"),
                "vdm_configuration_sets": ("CONFIGURATION_SET", "configuration_sets"),
                "vdm_tenants": ("TENANT_NAME", "tenants"),
            }
            dt_chk, req_dim_scope = dim_map[report_scope]
            has_dim_data = bool(_query_ses_vdm_dimensions(dt_chk, start_date, end_date, region_filter, acct_ids_chk, acct_lbls_chk))
            need_live_sync = not has_dim_data
        if need_live_sync and valid_accs:
            for acc in valid_accs:
                sync_d = await asyncio.to_thread(
                    _fetch_aws_ses_account_features,
                    acc, start_date, end_date, False, False, False, False,
                    tz_offset_minutes=tz_offset_minutes,
                    include_dimensions=(req_dim_scope != "none"),
                    dim_scope=req_dim_scope,
                )
                synced_results.append(sync_d)
    else:
        for acc in valid_accs:
            need_vdm = report_scope in ("vdm_insights", "all_bundle", "events")
            need_supp = report_scope in ("suppression", "all_bundle", "events")
            need_ident = report_scope in ("identities", "all_bundle")
            sync_d = await asyncio.to_thread(
                _fetch_aws_ses_account_features,
                acc, start_date, end_date, bool(acc.get("s3_bucket")),
                need_vdm, need_supp, need_ident,
                tz_offset_minutes=tz_offset_minutes, include_dimensions=False,
            )
            synced_results.append(sync_d)

    acct_ids, acct_labels = await asyncio.to_thread(_collect_account_filters, accounts)
    for sr in synced_results:
        sid = str(sr.get("account_id") or "").strip()
        slbl = str(sr.get("label") or "").strip()
        if sid and sid not in acct_ids:
            acct_ids.append(sid)
        if slbl and slbl not in acct_labels:
            acct_labels.append(slbl)

    date_tag = _format_ses_report_date_token()
    first_acc = accounts[0] if accounts else {}
    if first_acc and not first_acc.get("ses_original_account") and synced_results:
        alias_v = synced_results[0].get("account_alias") or synced_results[0].get("account_id") or ""
        if alias_v:
            first_acc = {**first_acc, "ses_original_account": alias_v}
    dl_label = (first_acc.get("label") or "").strip()
    dl_orig = _resolve_ses_original_account_name(first_acc) if first_acc else ""

    return {
        "start_date": start_date,
        "end_date": end_date,
        "categories": categories,
        "email_filter": email_filter,
        "message_id_filter": message_id_filter,
        "region_filter": region_filter,
        "report_scope": report_scope,
        "tz_offset_minutes": tz_offset_minutes,
        "accounts": accounts,
        "acct_ids": acct_ids,
        "acct_labels": acct_labels,
        "synced_results": synced_results,
        "raw_csv_override": raw_csv_override,
        "raw_row_count": raw_row_count,
        "date_tag": date_tag,
        "dl_label": dl_label,
        "dl_orig": dl_orig,
    }


def _build_ses_vdm_xlsx_workbook(ctx: dict) -> Tuple[bytes, int, str]:
    start_date = ctx["start_date"]
    end_date = ctx["end_date"]
    region_filter = ctx["region_filter"]
    report_scope = ctx["report_scope"]
    acct_ids = ctx["acct_ids"]
    acct_labels = ctx["acct_labels"]
    snapshot = ctx.get("snapshot") if isinstance(ctx.get("snapshot"), dict) else None
    acct_title = f"{ctx['dl_label']} ({ctx['dl_orig']})" if ctx["dl_label"] else "All Selected AWS SES Accounts"
    subtitle = f"Account: {acct_title}  •  Region: {region_filter}  •  Date Range: {start_date} → {end_date} (UTC)"

    agg = None
    if not snapshot:
        agg = _aggregate_ses_period_metrics(
            start_date=start_date,
            end_date=end_date,
            email_filter=ctx["email_filter"],
            message_id_filter=ctx["message_id_filter"],
            region_filter=region_filter,
            acct_ids=acct_ids,
            acct_labels=acct_labels,
            tz_offset_minutes=ctx["tz_offset_minutes"],
        )

    def _build_accounts_sheet():
        if snapshot:
            snap_sum = snapshot.get("summary") or {}
            s_cnt = int(snap_sum.get("sent") or 0)
            d_cnt = int(snap_sum.get("delivered") or 0)
            c_cnt = int(snap_sum.get("complaints") or 0)
            tb_cnt = int(snap_sum.get("transient_bounces") or 0)
            pb_cnt = int(snap_sum.get("permanent_bounces") or 0)
            o_cnt = int(snap_sum.get("opens") or 0)
            cl_cnt = int(snap_sum.get("clicks") or 0)
            acc_rows = []
            for a in ((snapshot.get("dimensions") or {}).get("accounts") or []):
                acc_rows.append({
                    **a,
                    "name": f"{a.get('account_label') or a.get('account_id') or '-'} ({a.get('region') or ''} • {a.get('source') or ''})",
                })
        else:
            s_cnt = int(agg.get("sent") or 0)
            d_cnt = int(agg.get("delivered") or 0)
            c_cnt = int(agg.get("complaints") or 0)
            tb_cnt = int(agg.get("transient_bounces") or 0)
            pb_cnt = int(agg.get("permanent_bounces") or 0)
            o_cnt = int(agg.get("opens") or 0)
            cl_cnt = int(agg.get("clicks") or 0)
            acc_rows = []
            for a in (agg.get("by_account") or []):
                acc_rows.append({
                    **a,
                    "name": f"{a.get('account_label') or a.get('account_id') or '-'} ({a.get('region') or ''} • {a.get('source') or ''})",
                })
        if not acc_rows and s_cnt > 0:
            acc_rows.append({
                "name": acct_title,
                "sent": s_cnt, "delivered": d_cnt, "complaints": c_cnt,
                "transient_bounces": tb_cnt, "permanent_bounces": pb_cnt, "opens": o_cnt, "clicks": cl_cnt,
            })
        sh = _format_vdm_breakdown_xlsx_sheet(
            "Accounts Overview",
            "AWS SES Virtual Deliverability Manager — Accounts Overview",
            subtitle,
            "Metric / Account (Region • Source)",
            acc_rows,
        )
        stat_rows = [
            [{"v": "📊 Sent", "s": 26}, {"v": s_cnt, "s": 25}, {"v": s_cnt, "s": 9 if d_cnt else 6}, {"v": "-", "s": 8}, *([{"v": "", "s": 5}] * 10)],
            [{"v": "✅ Delivered", "s": 26}, {"v": s_cnt, "s": 6}, {"v": d_cnt, "s": 9}, {"v": f"{_safe_rate_pct(d_cnt, s_cnt)}%" if s_cnt else "-", "s": 10}, *([{"v": "", "s": 4}] * 10)],
            [{"v": "🚨 Complaints", "s": 26}, {"v": s_cnt, "s": 7}, {"v": 0, "s": 7}, {"v": "", "s": 8}, {"v": c_cnt, "s": 11 if c_cnt else 7}, {"v": f"{_safe_rate_pct(c_cnt, d_cnt)}%" if d_cnt else "-", "s": 12 if c_cnt else 8}, *([{"v": "", "s": 5}] * 8)],
            [{"v": "⏳ Transient bounces", "s": 26}, {"v": s_cnt, "s": 6}, *([{"v": "", "s": 4}] * 4), {"v": tb_cnt, "s": 13 if tb_cnt else 6}, {"v": f"{_safe_rate_pct(tb_cnt, s_cnt)}%" if s_cnt else "-", "s": 14 if tb_cnt else 8}, *([{"v": "", "s": 4}] * 6)],
            [{"v": "⛔ Permanent bounces", "s": 26}, {"v": s_cnt, "s": 7}, *([{"v": "", "s": 5}] * 6), {"v": pb_cnt, "s": 15 if pb_cnt else 7}, {"v": f"{_safe_rate_pct(pb_cnt, s_cnt)}%" if s_cnt else "-", "s": 16 if pb_cnt else 8}, *([{"v": "", "s": 5}] * 4)],
            [{"v": "👁️ Opens", "s": 26}, {"v": d_cnt, "s": 6}, *([{"v": "", "s": 4}] * 8), {"v": o_cnt, "s": 17 if o_cnt else 6}, {"v": f"{_safe_rate_pct(o_cnt, d_cnt)}%" if o_cnt and d_cnt else "-", "s": 18 if o_cnt else 8}, *([{"v": "", "s": 4}] * 2)],
            [{"v": "🖱️ Clicks", "s": 26}, {"v": d_cnt, "s": 7}, *([{"v": "", "s": 5}] * 10), {"v": cl_cnt, "s": 19 if cl_cnt else 7}, {"v": f"{_safe_rate_pct(cl_cnt, d_cnt)}%" if cl_cnt and d_cnt else "-", "s": 20 if cl_cnt else 8}],
        ]
        sh["rows"] = stat_rows + sh["rows"]
        return sh, len(sh["rows"])

    def _build_dim_sheet(dt_key: str, sname: str, hdr: str):
        if snapshot:
            snap_key = {
                "ISP": "isp",
                "EMAIL_IDENTITY": "identities",
                "CONFIGURATION_SET": "configuration_sets",
                "TENANT_NAME": "tenants",
            }[dt_key]
            rows = list((snapshot.get("dimensions") or {}).get(snap_key) or [])
        else:
            rows = _build_dim_breakdown_rows(dt_key, start_date, end_date, region_filter, acct_ids, acct_labels, agg.get("vdm_summary_rows") or [])
        sh = _format_vdm_breakdown_xlsx_sheet(
            sname,
            f"AWS SES Virtual Deliverability Manager — {sname}",
            subtitle,
            hdr,
            rows,
        )
        return sh, len(rows)

    def _build_daily_sheet():
        if snapshot:
            d_rows = [{"name": t.get("date") or t.get("label") or "", **t} for t in (snapshot.get("timeseries") or [])]
        else:
            by_d = agg.get("by_date") or {}
            d_rows = [{"name": dk, **(by_d[dk] or {})} for dk in sorted(by_d.keys())]
        sh = _format_vdm_breakdown_xlsx_sheet(
            "Daily Metrics (UTC)",
            "AWS SES VDM — Daily Volume & Rate Metrics (UTC)",
            subtitle,
            "Date (UTC)",
            d_rows,
        )
        return sh, len(d_rows)

    def _build_msgs_sheet(max_rows: int = 10000):
        v_rows = _query_vdm_insights(
            start_date=start_date,
            end_date=end_date,
            categories=ctx["categories"],
            email_filter=ctx["email_filter"],
            message_id_filter=ctx["message_id_filter"],
            region_filter=region_filter,
            account_ids=acct_ids,
            account_labels=acct_labels,
            limit=max_rows,
        )
        sh = _build_vdm_messages_xlsx_sheet(
            "AWS SES VDM — 21-Column Message Insights",
            subtitle,
            v_rows,
        )
        return sh, len(v_rows)

    sheets = []
    total_cnt = 0
    if report_scope == "all_workbook":
        for fn in (
            _build_accounts_sheet,
            lambda: _build_dim_sheet("ISP", "ISP Breakdown", "ISP"),
            lambda: _build_dim_sheet("EMAIL_IDENTITY", "Sending Identities", "Sending identity"),
            lambda: _build_dim_sheet("CONFIGURATION_SET", "Configuration Sets", "Configuration set"),
            lambda: _build_dim_sheet("TENANT_NAME", "Tenants", "Tenant"),
            _build_daily_sheet,
            lambda: _build_msgs_sheet(1000),
        ):
            sh_obj, cnt = fn()
            if sh_obj.get("name") in ("Tenants", "Message Insights (21-Col)") and cnt == 0:
                continue
            sheets.append(sh_obj)
            total_cnt += cnt
        fname = f"AWS_SES_VDM_Report_{start_date}_to_{end_date}.xlsx"
    elif report_scope == "vdm_accounts":
        sh_obj, total_cnt = _build_accounts_sheet()
        sheets.append(sh_obj)
        fname = f"aws_ses_vdm_accounts_{start_date}_to_{end_date}.xlsx"
    elif report_scope == "vdm_daily_metrics":
        sh_obj, total_cnt = _build_daily_sheet()
        sheets.append(sh_obj)
        fname = f"aws_ses_vdm_daily_metrics_{start_date}_to_{end_date}.xlsx"
    elif report_scope in ("vdm_isp", "vdm_identities", "sending_identities", "vdm_configuration_sets", "vdm_tenants"):
        cfg_map = {
            "vdm_isp": ("ISP", "ISP Breakdown", "ISP"),
            "vdm_identities": ("EMAIL_IDENTITY", "Sending Identities", "Sending identity"),
            "sending_identities": ("EMAIL_IDENTITY", "Sending Identities", "Sending identity"),
            "vdm_configuration_sets": ("CONFIGURATION_SET", "Configuration Sets", "Configuration set"),
            "vdm_tenants": ("TENANT_NAME", "Tenants", "Tenant"),
        }
        dt_k, s_lbl, hdr_n = cfg_map[report_scope]
        sh_obj, total_cnt = _build_dim_sheet(dt_k, s_lbl, hdr_n)
        sheets.append(sh_obj)
        fname = f"aws_ses_vdm_{report_scope.replace('vdm_', '')}_{start_date}_to_{end_date}.xlsx"
    else:
        sh_obj, total_cnt = _build_msgs_sheet()
        sheets.append(sh_obj)
        fname = _build_ses_report_filename(ctx["dl_label"], ctx["dl_orig"], ctx["date_tag"], "xlsx") if ctx["dl_label"] else f"AWS_SES_Messages_{start_date}_to_{end_date}.xlsx"

    return _build_styled_xlsx(sheets), total_cnt, fname


@app.post("/api/ses-reports/download-xlsx")
async def ses_reports_download_xlsx(request: Request):
    try:
        data = await request.json()
        ctx = await _prepare_ses_download_context(data)
        xlsx_bytes, rec_count, filename = await asyncio.to_thread(_build_ses_vdm_xlsx_workbook, ctx)
        _record_ses_download_history(
            report_date=ctx["date_tag"],
            filename=filename,
            categories=ctx["categories"],
            record_count=rec_count,
            status="Completed",
        )
        return StreamingResponse(
            io.BytesIO(xlsx_bytes),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)


@app.post("/api/ses-reports/download-csv")
async def ses_reports_download_csv(request: Request):
    try:
        data = await request.json()
        ctx = await _prepare_ses_download_context(data)
        report_scope = ctx["report_scope"]
        start_date = ctx["start_date"]
        end_date = ctx["end_date"]
        categories = ctx["categories"]
        date_tag = ctx["date_tag"]
        dl_label = ctx["dl_label"]
        dl_orig = ctx["dl_orig"]

        if ctx["raw_csv_override"]:
            csv_text, rec_count = ctx["raw_csv_override"], ctx["raw_row_count"]
        else:
            csv_text, rec_count = _build_csv_for_scope(
                scope=report_scope,
                start_date=start_date,
                end_date=end_date,
                categories=categories,
                email_filter=ctx["email_filter"],
                message_id_filter=ctx["message_id_filter"],
                region_filter=ctx["region_filter"],
                acct_ids=ctx["acct_ids"],
                acct_labels=ctx["acct_labels"],
                synced_results=ctx["synced_results"],
            )

        if report_scope in ("vdm_insights", "all_bundle"):
            filename = _build_ses_report_filename(dl_label, dl_orig, date_tag, "csv") if dl_label else f"SES_Report_{date_tag}.csv"
        elif report_scope in ("vdm_accounts", "vdm_isp", "vdm_identities", "sending_identities", "vdm_configuration_sets", "vdm_tenants", "vdm_daily_metrics"):
            scope_slug = report_scope.replace("vdm_", "")
            filename = f"aws_ses_vdm_{scope_slug}_{start_date}_to_{end_date}.csv"
        elif report_scope == "send_stats":
            filename = f"aws_ses_send_statistics_{date_tag}.csv"
        elif report_scope == "suppression":
            filename = f"aws_ses_suppression_list_{date_tag}.csv"
        elif report_scope == "identities":
            filename = f"aws_ses_identities_quota_{date_tag}.csv"
        else:
            filename = _build_ses_category_filename(dl_label, dl_orig, date_tag, categories)

        _record_ses_download_history(
            report_date=date_tag,
            filename=filename,
            categories=categories,
            record_count=rec_count,
            status="Completed",
        )
        return StreamingResponse(
            io.BytesIO(csv_text.encode("utf-8")),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except Exception as exc:
        _record_ses_download_history(
            report_date=datetime.now().strftime("%Y-%m-%d"),
            filename="aws_ses_report_error.csv",
            categories=[],
            record_count=0,
            status="Failed",
            error_message=str(exc),
        )
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)


@app.post("/api/ses-reports/download-scope-zip")
async def ses_reports_download_scope_zip(request: Request):
    try:
        data = await request.json()
        start_date = (data.get("start_date") or data.get("from_date") or datetime.now().strftime("%Y-%m-%d")).strip()[:10]
        end_date = (data.get("end_date") or data.get("to_date") or start_date).strip()[:10]
        categories = data.get("categories") if isinstance(data.get("categories"), list) else SES_ALL_CATEGORIES
        email_filter = (data.get("email") or "").strip()
        message_id_filter = (data.get("message_id") or "").strip()
        region_filter = (data.get("region") or "all").strip()
        report_scope = (data.get("report_scope") or "vdm_insights").strip().lower()
        accounts = _dedup_ses_accounts_list(data.get("accounts") if isinstance(data.get("accounts"), list) else [])
        if not accounts:
            accounts = [{"label": "Default_SES", "region": "us-east-1"}]

        scopes = ["vdm_insights", "send_stats", "suppression", "identities", "events"] if report_scope == "all_bundle" else [report_scope]
        date_tag = _format_ses_report_date_token()
        zip_buf = io.BytesIO()
        total_records = 0
        used_names: set[str] = set()

        with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for acc in accounts:
                sync_d = {}
                if acc.get("access_key") and acc.get("secret_key"):
                    sync_d = await asyncio.to_thread(
                        _fetch_aws_ses_account_features,
                        acc,
                        start_date,
                        end_date,
                        bool(acc.get("s3_bucket")),
                        "vdm_insights" in scopes or "events" in scopes,
                        "suppression" in scopes or "events" in scopes,
                        "identities" in scopes,
                    )
                if sync_d and not acc.get("ses_original_account"):
                    alias_v = sync_d.get("account_alias") or sync_d.get("account_id") or ""
                    if alias_v:
                        acc = {**acc, "ses_original_account": alias_v}
                a_ids, a_lbls = await asyncio.to_thread(_collect_account_filters, [acc])
                if sync_d.get("account_id") and sync_d["account_id"] not in a_ids:
                    a_ids.append(sync_d["account_id"])
                acc_lbl = _sanitize_file_token(acc.get("label") or "SES_Account", "SES_Account")
                acc_orig = _sanitize_file_token(_resolve_ses_original_account_name(acc), acc_lbl)

                for sc in scopes:
                    csv_text, cnt = _build_csv_for_scope(
                        scope=sc,
                        start_date=start_date,
                        end_date=end_date,
                        categories=categories,
                        email_filter=email_filter,
                        message_id_filter=message_id_filter,
                        region_filter=region_filter if len(accounts) == 1 else acc.get("region", region_filter),
                        acct_ids=a_ids,
                        acct_labels=a_lbls,
                        synced_results=[sync_d] if sync_d else [],
                    )
                    total_records += cnt
                    fname = f"{acc_lbl}_{acc_orig}_{sc}_{date_tag}.csv"
                    if fname in used_names:
                        fname = f"{acc_lbl}_{acc_orig}_{sc}_{len(used_names) + 1}_{date_tag}.csv"
                    used_names.add(fname)
                    zf.writestr(fname, csv_text.encode("utf-8"))

        zip_name = f"AWS_SES_{report_scope}_{start_date}_to_{end_date}.zip"
        _record_ses_download_history(
            report_date=f"{start_date}..{end_date}",
            filename=zip_name,
            categories=categories,
            record_count=total_records,
            status="Completed",
        )
        zip_buf.seek(0)
        return StreamingResponse(
            zip_buf,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)


@app.post("/api/ses-reports/download-zip")
async def ses_reports_download_zip(request: Request):
    try:
        data = await request.json()
        dates = data.get("dates") if isinstance(data.get("dates"), list) else []
        categories = data.get("categories") if isinstance(data.get("categories"), list) else SES_ALL_CATEGORIES
        email_filter = (data.get("email") or "").strip()
        message_id_filter = (data.get("message_id") or "").strip()
        region_filter = (data.get("region") or "all").strip()

        clean_dates = sorted({str(d).strip()[:10] for d in dates if str(d).strip()})
        if not clean_dates:
            return JSONResponse({"ok": False, "error": "Select or provide at least one date for ZIP export."}, status_code=400)

        zip_buf = io.BytesIO()
        total_records = 0
        with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for d_str in clean_dates:
                day_rows = _query_ses_events(
                    start_date=d_str,
                    end_date=d_str,
                    categories=categories,
                    email_filter=email_filter,
                    message_id_filter=message_id_filter,
                    region_filter=region_filter,
                )
                total_records += len(day_rows)
                csv_name = f"aws_ses_report_{d_str}.csv"
                zf.writestr(csv_name, _build_exact_ses_csv(day_rows).encode("utf-8"))

        zip_filename = f"aws_ses_daily_reports_{clean_dates[0]}_to_{clean_dates[-1]}.zip"
        _record_ses_download_history(
            report_date=f"{clean_dates[0]}..{clean_dates[-1]} ({len(clean_dates)} days)",
            filename=zip_filename,
            categories=categories,
            record_count=total_records,
            status="Completed",
        )
        zip_buf.seek(0)
        return StreamingResponse(
            zip_buf,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_filename}"'},
        )
    except Exception as exc:
        _record_ses_download_history(
            report_date=datetime.now().strftime("%Y-%m-%d"),
            filename="aws_ses_daily_reports_error.zip",
            categories=[],
            record_count=0,
            status="Failed",
            error_message=str(exc),
        )
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)


@app.post("/api/ses-reports/schedule")
async def ses_reports_schedule(request: Request):
    try:
        data = await request.json()
        enabled = 1 if str(data.get("enabled", "false")).lower() == "true" or data.get("enabled") is True else 0
        run_time_ist = (data.get("run_time_ist") or "00:15").strip() or "00:15"
        categories = data.get("categories") if isinstance(data.get("categories"), list) else SES_ALL_CATEGORIES
        region = (data.get("region") or "us-east-1").strip() or "us-east-1"
        run_now = bool(data.get("run_now"))

        conn = sqlite3.connect(DB_PATH)
        existing = conn.execute("SELECT id FROM ses_auto_schedule ORDER BY id DESC LIMIT 1").fetchone()
        now_str = datetime.now().strftime("%Y-%m-%d %I:%M:%S %p")
        last_status = "Enabled (Daily IST)" if enabled else "Disabled"

        if run_now:
            today_str = datetime.now().strftime("%Y-%m-%d")
            day_rows = _query_ses_events(
                start_date=today_str,
                end_date=today_str,
                categories=categories,
                region_filter=region,
            )
            snap_name = f"aws_ses_auto_{today_str}.csv"
            _record_ses_download_history(
                report_date=today_str,
                filename=snap_name,
                categories=categories,
                record_count=len(day_rows),
                status="Auto-Generated",
            )
            last_status = f"Generated {snap_name} ({len(day_rows)} rows)"

        if existing:
            conn.execute(
                """
                UPDATE ses_auto_schedule
                SET enabled = ?, run_time_ist = ?, categories_json = ?, region = ?, last_run_at = ?, last_status = ?
                WHERE id = ?
                """,
                (enabled, run_time_ist, json.dumps(categories), region, now_str, last_status, existing[0]),
            )
        else:
            conn.execute(
                """
                INSERT INTO ses_auto_schedule
                (enabled, run_time_ist, categories_json, region, last_run_at, last_status)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (enabled, run_time_ist, json.dumps(categories), region, now_str, last_status),
            )
        conn.commit()
        conn.close()

        return {
            "ok": True,
            "schedule": {
                "enabled": enabled,
                "run_time_ist": run_time_ist,
                "categories_json": json.dumps(categories),
                "region": region,
                "last_run_at": now_str,
                "last_status": last_status,
            },
        }
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)


@app.post("/api/ses-reports/generate")
async def ses_reports_generate(request: Request):
    try:
        data = await request.json()
        accounts = data.get("accounts") if isinstance(data.get("accounts"), list) else []
        if not accounts:
            accounts = [{
                "label": data.get("ses_account_label") or "Default SES Account",
                "ses_original_account": data.get("ses_original_account") or "",
                "access_key": data.get("aws_access_key") or "",
                "secret_key": data.get("aws_secret_key") or "",
                "region": data.get("aws_region") or data.get("region") or "us-east-1",
            }]

        from_date = (data.get("from_date") or data.get("start_date") or datetime.now().strftime("%Y-%m-%d")).strip()[:10]
        to_date = (data.get("to_date") or data.get("end_date") or from_date).strip()[:10]
        if from_date > to_date:
            return JSONResponse({"ok": False, "error": "From Date cannot be later than To Date."}, status_code=400)

        categories = data.get("categories") if isinstance(data.get("categories"), list) else list(SES_ALL_CATEGORIES)
        dashboard_account_name = (
            data.get("dashboard_account_name")
            or DEFAULT_ADMIN_USER.get("display_name")
            or "Super_Admin"
        ).strip()
        email_filter = (data.get("email") or "").strip()
        message_id_filter = (data.get("message_id") or "").strip()
        allow_duplicate = bool(data.get("allow_duplicate"))
        report_scope = (data.get("report_scope") or "vdm_insights").strip().lower()
        sync_aws = data.get("sync_aws", True) is not False

        # Deduplicate accounts in case browser storage contains repeated entries
        dedup_accounts = []
        seen_acc_keys = set()
        for acc in accounts:
            acc_d = acc if isinstance(acc, dict) else {}
            ak_v = (acc_d.get("access_key") or "").strip()
            reg_v = _normalize_aws_region(acc_d.get("region") or "us-east-1")
            lbl_v = (acc_d.get("label") or "").strip().lower()
            acc_key = f"{ak_v}|{reg_v}" if ak_v else f"lbl:{lbl_v}|{reg_v}"
            if acc_key in seen_acc_keys:
                continue
            seen_acc_keys.add(acc_key)
            dedup_accounts.append(acc_d)
        accounts = dedup_accounts

        req_sig = hashlib.sha256(
            f"{report_scope}|{from_date}|{to_date}|{email_filter}|{message_id_filter}|{','.join(sorted(seen_acc_keys))}".encode("utf-8")
        ).hexdigest()
        with _SES_GEN_LOCK:
            if req_sig in _SES_INFLIGHT_SIGS:
                reports, schedules = _fetch_generated_reports_and_schedules()
                return {
                    "ok": True,
                    "generated": [],
                    "reports": reports,
                    "schedules": schedules,
                    "deduplicated": True,
                }
            _SES_INFLIGHT_SIGS.add(req_sig)

        try:
            scopes_to_run = (
                ["vdm_insights", "send_stats", "suppression", "identities", "events"]
                if report_scope == "all_bundle"
                else [report_scope]
            )

            generated = []
            for acc_dict in accounts:
                prefetched_sync = None
                if sync_aws and (acc_dict.get("access_key") or "").strip() and (acc_dict.get("secret_key") or "").strip():
                    prefetched_sync = await asyncio.to_thread(
                        _fetch_aws_ses_account_features,
                        acc_dict,
                        from_date,
                        to_date,
                        bool((acc_dict.get("s3_bucket") or "").strip()),
                    )
                for sc in scopes_to_run:
                    res = await asyncio.to_thread(
                        _execute_single_account_report,
                        acc_dict,
                        from_date,
                        to_date,
                        categories,
                        dashboard_account_name,
                        email_filter,
                        message_id_filter,
                        allow_duplicate,
                        sc,
                        sync_aws,
                        prefetched_sync,
                    )
                    generated.append(res)
                    _record_ses_download_history(
                        report_date=f"{from_date}..{to_date}",
                        filename=res["filename"],
                        categories=categories,
                        record_count=res["record_count"],
                        status=res["status"],
                        error_message=res["error_message"],
                    )

            reports, schedules = _fetch_generated_reports_and_schedules()
            return {
                "ok": True,
                "generated": generated,
                "reports": reports,
                "schedules": schedules,
            }
        finally:
            with _SES_GEN_LOCK:
                _SES_INFLIGHT_SIGS.discard(req_sig)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Report generation failed: {exc}"}, status_code=500)


@app.post("/api/ses-reports/retry-failed")
async def ses_reports_retry_failed(request: Request):
    try:
        data = await request.json()
        report_ids = data.get("report_ids") if isinstance(data.get("report_ids"), list) else []
        req_accounts = data.get("accounts") if isinstance(data.get("accounts"), list) else []
        dashboard_account_name = (
            data.get("dashboard_account_name")
            or DEFAULT_ADMIN_USER.get("display_name")
            or "Super_Admin"
        ).strip()

        saved_ses_accs = _load_saved_accounts_grouped().get("ses", [])
        all_known_accs = [a for a in (req_accounts + saved_ses_accs) if isinstance(a, dict)]

        def _match_acc(label_val: str, reg_val: str, orig_val: str) -> dict:
            lw = (label_val or "").strip().lower()
            rw = _normalize_aws_region(reg_val or "us-east-1")
            ow = (orig_val or "").strip().lower()
            for cand in all_known_accs:
                cl = (cand.get("label") or "").strip().lower()
                cr = _normalize_aws_region(cand.get("region") or "us-east-1")
                co = (cand.get("ses_original_account") or "").strip().lower()
                if (cand.get("access_key") and cand.get("secret_key")) and ((lw and cl == lw and cr == rw) or (ow and co == ow and cr == rw)):
                    return cand
            return {
                "label": label_val or "SES Account",
                "ses_original_account": orig_val or "",
                "region": rw,
            }

        scope_by_type = {
            "SES_Message_Insights": "vdm_insights",
            "SES_Send_Statistics": "send_stats",
            "SES_Suppression_List": "suppression",
            "SES_Identities_Quota": "identities",
        }

        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        if report_ids:
            q_marks = ",".join("?" for _ in report_ids)
            targets = [
                dict(r)
                for r in conn.execute(
                    f"SELECT * FROM ses_generated_reports WHERE id IN ({q_marks})",
                    [int(x) for x in report_ids if str(x).isdigit()],
                ).fetchall()
            ]
        else:
            targets = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM ses_generated_reports WHERE status = 'Failed' ORDER BY id ASC"
                ).fetchall()
            ]
        conn.close()

        retried = []
        for item in targets:
            cats = json.loads(item.get("categories_json") or "[]") or list(SES_ALL_CATEGORIES)
            acc_obj = _match_acc(
                item.get("ses_account_label") or "",
                item.get("region") or "us-east-1",
                item.get("ses_original_account") or "",
            )
            sc = scope_by_type.get(str(item.get("report_type") or ""), "events")
            res = await asyncio.to_thread(
                _execute_single_account_report,
                acc_obj,
                item.get("from_date") or datetime.now().strftime("%Y-%m-%d"),
                item.get("to_date") or datetime.now().strftime("%Y-%m-%d"),
                cats,
                dashboard_account_name,
                "",
                "",
                True,
                sc,
                True,
            )
            retried.append(res)

        reports, schedules = _fetch_generated_reports_and_schedules()
        return {"ok": True, "retried": retried, "reports": reports, "schedules": schedules}
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Retry failed: {exc}"}, status_code=500)


@app.get("/api/ses-reports/preview/{report_id}")
async def ses_reports_preview(report_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM ses_generated_reports WHERE id = ?", (report_id,)).fetchone()
    conn.close()
    if not row:
        return JSONResponse({"ok": False, "error": "Report not found."}, status_code=404)

    csv_text = row["csv_content"] or ""
    parsed_rows = list(csv.DictReader(io.StringIO(csv_text))) if csv_text.strip() else []
    first_hdrs = list(parsed_rows[0].keys()) if parsed_rows else (
        [h.strip() for h in csv_text.splitlines()[0].split(",")] if csv_text.strip() else SES_REPORT_CSV_COLUMNS
    )
    return {
        "ok": True,
        "report": {
            "id": row["id"],
            "filename": row["filename"],
            "ses_account_label": row["ses_account_label"],
            "ses_original_account": row["ses_original_account"],
            "dashboard_account_name": row["dashboard_account_name"],
            "from_date": row["from_date"],
            "to_date": row["to_date"],
            "status": row["status"],
            "record_count": row["record_count"],
        },
        "headers": first_hdrs,
        "preview_rows": parsed_rows[:100],
        "raw_csv_preview": "\n".join(csv_text.splitlines()[:50]),
    }


@app.get("/api/ses-reports/file/{report_id}")
async def ses_reports_file(report_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM ses_generated_reports WHERE id = ?", (report_id,)).fetchone()
    conn.close()
    if not row:
        return JSONResponse({"ok": False, "error": "Report not found."}, status_code=404)

    fname = row["filename"] or f"aws_ses_report_{report_id}.csv"
    body = row["csv_content"] if row["csv_content"] else _build_exact_ses_csv([])
    return StreamingResponse(
        io.BytesIO(body.encode("utf-8")),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.post("/api/ses-reports/bulk-zip")
async def ses_reports_bulk_zip(request: Request):
    try:
        data = await request.json()
        report_ids = data.get("report_ids") if isinstance(data.get("report_ids"), list) else []
        clean_ids = [int(x) for x in report_ids if str(x).isdigit()]

        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        if clean_ids:
            q_marks = ",".join("?" for _ in clean_ids)
            rows = [
                dict(r)
                for r in conn.execute(
                    f"SELECT * FROM ses_generated_reports WHERE id IN ({q_marks}) ORDER BY id ASC",
                    clean_ids,
                ).fetchall()
            ]
        else:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM ses_generated_reports WHERE status = 'Success' ORDER BY id DESC LIMIT 50"
                ).fetchall()
            ]
        conn.close()

        if not rows:
            return JSONResponse({"ok": False, "error": "No generated reports selected for ZIP download."}, status_code=400)

        zip_buf = io.BytesIO()
        total_recs = 0
        used_names = set()
        with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for r in rows:
                fname = r.get("filename") or f"aws_ses_report_{r.get('id')}.csv"
                if fname in used_names:
                    stem, dot, ext = fname.rpartition(".")
                    fname = f"{stem}_{r.get('id')}.{ext}" if dot else f"{fname}_{r.get('id')}"
                used_names.add(fname)
                content = r.get("csv_content") or _build_exact_ses_csv([])
                total_recs += int(r.get("record_count") or 0)
                zf.writestr(fname, content.encode("utf-8"))

        zip_name = f"AWS_SES_Reports_Bundle_{datetime.now().strftime('%Y-%m-%d')}.zip"
        _record_ses_download_history(
            report_date=datetime.now().strftime("%Y-%m-%d"),
            filename=zip_name,
            categories=list(SES_ALL_CATEGORIES),
            record_count=total_recs,
            status="Completed",
        )
        zip_buf.seek(0)
        return StreamingResponse(
            zip_buf,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)


@app.get("/api/ses-reports/email-settings")
async def ses_reports_get_email_settings():
    cfg = _get_ses_email_settings_from_db()
    return {
        "ok": True,
        "settings": {
            "mode": cfg["mode"],
            "from_email": cfg["from_email"],
            "smtp_host": cfg["smtp_host"],
            "smtp_port": cfg["smtp_port"],
            "smtp_user": cfg["smtp_user"],
            "has_smtp_pass": bool(cfg["smtp_pass"]),
            "use_ssl": cfg["use_ssl"],
            "updated_at": cfg["updated_at"],
            "env_smtp_configured": bool((os.environ.get("SES_REPORT_SMTP_HOST") or os.environ.get("SMTP_HOST") or "").strip()),
        },
    }


@app.post("/api/ses-reports/email-settings")
async def ses_reports_save_email_settings(request: Request):
    try:
        data = await request.json()
        cur = _get_ses_email_settings_from_db()
        mode = str(data.get("mode") or cur["mode"] or "auto").strip().lower()
        if mode not in ("auto", "aws_ses", "smtp"):
            mode = "auto"
        from_email = str(data.get("from_email") or "").strip()
        smtp_host = str(data.get("smtp_host") or "").strip()
        try:
            smtp_port = int(data.get("smtp_port") or 587)
        except Exception:
            smtp_port = 587
        smtp_user = str(data.get("smtp_user") or "").strip()
        raw_pass = data.get("smtp_pass")
        smtp_pass = str(raw_pass) if (raw_pass is not None and str(raw_pass) != "") else ("" if data.get("clear_pass") else cur["smtp_pass"])
        use_ssl = 1 if (bool(data.get("use_ssl")) or smtp_port == 465) else 0
        now_str = datetime.now().strftime("%Y-%m-%d %I:%M:%S %p")

        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            """
            INSERT INTO ses_email_settings (id, mode, from_email, smtp_host, smtp_port, smtp_user, smtp_pass, use_ssl, updated_at)
            VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                mode = excluded.mode,
                from_email = excluded.from_email,
                smtp_host = excluded.smtp_host,
                smtp_port = excluded.smtp_port,
                smtp_user = excluded.smtp_user,
                smtp_pass = excluded.smtp_pass,
                use_ssl = excluded.use_ssl,
                updated_at = excluded.updated_at
            """,
            (mode, from_email, smtp_host, smtp_port, smtp_user, smtp_pass, use_ssl, now_str),
        )
        conn.commit()
        conn.close()
        return {"ok": True, "message": "Mail & SMTP settings saved in dashboard database.", "updated_at": now_str}
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)


@app.post("/api/ses-reports/send-email")
async def ses_reports_send_email(request: Request):
    try:
        data = await request.json()
        report_ids = [int(x) for x in (data.get("report_ids") or []) if str(x).isdigit()]
        raw_emails = str(data.get("recipients") or data.get("emails") or "")
        recipients = [e.strip() for e in raw_emails.replace(",", "\n").replace(";", "\n").splitlines() if e.strip()]
        accounts = data.get("accounts") if isinstance(data.get("accounts"), list) else []
        from_email = str(data.get("from_email") or "").strip()

        if not recipients:
            return JSONResponse({"ok": False, "error": "Enter at least one recipient email address."}, status_code=400)
        if not report_ids:
            return JSONResponse({"ok": False, "error": "Select at least one generated report to email."}, status_code=400)

        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        q_marks = ",".join("?" for _ in report_ids)
        rows = [
            dict(r)
            for r in conn.execute(
                f"SELECT * FROM ses_generated_reports WHERE id IN ({q_marks})",
                report_ids,
            ).fetchall()
        ]
        conn.close()

        if not rows:
            return JSONResponse({"ok": False, "error": "Selected reports were not found."}, status_code=404)

        attachments = []
        used_att_names = set()
        for r in rows:
            fname = r["filename"] or f"SES_Report_{r['id']}.csv"
            if fname in used_att_names:
                stem, dot, ext = fname.rpartition(".")
                fname = f"{stem}_{r['id']}.{ext}" if dot else f"{fname}_{r['id']}"
            used_att_names.add(fname)
            empty_fallback = (
                _build_vdm_insights_csv([])
                if str(r.get("report_type") or "") == "SES_Message_Insights"
                else _build_exact_ses_csv([])
            )
            attachments.append((fname, (r["csv_content"] or empty_fallback).encode("utf-8")))

        subject = f"AWS SES Reports ({len(attachments)} file(s)) — {_format_ses_report_date_token()}"
        body_lines = [
            "Attached are the selected AWS SES report CSV files from Operations Control Center:",
            "",
        ] + [
            f"- {fname} ({r['ses_account_label']}, {r['from_date']} to {r['to_date']}, {r['record_count']} records)"
            for (fname, _), r in zip(attachments, rows)
        ]

        ok, msg = await asyncio.to_thread(
            _deliver_report_email,
            recipients,
            subject,
            "\n".join(body_lines),
            attachments,
            accounts,
            from_email,
        )
        return {
            "ok": ok,
            "message": f"Sent {len(attachments)} selected report(s) ({', '.join(a[0] for a in attachments)}) — {msg}." if ok else msg,
            "sent_count": len(attachments) if ok else 0,
            "filenames": [a[0] for a in attachments],
            "error": "" if ok else msg,
        }
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)


@app.get("/api/ses-reports/schedules")
async def ses_reports_list_schedules():
    reports, schedules = _fetch_generated_reports_and_schedules()
    return {"ok": True, "reports": reports, "schedules": schedules}


@app.post("/api/ses-reports/schedules")
async def ses_reports_upsert_schedule(request: Request):
    try:
        data = await request.json()
        sched_id = data.get("id")
        accounts = data.get("accounts") if isinstance(data.get("accounts"), list) else []
        dashboard_account_name = (
            data.get("dashboard_account_name")
            or DEFAULT_ADMIN_USER.get("display_name")
            or "Super_Admin"
        ).strip()
        from_date = (data.get("from_date") or datetime.now().strftime("%Y-%m-%d")).strip()[:10]
        to_date = (data.get("to_date") or from_date).strip()[:10]
        schedule_date = (data.get("schedule_date") or datetime.now().strftime("%Y-%m-%d")).strip()[:10]
        time_12h = (data.get("time_12h") or "12:15 AM").strip()
        frequency = (data.get("frequency") or "Daily").strip()
        if frequency not in ("Daily", "Weekly", "Monthly"):
            frequency = "Daily"
        report_scope = (data.get("report_scope") or "vdm_insights").strip().lower()
        if report_scope not in ("vdm_insights", "events", "send_stats", "suppression", "identities", "all_bundle"):
            report_scope = "vdm_insights"
        categories = data.get("categories") if isinstance(data.get("categories"), list) else list(SES_ALL_CATEGORIES)
        recipient_emails = (data.get("recipient_emails") or "").strip()
        auto_email = 1 if data.get("auto_email") is not False else 0
        paused = 1 if data.get("paused") is True else 0
        run_now = bool(data.get("run_now"))

        conn = sqlite3.connect(DB_PATH)
        now_str = datetime.now().strftime("%Y-%m-%d %I:%M:%S %p")
        last_status = "Paused" if paused else f"Active ({frequency} @ {time_12h})"

        if sched_id and str(sched_id).isdigit():
            conn.execute(
                """
                UPDATE ses_report_schedules
                SET accounts_json = ?, dashboard_account_name = ?, from_date = ?, to_date = ?,
                    schedule_date = ?, time_12h = ?, frequency = ?, categories_json = ?,
                    recipient_emails = ?, auto_email = ?, paused = ?, last_run_at = ?, last_status = ?,
                    report_scope = ?
                WHERE id = ?
                """,
                (
                    json.dumps(accounts),
                    dashboard_account_name,
                    from_date,
                    to_date,
                    schedule_date,
                    time_12h,
                    frequency,
                    json.dumps(categories),
                    recipient_emails,
                    auto_email,
                    paused,
                    now_str,
                    last_status,
                    report_scope,
                    int(sched_id),
                ),
            )
            saved_id = int(sched_id)
        else:
            cur = conn.execute(
                """
                INSERT INTO ses_report_schedules
                (created_at, accounts_json, dashboard_account_name, from_date, to_date,
                 schedule_date, time_12h, frequency, categories_json, recipient_emails,
                 auto_email, paused, last_run_at, last_status, report_scope)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_str,
                    json.dumps(accounts),
                    dashboard_account_name,
                    from_date,
                    to_date,
                    schedule_date,
                    time_12h,
                    frequency,
                    json.dumps(categories),
                    recipient_emails,
                    auto_email,
                    paused,
                    now_str,
                    last_status,
                    report_scope,
                ),
            )
            saved_id = cur.lastrowid
        conn.commit()
        conn.close()

        gen_list = []
        email_note = ""
        if run_now and not paused:
            scopes_run = ["vdm_insights", "send_stats", "suppression", "identities", "events"] if report_scope == "all_bundle" else [report_scope]
            for acc in (accounts or [{}]):
                for sc in scopes_run:
                    res = await asyncio.to_thread(
                        _execute_single_account_report,
                        acc if isinstance(acc, dict) else {},
                        from_date,
                        to_date,
                        categories,
                        dashboard_account_name,
                        "",
                        "",
                        True,
                        sc,
                        True,
                    )
                    gen_list.append(res)
            if auto_email and recipient_emails:
                recips = [e.strip() for e in recipient_emails.replace(",", "\n").splitlines() if e.strip()]
                conn = sqlite3.connect(DB_PATH)
                conn.row_factory = sqlite3.Row
                atts = []
                for g in gen_list:
                    r_db = conn.execute("SELECT filename, csv_content FROM ses_generated_reports WHERE id = ?", (g["id"],)).fetchone()
                    if r_db:
                        atts.append((r_db["filename"], (r_db["csv_content"] or _build_exact_ses_csv([])).encode("utf-8")))
                conn.close()
                _, msg_m = _deliver_report_email(
                    recips,
                    f"Scheduled AWS SES Reports ({frequency}) — {schedule_date}",
                    f"Automated {frequency} AWS SES reports generated at {time_12h}.",
                    atts,
                    ses_accounts=accounts,
                )
                email_note = f" | Email: {msg_m}"
            conn = sqlite3.connect(DB_PATH)
            conn.execute(
                "UPDATE ses_report_schedules SET last_run_at = ?, last_status = ? WHERE id = ?",
                (now_str, f"Generated {len(gen_list)} report(s){email_note}", saved_id),
            )
            conn.commit()
            conn.close()

        reports, schedules = _fetch_generated_reports_and_schedules()
        return {"ok": True, "schedule_id": saved_id, "reports": reports, "schedules": schedules}
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)


@app.patch("/api/ses-reports/schedules/{schedule_id}")
async def ses_reports_patch_schedule(schedule_id: int, request: Request):
    try:
        data = await request.json()
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM ses_report_schedules WHERE id = ?", (schedule_id,)).fetchone()
        if not row:
            conn.close()
            return JSONResponse({"ok": False, "error": "Schedule not found."}, status_code=404)

        cur_paused = int(row["paused"] or 0)
        new_paused = (1 - cur_paused) if data.get("toggle_pause") else (1 if data.get("paused") else 0)
        freq = (data.get("frequency") or row["frequency"] or "Daily").strip()
        time_12h = (data.get("time_12h") or row["time_12h"] or "12:15 AM").strip()
        sched_date = (data.get("schedule_date") or row["schedule_date"] or "").strip()
        recips = data.get("recipient_emails") if "recipient_emails" in data else row["recipient_emails"]
        new_status = "Paused" if new_paused else f"Active ({freq} @ {time_12h})"

        conn.execute(
            """
            UPDATE ses_report_schedules
            SET paused = ?, frequency = ?, time_12h = ?, schedule_date = ?, recipient_emails = ?, last_status = ?
            WHERE id = ?
            """,
            (new_paused, freq, time_12h, sched_date, recips, new_status, schedule_id),
        )
        conn.commit()
        conn.close()

        reports, schedules = _fetch_generated_reports_and_schedules()
        return {"ok": True, "reports": reports, "schedules": schedules}
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)


@app.delete("/api/ses-reports/generated/{report_id}")
async def ses_reports_delete_generated(report_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM ses_generated_reports WHERE id = ?", (report_id,))
    conn.commit()
    conn.close()
    reports, schedules = _fetch_generated_reports_and_schedules()
    return {"ok": True, "reports": reports, "schedules": schedules}


@app.delete("/api/ses-reports/schedules/{schedule_id}")
async def ses_reports_delete_schedule(schedule_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM ses_report_schedules WHERE id = ?", (schedule_id,))
    conn.commit()
    conn.close()
    reports, schedules = _fetch_generated_reports_and_schedules()
    return {"ok": True, "reports": reports, "schedules": schedules}


# ==========================================
# BACKGROUND ASYNCIO LOOP FOR SES SCHEDULES
# ==========================================
import asyncio


def _now_ist() -> datetime:
    return datetime.now(timezone(timedelta(hours=5, minutes=30)))


def _parse_time_12h_to_hm(time_12h: str) -> Tuple[int, int]:
    raw = (time_12h or "12:15 AM").strip().upper()
    m = re.match(r"^(\d{1,2}):(\d{2})(?::\d{2})?\s*(AM|PM)?$", raw)
    if not m:
        return 0, 15
    hr = int(m.group(1))
    mn = int(m.group(2))
    ampm = m.group(3)
    if ampm == "AM":
        if hr == 12:
            hr = 0
    elif ampm == "PM":
        if hr != 12:
            hr += 12
    return hr % 24, mn % 60


def _is_schedule_due_ist(sched: dict, now_ist: datetime) -> bool:
    if int(sched.get("paused") or 0) == 1:
        return False

    target_hr, target_mn = _parse_time_12h_to_hm(str(sched.get("time_12h") or "12:15 AM"))
    if now_ist.hour != target_hr or now_ist.minute != target_mn:
        return False

    today_str = now_ist.strftime("%Y-%m-%d")
    freq = (sched.get("frequency") or "Daily").strip()
    sched_date_str = (sched.get("schedule_date") or "").strip()[:10]

    if sched_date_str and today_str < sched_date_str:
        return False

    if freq == "Weekly" and sched_date_str:
        try:
            anchor = datetime.strptime(sched_date_str, "%Y-%m-%d").date()
            if anchor.weekday() != now_ist.date().weekday():
                return False
        except Exception:
            pass
    elif freq == "Monthly" and sched_date_str:
        try:
            anchor = datetime.strptime(sched_date_str, "%Y-%m-%d").date()
            if anchor.day != now_ist.day:
                return False
        except Exception:
            pass

    last_run_at = str(sched.get("last_run_at") or "").strip()
    current_slot_prefix = f"{today_str} {now_ist.strftime('%I:%M')}"
    if last_run_at.startswith(current_slot_prefix):
        return False

    return True


def _run_due_ses_schedules_once(now_ist: Optional[datetime] = None) -> int:
    ist_dt = now_ist or _now_ist()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    schedules = [dict(s) for s in conn.execute("SELECT * FROM ses_report_schedules WHERE paused = 0 ORDER BY id ASC").fetchall()]
    conn.close()

    triggered = 0
    for sched in schedules:
        if not _is_schedule_due_ist(sched, ist_dt):
            continue

        triggered += 1
        sid = sched["id"]
        now_display = ist_dt.strftime("%Y-%m-%d %I:%M:%S %p")
        today_str = ist_dt.strftime("%Y-%m-%d")
        freq = sched.get("frequency") or "Daily"
        # Rolling window for recurring schedules: Daily covers today, Weekly covers last 7d, Monthly covers last 30d
        if freq == "Weekly":
            from_date = (ist_dt - timedelta(days=6)).strftime("%Y-%m-%d")
            to_date = today_str
        elif freq == "Monthly":
            from_date = (ist_dt - timedelta(days=29)).strftime("%Y-%m-%d")
            to_date = today_str
        else:
            from_date = today_str
            to_date = today_str
        dash_acct = sched.get("dashboard_account_name") or "Super_Admin"
        report_scope = (sched.get("report_scope") or "vdm_insights").strip().lower()
        auto_email = int(sched.get("auto_email") or 0) == 1
        recipient_emails = str(sched.get("recipient_emails") or "").strip()

        try:
            accounts = json.loads(sched.get("accounts_json") or "[]")
        except Exception:
            accounts = []
        if not accounts:
            accounts = _load_saved_accounts_grouped().get("ses", []) or [{"label": "Default SES Account", "region": "us-east-1"}]

        try:
            categories = json.loads(sched.get("categories_json") or "[]")
        except Exception:
            categories = list(SES_ALL_CATEGORIES)
        if not categories:
            categories = list(SES_ALL_CATEGORIES)

        scopes_run = ["vdm_insights", "send_stats", "suppression", "identities", "events"] if report_scope == "all_bundle" else [report_scope]
        gen_list = []
        for acc in accounts:
            for sc in scopes_run:
                res = _execute_single_account_report(
                    acc_obj=acc if isinstance(acc, dict) else {},
                    from_date=from_date,
                    to_date=to_date,
                    categories=categories,
                    dashboard_account_name=dash_acct,
                    allow_duplicate=True,
                    report_scope=sc,
                    sync_aws=True,
                )
                gen_list.append(res)
                _record_ses_download_history(
                    report_date=f"{from_date}..{to_date}",
                    filename=res["filename"],
                    categories=categories,
                    record_count=res["record_count"],
                    status=res["status"],
                    error_message=res["error_message"],
                )

        email_note = ""
        if auto_email and recipient_emails:
            recips = [e.strip() for e in recipient_emails.replace(",", "\n").replace(";", "\n").splitlines() if e.strip()]
            db_c = sqlite3.connect(DB_PATH)
            db_c.row_factory = sqlite3.Row
            atts = []
            for g in gen_list:
                r_db = db_c.execute("SELECT filename, csv_content FROM ses_generated_reports WHERE id = ?", (g["id"],)).fetchone()
                if r_db:
                    atts.append((r_db["filename"], (r_db["csv_content"] or _build_exact_ses_csv([])).encode("utf-8")))
            db_c.close()
            _, msg_m = _deliver_report_email(
                recips,
                f"Automated AWS SES Reports ({freq}) — {today_str}",
                f"Automated {freq} AWS SES reports generated on {now_display} IST.",
                atts,
                ses_accounts=accounts,
            )
            email_note = f" | Email: {msg_m}"

        db_u = sqlite3.connect(DB_PATH)
        db_u.execute(
            "UPDATE ses_report_schedules SET last_run_at = ?, last_status = ? WHERE id = ?",
            (now_display, f"Auto-Ran ({len(gen_list)} report(s)){email_note}", sid),
        )
        db_u.commit()
        db_u.close()

    return triggered


_ses_sched_task: Optional[asyncio.Task] = None


async def _ses_schedule_background_loop():
    while True:
        try:
            await asyncio.to_thread(_run_due_ses_schedules_once)
        except Exception:
            pass
        await asyncio.sleep(30)


@app.on_event("startup")
async def _start_occ_background_workers():
    global _ses_sched_task
    init_db()
    if _ses_sched_task is None or _ses_sched_task.done():
        _ses_sched_task = asyncio.create_task(_ses_schedule_background_loop())


@app.on_event("shutdown")
async def _stop_occ_background_workers():
    global _ses_sched_task
    if _ses_sched_task and not _ses_sched_task.done():
        _ses_sched_task.cancel()
        try:
            await _ses_sched_task
        except asyncio.CancelledError:
            pass


# ==========================================
# S3 ADDRESS POOLS, CATALOG & DEPLOYMENT
# ==========================================
COUNTRY_ADDRESS_POOL = {
    "india": [
        "Smartworks, Building No. 3A & 3B, Raheja Mindspace, HUDA Techno Enclave, HITEC City, Hyderabad, Telangana 500081",
        "Awfis Madhapur, Survey No. 64, HITEC City Main Road, Madhapur, Hyderabad, Telangana 500081",
        "91springboard Kavuri Hills, Phase II, Jubilee Hills, Hyderabad, Telangana 500033",
        "Regus Mid Town Plaza, Road No. 1, Banjara Hills, Hyderabad, Telangana 500034",
        "The Executive Centre, Level 1, Salarpuria Sattva Knowledge City, HITEC City, Hyderabad, Telangana 500081",
        "WeWork Raheja Mindspace, Building No. 9, Mindspace-Madhapur Road, HITEC City, Hyderabad, Telangana 500081",
        "WeWork Krishe Emerald, Kondapur Main Road, Laxmi Cyber City, HITEC City, Hyderabad, Telangana 500084",
        "315Work Avenue, 22 Hosur Road, Adugodi, Bengaluru, Karnataka 560095",
        "315Work Avenue, 135 1st Cross Road, Koramangala 5th Block, Bengaluru, Karnataka 560034",
        "Smartworks Global Technology Park, Outer Ring Road, Bellandur, Bengaluru, Karnataka 560103",
        "Awfis Prestige Shantiniketan, Whitefield Main Road, Bengaluru, Karnataka 560048",
        "Regus UB City, Level 14 & 15, Concorde Towers, Vittal Mallya Road, Bengaluru, Karnataka 560001",
        "WeWork Galaxy, 43 Residency Road, Shanthala Nagar, Ashok Nagar, Bengaluru, Karnataka 560025",
        "WeWork Embassy TechVillage, Outer Ring Road, Devarabeesanahalli, Bengaluru, Karnataka 560103",
        "Smartworks Fleet House, Marol Naka, Andheri-Kurla Road, Andheri East, Mumbai, Maharashtra 400059",
        "Regus One BKC, Level 8, Bandra Kurla Complex, Bandra East, Mumbai, Maharashtra 400051",
        "Awfis Peninsula Corporate Park, Senapati Bapat Marg, Lower Parel, Mumbai, Maharashtra 400013",
        "WeWork BKC C20, G Block BKC, Bandra Kurla Complex, Bandra East, Mumbai, Maharashtra 400051",
        "WeWork Chromium, Jogeshwari-Vikhroli Link Road, Powai, Mumbai, Maharashtra 400076",
        "Smartworks Amar Madhuban Tech Park, Baner Road, Pune, Maharashtra 411045",
        "WeWork Eleven West, Pan Card Club Road, Baner, Pune, Maharashtra 411045",
        "Smartworks Vardhman Trade Centre, Unit No. 305-310, Nehru Place, New Delhi 110019",
        "Smartworks DLF Commercial Building, Block 3, Zone 6, DLF Phase 5, Gurugram, Haryana 122002",
        "Regus Vatika Atrium, Block B, Golf Course Road, Sector 53, Gurugram, Haryana 122002",
        "WeWork HQ27, B-660, Sushant Lok Phase I, Sector 27, Gurugram, Haryana 122009",
        "WeWork Berger Delhi One, C-001/A2, Sector 16B, Noida, Uttar Pradesh 201301",
        "Regus Olympia Tech Park, Level 2, Guindy Industrial Estate, Chennai, Tamil Nadu 600032",
        "Regus Westgate, 5th Floor, D Block, Near YMCA Club, SG Road, Ahmedabad, Gujarat 380015",
    ],
    "united_states": [
        "Industrious Bryant Park, 1065 Avenue of the Americas, New York, NY 10018",
        "Regus Chrysler Building, 405 Lexington Ave, Floor 26, New York, NY 10174",
        "Spaces Hudson Yards, 315 W 36th St, New York, NY 10018",
        "WeWork 511 5th Ave, New York, NY 10017",
        "WeWork 1450 Broadway, New York, NY 10018",
        "Industrious Financial District, 50 California St, Suite 1500, San Francisco, CA 94111",
        "Regus Embarcadero Center, 4 Embarcadero Center, Suite 1400, San Francisco, CA 94111",
        "WeWork 548 Market St, San Francisco, CA 94104",
        "Industrious Downtown Austin, 200 W 6th St, Suite 1700, Austin, TX 78701",
        "WeWork 600 Congress Ave, Austin, TX 78701",
        "Industrious Fulton Market, 167 N Green St, Chicago, IL 60607",
        "Regus Willis Tower, 233 S Wacker Dr, Suite 4400, Chicago, IL 60606",
        "WeWork 333 N Green St, Chicago, IL 60607",
        "Industrious Downtown Seattle, 500 Union St, Suite 900, Seattle, WA 98101",
        "Regus Penn Field, 1701 Pennsylvania Ave NW, Suite 200, Washington, D.C. 20006",
        "WeWork 10 York Road, Washington, D.C. 20001",
        "Spaces Brickell, 1221 Brickell Ave, Suite 900, Miami, FL 33131",
        "Regus Century City, 1875 Century Park East, Suite 600, Los Angeles, CA 90067",
    ],
    "united_kingdom": [
        "Regus 20 Red Lion Street, Holborn, London WC1R 4PJ",
        "Spaces Oxford Street, 77 Oxford Street, Soho, London W1D 2ES",
        "The Office Group (TOG) 25 Eccleston Place, Victoria, London SW1W 9NF",
        "Mindspace Shoreditch, 9 Appold Street, London EC2A 2AP",
        "WeWork 10 York Road, South Bank, London SE1 7ND",
        "WeWork 2 Minster Court, Mincing Lane, London EC3R 7BB",
        "WeWork 123 Buckingham Palace Road, Victoria, London SW1W 9SH",
        "Regus Spinningfields, 1 Hardman Square, Manchester M3 3EB",
        "Spaces Peter House, Oxford Street, Manchester M1 5AN",
        "WeWork Spinningfields, Manchester M3 3EB",
        "Regus Victoria Square, 1 Victoria Square, Birmingham B1 1BD",
        "WeWork 55 Colmore Row, Birmingham B3 2AA",
        "Regus 101 Victoria Street, Bristol BS1 6PU",
        "Spaces Lochrin Square, 92-98 Fountainbridge, Edinburgh EH3 9QA",
    ],
    "canada": [
        "Regus First Canadian Place, 100 King Street West, Suite 5600, Toronto, ON M5X 1C9",
        "Spaces Queen West, 180 John Street, Toronto, ON M5T 1X5",
        "1RG Coworking, 2567 Dundas Street West, Toronto, ON M6P 1X7",
        "WeWork 100 University Ave, Toronto, ON M5J 1V6",
        "WeWork 240 Richmond St W, Toronto, ON M5V 1V6",
        "Regus Bentall Centre, 505 Burrard Street, Suite 200, Vancouver, BC V7X 1M3",
        "Spaces Gastown, 151 West Hastings Street, Vancouver, BC V6B 1H4",
        "WeWork 595 Burrard St, Vancouver, BC V7X 1L4",
        "Regus Place Ville Marie, 1 Place Ville Marie, Suite 2000, Montreal, QC H3B 2C4",
        "WeWork 1275 Av. des Canadiens-de-Montréal, Montreal, QC H3B 0G4",
        "Regus Bankers Hall, 888 3rd Street SW, Suite 1000, Calgary, AB T2P 5C5",
        "Spaces Stephen Avenue, 225 7th Avenue SW, Calgary, AB T2P 2W3",
    ],
    "australia": [
        "Regus Barangaroo, Tower One, International Towers, 100 Barangaroo Ave, Sydney NSW 2000",
        "Spaces Martin Place, 60 Martin Place, Level 1, Sydney NSW 2000",
        "JustCo 175 Pitt Street, Sydney NSW 2000",
        "The Executive Centre, Level 26, 1 Bligh Street, Sydney NSW 2000",
        "WeWork 320 Pitt St, Sydney NSW 2000",
        "WeWork 50 Margaret St, Sydney NSW 2000",
        "Regus Rialto Towers, 525 Collins Street, Level 27, Melbourne VIC 3000",
        "Spaces Collins Street, 447 Collins Street, Melbourne VIC 3000",
        "JustCo 276 Flinders Street, Melbourne VIC 3000",
        "WeWork 152 Elizabeth St, Melbourne VIC 3000",
        "WeWork 401 Collins St, Melbourne VIC 3000",
        "Regus Waterfront Place, 1 Eagle Street, Level 34, Brisbane QLD 4000",
        "Spaces Central Plaza, 345 Queen Street, Brisbane QLD 4000",
        "Regus Exchange Tower, 2 The Esplanade, Level 17, Perth WA 6000",
    ],
    "germany": [
        "Mindspace Friedrichstrasse, Friedrichstrasse 68, 10117 Berlin",
        "Regus Potsdamer Platz, Kemperplatz 1, 10785 Berlin",
        "Spaces Leipziger Platz, Leipziger Platz 15, 10117 Berlin",
        "Wow Space Berlin, 83 Alt-Moabit, 10555 Berlin",
        "WeWork Stresemannstrasse 123, 10963 Berlin",
        "WeWork Sony Center, Kemperplatz 1, 10785 Berlin",
        "Design Offices Frankfurt Westend, Barckhausstrasse 1, 60325 Frankfurt am Main",
        "Regus Taunusturm, Taunustor 1, 60310 Frankfurt am Main",
        "WeWork Neue Mainzer Strasse 75, 60311 Frankfurt am Main",
        "Mindspace Viktualienmarkt, Viktualienmarkt 8, 80331 Munich",
        "Regus Maximilianstrasse, Maximilianstrasse 35A, 80539 Munich",
        "WeWork Neuturmstrasse 5, 80331 Munich",
        "Design Offices Hamburg Domplatz, Domstrasse 10, 20095 Hamburg",
        "Mindspace Rödingsmarkt, Rödingsmarkt 9, 20459 Hamburg",
    ],
    "singapore": [
        "Smartworks Great Eastern Centre, 1 Pickering Street, Level 8, Singapore 048659",
        "Smartworks Manulife Tower, 8 Cross Street, Singapore 048424",
        "JustCo Marina Square, 6 Raffles Boulevard, #03-308, Singapore 039594",
        "JustCo Ocean Financial Centre, 10 Collyer Quay, Level 40, Singapore 049315",
        "The Executive Centre, One Raffles Quay, North Tower, Level 25, Singapore 048583",
        "Regus Republic Plaza, 9 Raffles Place, Level 6, Singapore 048619",
        "Spaces City Hall, 410 North Bridge Road, Singapore 188726",
        "WeWork 22 Cross Street, #01-01, Singapore 048421",
        "WeWork 71 Robinson Road, Singapore 068895",
        "WeWork 30 Raffles Place, #17-00, Singapore 048622",
        "WeWork Beach Centre, 15 Beach Road, Singapore 189677",
    ],
    "uae": [
        "Regus Boulevard Plaza, Tower 1, Level 14, Downtown Dubai, Dubai, UAE",
        "Spaces Dubai Marina, Al Habtoor Business Tower, Level 21, Dubai Marina, Dubai, UAE",
        "The Executive Centre, One Central, The Offices 3, Level 3, DWTC, Dubai, UAE",
        "Servcorp Emirates Towers, Level 41, Sheikh Zayed Road, Dubai, UAE",
        "Astrolabs Dubai, Parkside Retail Level, Cluster R, JLT, Dubai, UAE",
        "We Work Business Centre, Gulf Towers, Oud Metha, Bur Dubai, Dubai, UAE",
        "WeWork Gate Avenue, South Zone, Level 14, DIFC, Dubai, UAE",
        "WeWork One Central, Dubai World Trade Centre, Dubai, UAE",
        "Regus Al Maryah Tower, Level 9, Al Maryah Island, Abu Dhabi, UAE",
        "The Executive Centre, Al Sila Tower, Level 24, ADGM Square, Abu Dhabi, UAE",
        "WeWork Hub71, Al Maryah Island, Abu Dhabi, UAE",
    ],
}


def _pick_address_for_country(domain: str, country_code: str) -> tuple[str, str]:
    key = (country_code or "india").strip().lower()
    if key not in COUNTRY_ADDRESS_POOL:
        key = "india"
    pool = COUNTRY_ADDRESS_POOL[key]
    idx = int(hashlib.sha256(f"{domain}:{key}".encode("utf-8")).hexdigest()[:8], 16) % len(pool)
    country_label = key.replace("_", " ").title()
    addr = pool[idx]
    if country_label.lower() not in addr.lower() and not (key == "uae" and "uae" in addr.lower()):
        addr = f"{addr}, {country_label}"
    return addr, country_label


def _pick_address_for_countries(
    domain: str,
    country_codes: list[str] | None,
    batch_idx: int = 0,
) -> tuple[str, str]:
    valid_keys = [
        (c or "").strip().lower()
        for c in (country_codes or [])
        if (c or "").strip().lower() in COUNTRY_ADDRESS_POOL
    ]
    if not valid_keys:
        valid_keys = ["india"]

    dom_seed = int(hashlib.sha256(f"{domain}:{','.join(valid_keys)}".encode("utf-8")).hexdigest()[:8], 16)
    selected_country = valid_keys[(dom_seed + max(0, int(batch_idx))) % len(valid_keys)]
    pool = COUNTRY_ADDRESS_POOL[selected_country]
    addr_idx = int(hashlib.sha256(f"{domain}:{selected_country}:{batch_idx}".encode("utf-8")).hexdigest()[:8], 16) % len(pool)
    country_label = selected_country.replace("_", " ").title()
    addr = pool[addr_idx]
    if country_label.lower() not in addr.lower() and not (selected_country == "uae" and "uae" in addr.lower()):
        addr = f"{addr}, {country_label}"
    return addr, country_label


def _resolve_domain_email(domain: str, email_from_name: str = "") -> str:
    clean_domain = (domain or "").strip().lower().lstrip("@")
    raw_name = (email_from_name or "").strip().lower()
    if not raw_name:
        return f"support@{clean_domain}"
    if "@" in raw_name:
        raw_name = raw_name.split("@", 1)[0].strip()
    local_part = re.sub(r"[^a-z0-9._+-]+", "", raw_name).strip(".")
    if not local_part:
        return f"support@{clean_domain}"
    return f"{local_part}@{clean_domain}"


WEBSITE_TYPE_CATALOG = {
    "auto": ("Auto-Rotate Unique Types (Mixed)", ["index.html", "about.html", "services.html", "faq.html", "contact.html"]),
    "static_business": ("Static Business Website", ["index.html", "about.html", "services.html", "contact.html"]),
    "dynamic_business": ("Dynamic Business Website", ["index.html", "solutions.html", "insights.html", "contact.html"]),
    "corporate": ("Corporate Website", ["index.html", "about.html", "services.html", "industries.html", "contact.html"]),
    "agency": ("Agency Website", ["index.html", "about.html", "work.html", "services.html", "contact.html"]),
    "saas": ("SaaS Website", ["index.html", "features.html", "solutions.html", "pricing.html", "faq.html", "contact.html"]),
    "startup": ("Startup Website", ["index.html", "product.html", "roadmap.html", "faq.html", "contact.html"]),
    "ecommerce": ("E-commerce Website", ["index.html", "shop.html", "categories.html", "product-details.html", "contact.html"]),
    "marketplace": ("Marketplace Website", ["index.html", "explore.html", "categories.html", "how-it-works.html", "contact.html"]),
    "portfolio": ("Portfolio Website", ["index.html", "about.html", "projects.html", "skills.html", "contact.html"]),
    "personal_brand": ("Personal Brand Website", ["index.html", "about.html", "speaking.html", "notes.html", "contact.html"]),
    "landing_page": ("Landing Page", ["index.html", "features.html", "faq.html", "contact.html"]),
    "blog": ("Blog Website", ["index.html", "articles.html", "categories.html", "article-details.html", "about.html"]),
    "magazine": ("Magazine Website", ["index.html", "issues.html", "sections.html", "features.html", "about.html"]),
    "news": ("News Website", ["index.html", "latest.html", "sections.html", "briefings.html", "about.html"]),
    "educational": ("Educational Website", ["index.html", "programs.html", "curriculum.html", "faq.html", "contact.html"]),
    "school": ("School Website", ["index.html", "about.html", "academics.html", "admissions.html", "contact.html"]),
    "college": ("College Website", ["index.html", "about.html", "departments.html", "admissions.html", "contact.html"]),
    "online_course": ("Online Course Website", ["index.html", "courses.html", "syllabus.html", "faq.html", "contact.html"]),
    "restaurant": ("Restaurant Website", ["index.html", "menu.html", "about.html", "gallery.html", "reservations.html", "contact.html"]),
    "hotel": ("Hotel Website", ["index.html", "rooms.html", "amenities.html", "gallery.html", "contact.html"]),
    "travel": ("Travel Website", ["index.html", "destinations.html", "itineraries.html", "guides.html", "contact.html"]),
    "healthcare": ("Healthcare Website", ["index.html", "services.html", "specialties.html", "patient-guide.html", "contact.html"]),
    "real_estate": ("Real Estate Website", ["index.html", "listings.html", "neighborhoods.html", "advisory.html", "contact.html"]),
    "legal": ("Legal Services Website", ["index.html", "practice-areas.html", "about.html", "faq.html", "contact.html"]),
    "financial": ("Financial Services Website", ["index.html", "services.html", "advisory.html", "resources.html", "contact.html"]),
    "job_portal": ("Job Portal", ["index.html", "roles.html", "companies.html", "guides.html", "contact.html"]),
    "directory": ("Directory Website", ["index.html", "listings.html", "categories.html", "submit.html", "contact.html"]),
    "membership": ("Membership Website", ["index.html", "benefits.html", "tiers.html", "faq.html", "contact.html"]),
    "community": ("Community Website", ["index.html", "chapters.html", "events.html", "guidelines.html", "contact.html"]),
    "forum": ("Forum Website", ["index.html", "topics.html", "discussions.html", "rules.html", "contact.html"]),
    "nonprofit": ("Nonprofit Website", ["index.html", "mission.html", "programs.html", "reports.html", "contact.html"]),
    "event": ("Event Website", ["index.html", "schedule.html", "speakers.html", "venue.html", "contact.html"]),
    "entertainment": ("Entertainment Website", ["index.html", "releases.html", "spotlight.html", "about.html", "contact.html"]),
    "documentation": ("Documentation Website", ["index.html", "getting-started.html", "guides.html", "reference.html", "contact.html"]),
    "product_catalog": ("Product Catalog Website", ["index.html", "catalog.html", "specifications.html", "categories.html", "contact.html"]),
    "review": ("Review Website", ["index.html", "reviews.html", "comparisons.html", "methodology.html", "contact.html"]),
    "consulting": ("Consulting Website", ["index.html", "about.html", "services.html", "approach.html", "contact.html"]),
    "professional_services": ("Professional Services Website", ["index.html", "services.html", "process.html", "faq.html", "contact.html"]),
    "technology": ("Technology Website", ["index.html", "platform.html", "architecture.html", "solutions.html", "contact.html"]),
}

DESIGN_FAMILIES_BY_BUCKET = {
    "business": ["Minimal corporate", "Premium professional", "Modern consulting", "Editorial business", "Creative agency"],
    "ecommerce": ["Premium product store", "Minimal storefront", "Fashion catalog", "Electronics store", "Modern marketplace"],
    "portfolio": ["Minimal personal", "Creative grid", "Editorial portfolio", "Clean professional", "Visual showcase"],
    "saas": ["Modern technology", "Enterprise SaaS", "Startup product", "Minimal software", "Product-focused design"],
    "restaurant": ["Fine dining", "Modern cafe", "Premium restaurant", "Classic bistro", "Minimal food brand"],
    "general": ["Structured executive", "Editorial overview", "Split showcase", "Compact advisory"],
}


def _normalize_industry_key(raw_ind: str) -> str:
    val = (raw_ind or "auto_domain").strip().lower()
    mapping = {
        "auto": "auto_domain",
        "finance": "finance",
        "insurance": "business_corporate",
        "tech": "technology_saas",
        "automotive": "business_corporate",
        "consulting": "business_corporate",
    }
    return mapping.get(val, val)


AUTO_NICHE_SEEDS = [
    {
        "industry": "architecture_urban_design",
        "sector_label": "Architecture & Spatial Design",
        "bucket": "portfolio",
        "archetype": "portfolio",
        "headline": "Spatial Architecture & Civic Environments at {brand}",
        "lead": "{brand} pairs timber-and-stone material studies with passive solar engineering for residential, cultural, and civic commissions.",
        "stats": [("42", "Built Commissions"), ("LEED Gold", "Energy Benchmark"), ("14 Studios", "Partner Collaborators"), ("01–04", "Design Phases")],
        "services": [
            ("Concept & Massing Studies", "Site topography, daylight envelope modeling, and spatial zoning tailored for civic and residential plots.", ["Passive solar orientation", "3D structural massing", "Zoning compliance review"]),
            ("Material & Facade Detailing", "Low-carbon concrete, cross-laminated timber, and acoustic glazing assemblies curated for longevity.", ["Thermal envelope specs", "Acoustic baffling", "Custom millwork schedules"]),
            ("Construction Administration", "On-site milestone inspection, contractor coordination, and transparent handover documentation via {email}.", ["Weekly site logs", "Shop drawing sign-off", "Commissioning checklist"]),
        ],
        "steps": [("Site Survey", "Topographic, solar, and municipal zoning evaluation."), ("Schematic Plan", "Massing models, flow diagrams, and budget alignment."), ("Technical Docs", "Structural, MEP, and facade detail packages."), ("Field Supervision", "Built-quality verification through occupancy.")],
        "about_h": "Practice Philosophy at {brand}",
        "about_p1": "{brand} approaches every structure as a long-horizon civic artifact balancing natural ventilation, tactile craft, and predictable lifecycle maintenance.",
        "about_p2": "Prospective clients and municipal partners can request project dossiers or schedule a studio walkthrough directly at {email}.",
        "faqs": [
            ("What project scales does {brand} undertake?", "Our studio handles bespoke residential dwellings, boutique commercial renovations, and civic pavilions."),
            ("How do you integrate energy efficiency?", "Daylight modeling and thermal bridge audits start in the initial schematic phase."),
            ("How can I share a site brief?", "Send parcel details and target timeline through the form below or write to {email}."),
        ],
    },
    {
        "industry": "technology_saas",
        "sector_label": "Cloud Infrastructure & Telemetry",
        "bucket": "saas",
        "archetype": "saas",
        "headline": "Low-Latency Event Routing & Edge Observability by {brand}",
        "lead": "{brand} instruments distributed workloads with deterministic trace ingestion, policy-as-code alerts, and zero-downtime pipeline rollouts.",
        "stats": [("99.98%", "Trace Delivery"), ("<42ms", "Ingestion P95"), ("Zero-Copy", "Pipeline Core"), ("SOC2-Ready", "Audit Stream")],
        "services": [
            ("Streaming Telemetry Mesh", "Collect high-cardinality traces, structured audit events, and runtime metrics without proxy overhead.", ["Sub-50ms ingestion path", "Schema-validated payloads", "Automated retention tiers"]),
            ("Policy-as-Code Guardrails", "Detect configuration drift, TLS expiry, and latency regressions before customer traffic feels impact.", ["Threshold & anomaly rules", "Webhook & Slack routing", "Deterministic replay logs"]),
            ("Edge Deployment Workflows", "Roll out regional worker configurations with instant canary verification and rollback checkpoints.", ["Signed artifact bundles", "Immutable audit trail", "Direct engineering desk {email}"]),
        ],
        "steps": [("Connect Collector", "Deploy lightweight open-protocol collectors across clusters."), ("Define Guardrails", "Attach latency, error-budget, and security policies."), ("Verify Canaries", "Score live releases against synthetic baseline checks."), ("Operate & Audit", "Export compliance-ready logs anytime via {email}.")],
        "about_h": "Engineering Reliability with {brand}",
        "about_p1": "Built for platform engineers and SRE teams, {brand} replaces noisy alert storms with deterministic signal correlation across multi-cloud environments.",
        "about_p2": "Reach our solutions engineering desk at {email} for architecture reviews or sandbox access.",
        "faqs": [
            ("Which runtimes are supported?", "Any Linux container, serverless worker, or OpenTelemetry-compatible service integrates cleanly."),
            ("Is customer data retained in raw form?", "Fields can be tokenized or redacted at ingest before reaching long-term storage."),
            ("How do teams request an evaluation?", "Submit the inquiry form or email {email} for dedicated onboarding credentials."),
        ],
    },
    {
        "industry": "healthcare",
        "sector_label": "Precision Diagnostics & Care Pathways",
        "bucket": "business",
        "archetype": "healthcare",
        "headline": "Structured Patient Coordination & Diagnostic Clarity — {brand}",
        "lead": "{brand} streamlines preventive screening, laboratory turnaround tracking, and specialist referral workflows for modern outpatient clinics.",
        "services": [
            ("Preventive Screening Panels", "Coordinated metabolic, cardiovascular, and early-detection diagnostic panels with clear clinician summaries.", ["Pre-visit preparation guides", "Standardized lab panels", "Structured follow-up flags"]),
            ("Referral & Chart Continuity", "Secure physician handoffs ensuring imaging, pathology notes, and medication histories stay aligned.", ["Cross-specialty summaries", "Clear action milestones", "Direct coordinator desk {email}"]),
            ("Outpatient Care Navigation", "Patient-friendly preparation instructions and post-visit check-ins reducing missed appointments.", ["Plain-language reports", "Scheduling clarity", "HIPAA-conscious handling"]),
        ],
        "steps": [("Intake Review", "Capture baseline history and diagnostic orders clearly."), ("Sample & Screening", "Coordinate accredited lab and imaging slots cleanly."), ("Physician Synthesis", "Deliver structured clinical summaries without jargon."), ("Care Follow-Up", "Track preventive intervals via {email}.")],
        "about_h": "Clinical Standards at {brand}",
        "about_p1": "{brand} supports diagnostic clarity by bridging administrative gaps between primary practitioners, laboratories, and specialist clinics.",
        "about_p2": "Clinical administrators and partner practices may reach our coordination desk at {email}.",
        "faqs": [
            ("Who uses {brand} workflows?", "Independent outpatient clinics, diagnostic centers, and care coordination teams."),
            ("Are diagnostic reports written clearly for patients?", "Yes—technical lab values are paired with clear plain-language context for follow-up discussions."),
            ("How can a clinic partner with {brand}?", "Contact our clinical operations coordinator at {email}."),
        ],
    },
    {
        "industry": "supply_chain_logistics",
        "sector_label": "Cold-Chain Freight & Port Logistics",
        "bucket": "business",
        "archetype": "corporate",
        "headline": "Synchronized Cold-Chain Transit & Customs Clearance — {brand}",
        "lead": "{brand} manages temperature-controlled ocean, air, and last-mile drayage corridors with continuous customs milestone visibility.",
        "services": [
            ("Temperature-Verified Freight", "End-to-end thermal logging across reefer containers, pharma pallets, and perishable agricultural cargo.", ["Continuous logger telemetry", "Lane excursion alerts", "Pre-cooled cross-docks"]),
            ("Customs Brokerage & Tariff Filing", "Automated HS-code validation, bonded warehousing, and port drayage scheduling to avoid demurrage.", ["Pre-arrival clearance", "Phytosanitary documentation", "Dedicated desk {email}"]),
            ("Regional Distribution Routing", "Consolidated inland linehaul connecting coastal ports to inland fulfillment hubs on tight SLAs.", ["Multi-stop route planning", "Dock appointment sync", "Live chain-of-custody"]),
        ],
        "steps": [("Cargo Booking", "Lock vessel/air capacity and container thermal profiles."), ("Origin Consolidation", "Seal, palletize, and verify export filings."), ("Port Clearance", "Clear customs ahead of berth arrival."), ("Final Delivery", "Confirm cold-chain receipt & proof via {email}.")],
        "about_h": "Operational Network of {brand}",
        "about_p1": "{brand} eliminates blind spots across multi-modal international lanes so high-value pharmaceuticals, specialty produce, and electronics arrive intact.",
        "about_p2": "Request lane transit schedules or customs audits anytime via {email}.",
        "faqs": [
            ("Which temperature ranges can {brand} support?", "Controlled corridors spanning -20C frozen, +2C to +8C clinical, and ambient regulated freight."),
            ("Do you handle customs inspections?", "Our brokerage team prepares pre-arrival documentation to minimize port hold risk."),
            ("How do shippers request a lane quote?", "Submit origin/destination lanes below or message {email}."),
        ],
    },
    {
        "industry": "legal_services",
        "sector_label": "Commercial Law & IP Governance",
        "bucket": "business",
        "archetype": "legal",
        "headline": "Cross-Border Commercial Counsel & IP Protection — {brand}",
        "lead": "{brand} advises founders, mid-market boards, and research groups on licensing architecture, commercial contracts, and regulatory readiness.",
        "services": [
            ("Commercial Contract Drafting", "Precision master service agreements, SaaS licensing schedules, and vendor risk clauses written without ambiguity.", ["Fast redline turnaround", "Liability cap calibration", "Standardized playbooks"]),
            ("Intellectual Property Strategy", "Trademark clearances, software copyright ownership audits, and university spinout licensing terms.", ["Clean IP chain-of-title", "Open-source compliance", "Registry filing guidance"]),
            ("Privacy & Cross-Border Governance", "Data processing addenda, GDPR/DPDP mapping, and vendor compliance reviews led via {email}.", ["DPA template alignment", "Cross-border transfer checks", "Practical board memos"]),
        ],
        "steps": [("Scope Brief", "Outline commercial goals and counterparty posture."), ("Risk Mapping", "Identify liability, IP, and regulatory exposure early."), ("Precision Drafting", "Produce clear agreements ready for signature."), ("Ongoing Counsel", "Retain responsive review support via {email}.")],
        "about_h": "Advisory Approach at {brand}",
        "about_p1": "{brand} delivers business-first legal analysis free of boilerplate padding—giving executives decisive terms they can negotiate with confidence.",
        "about_p2": "Prospective corporate clients may request an initial conflict check and consultation via {email}.",
        "faqs": [
            ("Does {brand} work with distributed startups?", "Yes, we support cross-border incorporations, commercial licensing, and enterprise vendor agreements."),
            ("Is content on this site formal legal advice?", "Information published here is general overview; formal engagement begins after conflict clearance."),
            ("How do we book an initial review?", "Send a brief summary of your matter to {email}."),
        ],
    },
    {
        "industry": "finance",
        "sector_label": "Treasury & Quantitative Risk Advisory",
        "bucket": "business",
        "archetype": "financial",
        "headline": "Treasury Liquidity Modeling & Capital Risk Advisory at {brand}",
        "lead": "{brand} equips CFO offices and institutional allocators with multi-currency cash forecasting, FX hedging frameworks, and audit-grade reporting.",
        "services": [
            ("Multi-Currency Cash Forecasting", "Consolidate operating bank balances, payable schedules, and FX exposure into rolling 13-week liquidity models.", ["Scenario stress testing", "Counterparty concentration limits", "Clear board packets"]),
            ("Working Capital Optimization", "Align receivables cycles, supplier terms, and credit facility drawdowns to cut idle capital drag.", ["Covenant headroom tracking", "Yield sweep policies", "Audit-ready schedules"]),
            ("Corporate Transaction Readiness", "Financial due diligence prep, data-room normalization, and KPI coherence ahead of capital raises via {email}.", ["Cohort margin reconciliation", "Clean model documentation", "Advisor desk {email}"]),
        ],
        "steps": [("Ledger Audit", "Reconcile entity accounts and currency exposures."), ("Model Build", "Construct rolling liquidity and downside scenarios."), ("Policy Design", "Establish hedging and reserve guardrails."), ("Quarterly Review", "Present variance insights via {email}.")],
        "about_h": "Fiduciary Discipline at {brand}",
        "about_p1": "{brand} builds transparent financial models grounded in reconciled cash-flow truth rather than optimistic slide assumptions.",
        "about_p2": "Treasury leaders and controllers can schedule a confidential diagnostic via {email}.",
        "faqs": [
            ("Who does {brand} typically advise?", "Growth-stage CFOs, multi-entity holding companies, and institutional treasury teams."),
            ("Do you replace our external auditor?", "No—we prepare reconciled models and internal controls that make statutory audits faster."),
            ("How do we initiate a treasury diagnostic?", "Reach out through the contact desk or email {email}."),
        ],
    },
    {
        "industry": "food_restaurant",
        "sector_label": "Specialty Culinary & Small-Batch Roastery",
        "bucket": "restaurant",
        "archetype": "restaurant",
        "headline": "Single-Origin Craft & Seasonal Kitchen — {brand}",
        "lead": "{brand} roasts traceable seasonal harvests in small drums alongside a wood-fired tasting kitchen celebrating regional growers.",
        "services": [
            ("Small-Batch Espresso & Filter Lots", "Directly sourced washed, honey, and natural micro-lots roasted weekly to highlight origin terroir.", ["Roast-date stamped bags", "Whole bean & espresso profiles", "Brew ratio cards"]),
            ("Seasonal Dining & Tasting Menu", "Wood-fired sourdough, fermented garden harvests, and evening pairings curated around local farms.", ["Daily baked pastries", "Plant-forward seasonal plates", "Private supper evenings"]),
            ("Wholesale & Hospitality Supply", "Barista calibration, equipment guidance, and recurring roast allocations managed via {email}.", ["Custom house blends", "Grinder dial-in support", "Direct roastery desk {email}"]),
        ],
        "steps": [("Harvest Selection", "Cup seasonal samples directly from smallholder farms."), ("Drum Roasting", "Roast small batches to tailored sweetness curves."), ("Kitchen Pairing", "Craft seasonal dishes complementing daily pours."), ("Reserve or Order", "Book tables or wholesale lots via {email}.")],
        "about_h": "Inside the Roastery — {brand}",
        "about_p1": "Every cup and plate at {brand} starts with transparent farm provenance, slow fermentation, and unhurried craft at the hearth.",
        "about_p2": "For private dining tables, tasting events, or cafe wholesale inquiries, write to {email}.",
        "faqs": [
            ("Can guests reserve evening tasting tables?", "Yes—use the inquiry form below or write to {email} with preferred date and party size."),
            ("Do you ship freshly roasted coffee beans?", "Whole-bean orders roast twice weekly and ship sealed for peak aroma."),
            ("Do you supply cafes and restaurants?", "Yes, we support wholesale partners with bespoke blends and brew calibration."),
        ],
    },
    {
        "industry": "ecommerce_retail",
        "sector_label": "Curated Industrial Goods & Gear",
        "bucket": "ecommerce",
        "archetype": "ecommerce",
        "headline": "Modular Travel Hardware & Everyday Carry — {brand}",
        "lead": "{brand} designs repairable waxed-canvas packs, anodized aluminum organizers, and weatherproof field gear built for decades of transit.",
        "services": [
            ("Weatherproof Transit Packs", "Seam-taped ballistic nylon and waxed heritage canvas carryalls with modular padded dividers.", ["YKK AquaGuard zippers", "Carry-on compliant sizing", "Replaceable buckle hardware"]),
            ("Workspace & Desk Organizers", "CNC-machined trays, braided cable folios, and felt sleeves engineered for mobile studio setups.", ["Scratch-free wool lining", "Magnetic modular docks", "Minimal footprint"]),
            ("Lifetime Repair & Spare Parts", "Field-replaceable straps, hardware kits, and stitched workshop repairs coordinated via {email}.", ["Component spare catalog", "10-year stitching guarantee", "Support desk {email}"]),
        ],
        "steps": [("Select Kit", "Compare pack volumes and modular inserts cleanly."), ("Small-Run Craft", "Every unit is stitched, inspected, and serialized."), ("Field Guarantee", "Backed by accessible replacement hardware."), ("Reach Support", "Order & repair help via {email}.")],
        "about_h": "Built to Repair at {brand}",
        "about_p1": "{brand} rejects disposable travel accessories—every seam, buckle, and compartment is engineered to be cleaned, repaired, and carried for years.",
        "about_p2": "For stockist inquiries, custom team runs, or spare hardware requests, contact {email}.",
        "faqs": [
            ("Are individual straps and buckles replaceable?", "Yes, all high-wear buckles and padded dividers use modular attachment points."),
            ("Do you offer corporate team editions?", "Subtle debossed patches and custom colorways are available on batch orders via {email}."),
            ("How do I request a repair or warranty check?", "Email photos and order reference to {email}."),
        ],
    },
    {
        "industry": "education",
        "sector_label": "Applied Technical Academy & Workshops",
        "bucket": "business",
        "archetype": "educational",
        "headline": "Cohort-Based Engineering Labs & Curriculum — {brand}",
        "lead": "{brand} runs intensive, mentor-guided technical cohorts covering systems architecture, applied data modeling, and product leadership.",
        "services": [
            ("Live Hands-On Studio Cohorts", "Small-group capstone workshops focused on production systems rather than passive video lectures.", ["Weekly architecture critiques", "Real debugging sandboxes", "Peer code walkthroughs"]),
            ("Enterprise Upskilling Tracks", "Custom technical curricula calibrated to your engineering stack and internal reliability goals.", ["Baseline skill diagnostics", "Applied internal labs", "Team progress rubrics"]),
            ("Curriculum Advisory & Syllabi", "Download syllabus outlines or coordinate cohort seat reservations anytime at {email}.", ["Flexible evening/weekend pods", "Recorded lab reviews", "Admissions desk {email}"]),
        ],
        "steps": [("Diagnostic Fit", "Match learners to beginner, intermediate, or staff tracks."), ("Applied Labs", "Build and defend working projects every week."), ("Mentor Critique", "Receive line-by-line architectural feedback."), ("Cohort Alumni", "Stay connected for ongoing workshops via {email}.")],
        "about_h": "How {brand} Teaches",
        "about_p1": "{brand} believes practical mastery comes from shipping real projects under experienced critique—never from memorizing multiple-choice slides.",
        "about_p2": "For syllabus packets, scholarship seats, or team licensing, write to {email}.",
        "faqs": [
            ("Are sessions live or pre-recorded?", "Core architecture critiques and office hours run live in small cohorts with recorded reference replays."),
            ("Can companies sponsor multiple engineers?", "Yes—dedicated private cohorts and seat bundles are coordinated via {email}."),
            ("Do participants earn capstone evaluations?", "Graduates finish with reviewed technical portfolios and instructor feedback notes."),
        ],
    },
    {
        "industry": "clean_energy_systems",
        "sector_label": "Clean Energy & Microgrid Engineering",
        "bucket": "saas",
        "archetype": "technology",
        "headline": "Commercial Solar Microgrids & Storage Dispatch — {brand}",
        "lead": "{brand} engineers peak-shaving battery storage, rooftop PV telemetry, and automated demand-charge optimization for industrial facilities.",
        "services": [
            ("Load Profiling & Sizing", "15-minute utility interval analysis pinpointing demand spikes and payback horizons cleanly.", ["Tariff-aware ROI modeling", "Grid-tie feasibility", "Clear CapEx schedules"]),
            ("Automated Storage Dispatch", "Real-time inverter scheduling that discharges batteries during peak utility tariff windows.", ["Demand-charge shaving", "Islanded backup mode", "Telemetry alerts"]),
            ("Commissioning & O&M Desk", "Preventive thermal imaging, inverter firmware stewardship, and warranty tracking via {email}.", ["Annual yield audits", "SCADA health reports", "Operations desk {email}"]),
        ],
        "steps": [("Interval Audit", "Analyze 12 months of smart-meter utility intervals."), ("System Spec", "Size solar array, inverters, and LFP battery bank."), ("Interconnection", "Coordinate utility permits and safety relays."), ("Active Dispatch", "Monitor kWh savings daily via {email}.")],
        "about_h": "Grid Resilience with {brand}",
        "about_p1": "{brand} turns unpredictable utility demand surcharges into measurable, resilient onsite power generation for warehouses and campuses.",
        "about_p2": "Facility managers can request a tariff & solar feasibility review via {email}.",
        "faqs": [
            ("What facility sizes benefit most?", "Cold-storage warehouses, manufacturing plants, and commercial campuses with high peak tariffs."),
            ("Does storage keep critical loads online?", "Configured microgrids transfer critical circuits seamlessly during grid outages."),
            ("How do we request a site assessment?", "Share recent utility intervals or facility address details at {email}."),
        ],
    },
]


def _pick_auto_niche_seed(domain: str, batch_idx: int = 0, website_type: str = "") -> dict:
    """Unique copy for a domain whose name has no industry keyword.

    The niche fits the chosen website type (a Technology site is not turned into an architecture
    studio) and differs for each position in the batch; the copy itself is composed per domain.
    """
    niche = _site_composer.pick_niche(domain, batch_idx=batch_idx, website_type=website_type)
    return _site_composer.compose_seed(domain, _humanize_brand(domain), niche, salt=str(batch_idx))


def _analyze_domain_profile(
    domain: str,
    industry: str,
    custom_industry: str,
    website_type: str,
    custom_prompt: str,
    ref_corpus: str = "",
    batch_idx: int = 0,
) -> dict:
    ind_mode = _normalize_industry_key(industry)
    dom_low = domain.lower()
    corpus_low = (ref_corpus or "")[:6000].lower()

    # Specific verticals first: on a tie the earlier entry wins, so "pawsvetclinic" is veterinary, not
    # generic healthcare. Keywords are stems long enough not to hide inside unrelated words.
    keyword_map = {
        "veterinary_pet_care": ("business", "veterinary_pet_care", ("vets", "vetclinic", "vetcare", "veterin", "paws", "pawcare", "pawclinic", "pawvet", "furry", "petclinic", "pets", "petcare", "puppy", "dogs", "canine", "feline", "kitten", "animal")),
        "dental_care": ("business", "dental_care", ("dental", "dentist", "teeth", "tooth", "smile", "ortho", "implant")),
        "fitness_wellness": ("business", "fitness_wellness", ("fitness", "gym", "yoga", "pilates", "workout", "crossfit", "athlet", "trainer", "muscle")),
        "accounting_tax": ("business", "accounting_tax", ("account", "tax", "cpa", "bookkeep", "payroll", "audit")),
        "insurance_brokerage": ("business", "insurance_brokerage", ("insur", "assur", "underwrit")),
        "home_services": ("business", "home_services", ("plumb", "electric", "hvac", "handyman", "repair", "cleaning", "maid", "pest", "locksmith", "lawn", "landscap", "garden")),
        "construction_contracting": ("business", "construction_contracting", ("construct", "build", "contractor", "roofing", "roofer", "concrete", "remodel")),
        "automotive_services": ("business", "automotive_services", ("auto", "motor", "garage", "carwash", "cars", "tyre", "tire", "mechanic", "detailing")),
        "hr_recruitment": ("business", "hr_recruitment", ("recruit", "talent", "hiring", "staffing", "jobs", "career", "workforce")),
        "cybersecurity": ("saas", "cybersecurity", ("cyber", "secur", "infosec", "firewall", "threat")),
        "interior_design": ("portfolio", "interior_design", ("interior", "decor", "furnish")),
        "photography_media": ("portfolio", "photography_media", ("photo", "film", "video", "media", "pictures", "lens")),
        "agriculture_agritech": ("business", "agriculture_agritech", ("farm", "agri", "harvest", "crop", "organic", "dairy")),
        "event_management": ("business", "event_management", ("event", "wedding", "party", "celebrat", "festival", "venue")),
        "supply_chain_logistics": ("business", "supply_chain_logistics", ("logist", "freight", "cargo", "shipping", "courier", "fleet", "transport", "warehouse")),
        "manufacturing_engineering": ("business", "manufacturing_engineering", ("manufact", "industr", "machin", "engineer", "fabricat", "factory")),
        "architecture_urban_design": ("portfolio", "architecture_urban_design", ("architect",)),
        "consulting_strategy": ("business", "consulting_strategy", ("consult", "advisory", "strategy", "advisors")),
        "clean_energy_systems": ("saas", "clean_energy_systems", ("solar", "energy", "power", "renewable", "wind")),
        "technology_saas": ("saas", "technology_saas", ("tech", "cloud", "ai", "data", "soft", "saas", "labs", "app", "dev", "api", "quant")),
        "finance": ("business", "finance", ("fin", "lend", "loan", "mortgage", "equity", "invest", "capital", "wealth", "fund", "credit", "bank", "pay", "rates", "borrow", "refinance")),
        "ecommerce_retail": ("ecommerce", "ecommerce_retail", ("shop", "store", "mart", "buy", "cart", "goods", "supply", "outlet")),
        "fashion_lifestyle": ("ecommerce", "fashion_lifestyle", ("wear", "style", "apparel", "boutique", "studio", "craft", "atelier")),
        "food_restaurant": ("restaurant", "food_restaurant", ("food", "cafe", "kitchen", "grill", "bistro", "dining", "roast", "bake", "eat")),
        "travel_hospitality": ("business", "travel_hospitality", ("hotel", "stay", "resort", "travel", "trip", "tour", "voyage", "lodge")),
        "healthcare": ("business", "healthcare", ("health", "clinic", "vital", "wellness", "medical", "pharma", "doctor", "nurse")),
        "real_estate": ("business", "real_estate", ("realty", "estate", "homes", "property", "housing", "realtor")),
        "legal_services": ("business", "legal_services", ("legal", "notary", "attorney", "counsel", "advocate", "lawfirm")),
        "marketing_agency": ("business", "marketing_agency", ("agency", "marketing", "creative", "advertising", "seo")),
        "personal_portfolio": ("portfolio", "personal_portfolio", ("portfolio", "resume", "designer")),
        "education": ("business", "education", ("school", "college", "academy", "course", "campus", "tutor", "educat", "learn", "teach", "study")),
        "nonprofit": ("general", "nonprofit", ("nonprofit", "charity", "foundation", "relief")),
    }

    bucket = "business"
    resolved_industry = ind_mode
    matched_hits = 0
    niche_seed = None

    if ind_mode == "custom_industry" and (custom_industry or "").strip():
        resolved_industry = custom_industry.strip()
        matched_hits = 2
    elif ind_mode in ("auto_domain", "auto_content"):
        # "Auto from content" reads the reference page first; "Auto from domain" reads the domain first.
        # The other source is only a fallback, so a reference URL never turns e.g. a cafe domain into a lender.
        sources = [corpus_low, dom_low] if ind_mode == "auto_content" else [dom_low, corpus_low]
        best_ind = ""
        best_score = 0
        for source_text in sources:
            if not source_text:
                continue
            for ind_k, (b_key, _, kws) in keyword_map.items():
                sc = sum(source_text.count(k) for k in kws)
                if sc > best_score:
                    best_score = sc
                    best_ind = ind_k
                    bucket = b_key
            if best_score > 0:
                break
        matched_hits = best_score
        if best_score > 0:
            resolved_industry = best_ind
            if _site_composer.resolve_niche(best_ind):
                niche_seed = _site_composer.compose_seed(domain, _humanize_brand(domain), best_ind, salt=str(batch_idx))
        else:
            niche_seed = _pick_auto_niche_seed(domain, batch_idx=batch_idx, website_type=website_type)
            resolved_industry = niche_seed["industry"]
            bucket = niche_seed["bucket"]
    else:
        resolved_industry = ind_mode
        for b_key, ind_k, _ in keyword_map.values():
            if ind_k == ind_mode:
                bucket = b_key
                break
        if _site_composer.resolve_niche(ind_mode):
            niche_seed = _site_composer.compose_seed(domain, _humanize_brand(domain), ind_mode, salt=str(batch_idx))
        matched_hits = 2

    if resolved_industry in ("technology_saas", "clean_energy_systems"):
        bucket = "saas"
    elif resolved_industry in ("ecommerce_retail", "fashion_lifestyle"):
        bucket = "ecommerce"
    elif resolved_industry in ("food_restaurant",):
        bucket = "restaurant"
    elif resolved_industry in ("personal_portfolio", "architecture_urban_design"):
        bucket = "portfolio"

    needs_confirmation = (ind_mode in ("auto_domain", "auto_content") and matched_hits == 0 and not (custom_prompt or "").strip())

    recommended_type = website_type if (website_type and website_type != "auto") else (
        niche_seed["archetype"] if niche_seed else {
            "saas": "saas",
            "ecommerce": "ecommerce",
            "portfolio": "portfolio",
            "restaurant": "restaurant",
            "business": "corporate",
            "general": "static_business",
        }.get(bucket, "corporate")
    )

    fam_list = DESIGN_FAMILIES_BY_BUCKET.get(bucket, DESIGN_FAMILIES_BY_BUCKET["general"])
    fam_digest = hashlib.sha256(f"{domain}:{resolved_industry}:{recommended_type}:{batch_idx}".encode("utf-8")).hexdigest()
    design_family = fam_list[int(fam_digest[0:8], 16) % len(fam_list)]
    fingerprint = f"{recommended_type}:{resolved_industry}:{fam_digest[:10]}"

    purpose_map = {
        "saas": "Present software capabilities, workflows, plans, and inquiry access.",
        "ecommerce": "Showcase catalog offerings, categories, item details, and inquiry channels.",
        "portfolio": "Highlight selected work, background, capabilities, and direct contact.",
        "restaurant": "Share menu highlights, dining overview, space showcase, and booking details.",
        "business": "Communicate core offerings, operational approach, FAQs, and direct inquiry contact.",
        "general": "Provide clear organizational information, key initiatives, and contact details.",
    }
    audience_map = {
        "saas": "Software buyers, technical evaluators, and operations teams",
        "ecommerce": "Shoppers and prospective buyers comparing offerings",
        "portfolio": "Clients, collaborators, and hiring stakeholders",
        "restaurant": "Diners and guests looking for menu and visit details",
        "business": "Prospective clients, partners, and business stakeholders",
        "general": "Visitors, partners, and community stakeholders",
    }

    return {
        "industry": resolved_industry,
        "sector_label": (niche_seed["sector_label"] if niche_seed else resolved_industry.replace("_", " ").title()),
        "bucket": bucket,
        "purpose": purpose_map.get(bucket, purpose_map["general"]),
        "audience": audience_map.get(bucket, audience_map["general"]),
        "recommended_type": recommended_type,
        "design_family": design_family,
        "fingerprint": fingerprint,
        "needs_confirmation": needs_confirmation,
        "niche_seed": niche_seed,
    }


_META_PROMPT_RE = re.compile(
    r"\b(?:imagine you are|act as|you are an?|creative director|senior web developer|"
    r"senior frontend|award[- ]winning|build a|create an?|generate an?|design an?|make it|"
    r"experiment with|single[- ]file html|output only|visually stunning website|"
    r"prompt directives?|ui/ux|modern website|responsive website|landing page|"
    r"inspired by|color palette|theme|centered hero|split[- ]screen|bento|editorial|"
    r"navigation|footer|calculator|interactive)\b",
    re.I,
)


def _expand_prompt_placeholders(prompt_text: str, domain: str = "", brand: str = "") -> str:
    p = (prompt_text or "").strip()
    if not p:
        return ""
    if domain:
        p = re.sub(r"\[\s*domain(?:[ _]?name)?\s*\]|\{\{\s*domain(?:_name)?\s*\}\}|\{\s*domain\s*\}", domain, p, flags=re.I)
    if brand:
        p = re.sub(r"\[\s*brand(?:[ _]?name)?\s*\]|\{\{\s*brand(?:_name)?\s*\}\}|\{\s*brand\s*\}", brand, p, flags=re.I)
    return p


def _parse_prompt_directives(prompt_text: str, domain: str = "", brand: str = "") -> dict:
    p = _expand_prompt_placeholders(prompt_text, domain=domain, brand=brand)
    low = p.lower()
    is_meta = bool(_META_PROMPT_RE.search(p)) if p else False
    directives = {
        "raw": p,
        "is_meta": is_meta,
        "color_key": None,
        "template_override": None,
        "topics": [],
        "headline": "",
        "lead": "",
    }
    if not p:
        return directives

    color_keywords = {
        "blue": ("#2563eb", "#eff6ff", "#bfdbfe", "#1e3a8a", "linear-gradient(135deg, #eff6ff 0%, #dbeafe 100%)"),
        "navy": ("#1d4ed8", "#eff6ff", "#bfdbfe", "#1e3a8a", "linear-gradient(135deg, #eff6ff 0%, #dbeafe 100%)"),
        "emerald": ("#059669", "#ecfdf5", "#a7f3d0", "#065f46", "linear-gradient(135deg, #ecfdf5 0%, #d1fae5 100%)"),
        "green": ("#16a34a", "#f0fdf4", "#bbf7d0", "#14532d", "linear-gradient(135deg, #f0fdf4 0%, #dcfce7 100%)"),
        "teal": ("#0d9488", "#f0fdfa", "#99f6e4", "#115e59", "linear-gradient(135deg, #f0fdfa 0%, #ccfbf1 100%)"),
        "amber": ("#d97706", "#fffbeb", "#fde68a", "#78350f", "linear-gradient(135deg, #fffbeb 0%, #fef3c7 100%)"),
        "gold": ("#b45309", "#fffbeb", "#fde68a", "#78350f", "linear-gradient(135deg, #fffbeb 0%, #fef3c7 100%)"),
        "indigo": ("#4f46e5", "#eef2ff", "#c7d2fe", "#312e81", "linear-gradient(135deg, #eef2ff 0%, #e0e7ff 100%)"),
        "sky": ("#0284c7", "#f0f9ff", "#bae6fd", "#075985", "linear-gradient(135deg, #f0f9ff 0%, #e0f2fe 100%)"),
        "orange": ("#ea580c", "#fff7ed", "#fed7aa", "#7c2d12", "linear-gradient(135deg, #fff7ed 0%, #ffedd5 100%)"),
        "slate": ("#334155", "#f1f5f9", "#cbd5e1", "#0f172a", "linear-gradient(135deg, #f8fafc 0%, #e2e8f0 100%)"),
    }
    for kw, spec in color_keywords.items():
        if re.search(rf"\b{re.escape(kw)}\b", low):
            directives["color_key"] = spec
            break

    if any(k in low for k in ("centered", "center hero", "hero banner")):
        directives["template_override"] = 2
    elif any(k in low for k in ("bento", "cards hero", "grid hero")):
        directives["template_override"] = 1
    elif any(k in low for k in ("asymmetric", "sidebar", "highlights panel")):
        directives["template_override"] = 3
    elif any(k in low for k in ("split", "two-column", "2-column")):
        directives["template_override"] = 0

    # "Law firm with contract reviews, employment law": the part before the first "with" names the
    # business itself, so only the part after it lists services.
    intro_split = re.split(r"\b(?:with|including|featuring|focused on|offering|specializing in)\b", p, maxsplit=1, flags=re.I)
    topic_source = intro_split[1] if len(intro_split) == 2 and intro_split[1].strip() else p
    cleaned_clauses = re.split(r"[,;|\n]+|\b(?:with|including|featuring|focused on)\b", topic_source, flags=re.I)
    topics = []
    noise_re = re.compile(
        r"^(?:a |an |the |create |build |make |generate |website |site |page |with |for |using |clean |modern |light |palette |color |theme )+",
        re.I,
    )
    # Clauses about page features or styling ("pricing tiers and newsletter signup", "dark hero") are
    # layout requests, not the business's services, so they never become service cards.
    page_feature_re = re.compile(
        r"\b(?:pricing|price tiers?|tiers|newsletter|sign[- ]?ups?|subscribe|subscription form|"
        r"forms?|faqs?|testimonials?|cta|buttons?|hero|sections?|layout|fonts?|typography|"
        r"dark|light|minimal(?:ist)?|mobile|responsive|cookie|banner|modal|sidebar|grid|"
        r"animations?|header|logo|icons?|colou?rs?|gradient|look and feel)\b",
        re.I,
    )
    for ch in cleaned_clauses:
        if _META_PROMPT_RE.search(ch) or page_feature_re.search(ch):
            continue
        t = noise_re.sub("", ch).strip(" .:-")
        if 4 <= len(t) <= 52 and t.lower() not in [x.lower() for x in topics]:
            topics.append(t[0].upper() + t[1:])
        if len(topics) >= 5:
            break
    directives["topics"] = topics

    # Only extract literal hero headline / lead if user provided real copy (not an AI instruction prompt)
    hl_match = re.search(r"(?:^|\n)\s*headline\s*:\s*(.+)", p, flags=re.I)
    if hl_match:
        directives["headline"] = hl_match.group(1).strip()[:110]
    elif not is_meta:
        first_sent = re.split(r"[.!?\n]+", p)[0].strip()
        if 8 <= len(first_sent) <= 110:
            directives["headline"] = first_sent[0].upper() + first_sent[1:]
    if not is_meta:
        directives["lead"] = p[:280].strip()
    return directives


GEMINI_LAYOUT_BLUEPRINTS = [
    (
        "Dark Obsidian Split-Screen Hero",
        "THEME POLARITY: Deep obsidian hero (#0b1120) with crisp white typography, followed by high-contrast light content bands (#ffffff). NAV: Sticky top bar with brand monogram + 4 links + pill CTA. HERO: 2-column CSS grid (left headline + CTA, right dark glass status/metric summary). BODY: Alternating horizontal left/right capability rows + 4-stage timeline. BAN: Do NOT use a 3-column card grid.",
    ),
    (
        "Persistent Left Sidebar Rail & Ivory Editorial",
        "THEME POLARITY: Warm ivory/parchment body (#faf8f5) with deep ink typography (#1c1917). NAV: Fixed 250px left <aside> sidebar navigation on desktop (>900px) collapsing into mobile drawer (use display:grid; grid-template-columns:250px 1fr on outer wrapper). HERO: Editorial serif display banner with thin hairline dividers. BODY: 2-column broadsheet showcase + vertical checklist + compact inquiry sheet. BAN: Do NOT use a sticky top navbar on desktop.",
    ),
    (
        "Swiss Minimalist Grid & Interactive Tabs",
        "THEME POLARITY: Crisp paper white (#ffffff) with 1px hairline borders (#d4d4d8) and bold geometric type. NAV: Centered masthead over split horizontal rule nav. HERO: Asymmetric 60/40 manifesto + right specification box. BODY: Working clickable JavaScript category tabs switching detail panels + 2-column specification matrix table. BAN: Do NOT use rounded gradient blobs or centered hero.",
    ),
    (
        "Asymmetric Bento Grid & Filterable Showcase",
        "THEME POLARITY: Soft tint surface (#f8fafc) with saturated accent tile highlights. NAV: Compact single-row floating capsule header. HERO: Centered display title + 4-tile asymmetric Bento CSS Grid collage (1 wide accent tile + 3 compact tiles). BODY: Working JavaScript filter pills (All / Core / Specialized / Advisory) filtering cards live + accordion workflow. BAN: Do NOT repeat a plain 3-column text card block.",
    ),
    (
        "Full-Bleed Gradient Banner & Overlapping KPI Strip",
        "THEME POLARITY: Rich gradient hero canvas transitioning cleanly to crisp white lower bands. NAV: Transparent overlay bar inside hero. HERO: Centered headline + pill CTA button. BODY: Overlapping 3-column highlight strip pulled upward (-42px margin-top) + numbered 01/02/03 zig-zag showcase blocks + compact footer. BAN: Do NOT use dark body or left sidebar.",
    ),
    (
        "Magazine Dual-Column Broadsheet",
        "THEME POLARITY: Warm stone & charcoal (#f5f5f4 / #18181b) with display Serif headlines (Playfair Display / Georgia) + crisp sans body. NAV: Double-border broadsheet masthead with edition label. HERO: Dual-column feature lead (large display headline left + curated index list right). BODY: 2x2 capability brief grid + centered consultation form. BAN: Do NOT use generic startup SaaS icon boxes.",
    ),
]

GEMINI_CURATED_PALETTES = [
    ("Cobalt & Ice", "Primary #1d4ed8, Accent #0284c7, Light Surface #f8fafc, Card #ffffff, Text #0f172a", "Plus Jakarta Sans + Inter"),
    ("Emerald & Warm Ivory", "Primary #047857, Accent #10b981, Light Surface #f6f9f7, Card #ffffff, Text #0f2419", "DM Sans + Georgia/serif accents"),
    ("Obsidian & Amber Gold", "Hero/Header #0f172a dark obsidian with crisp white text, Gold Accent #d97706, Body Surface #fafaf9, Text #1c1917", "Space Grotesk + Inter"),
    ("Ocean Teal & Crisp White", "Primary #0f766e, Accent #0891b2, Surface #f0fdfa, Card #ffffff, Text #134e4a", "Outfit + Inter"),
    ("Indigo & Cool Slate", "Primary #4338ca, Accent #6366f1, Surface #eef2ff, Card #ffffff, Text #1e1b4b", "Manrope + Inter"),
    ("Terracotta & Sand", "Primary #c2410c, Accent #ea580c, Surface #fffaf5, Card #ffffff, Text #291810", "Fraunces/Georgia display + Plus Jakarta Sans body"),
    ("Forest & Linen", "Primary #166534, Accent #65a30d, Surface #f7fee7, Card #ffffff, Text #142914", "Newsreader/Georgia display + DM Sans body"),
    ("Crimson & Pearl Slate", "Primary #be123c, Accent #e11d48, Surface #fff8f9, Card #ffffff, Text #1f1218", "Sora/Inter + system-ui"),
]

GEMINI_AUTO_TYPE_ROTATION = [
    "corporate",
    "saas",
    "agency",
    "consulting",
    "technology",
    "startup",
    "professional_services",
    "product_catalog",
    "portfolio",
    "editorial",
]


import threading as _threading
import site_composer as _site_composer
import site_designer as _site_designer
import site_photos as _site_photos
import ai_images as _ai_images

_GEMINI_ENDPOINT_CACHE: dict[str, tuple[str, str]] = {}
_GEMINI_MODELS_CACHE: dict[str, tuple[float, list[str], bool]] = {}
# How many AI page generations run at the same time (each takes ~30-90s). 8 stays under the
# free-tier 10 requests/minute limit; paid keys allow far more. Override with OCC_AI_PARALLEL.
_AI_PARALLEL = max(1, min(int(os.environ.get("OCC_AI_PARALLEL") or 8), 32))
_GEMINI_BATCH_SEM = _threading.Semaphore(_AI_PARALLEL)
# Own thread pool for S3 site building, so a big batch isn't capped by (or doesn't block) the
# default asyncio pool, which is only cpu_count+4 threads.
_S3_SITE_POOL = ThreadPoolExecutor(max_workers=24, thread_name_prefix="s3-site")
# (key_hash, provider, model) -> expiry time. Models that answered 404/429/400 are skipped for a
# while so every domain in a batch does not re-try the same dead models one by one.
_GEMINI_BAD_MODELS: dict[tuple[str, str, str], float] = {}
# (provider_kind, model) -> index of the thinking setting that model accepted (see _call_gemini_generate_content)
_GEMINI_THINKING_OK: dict = {}
_GEMINI_BAD_MODEL_TTL = 600


def _gemini_close_truncated_html(txt: str) -> str:
    """Make a cut-off (MAX_TOKENS) page usable: close any open <style>/<script>, then body/html."""
    low = txt.lower()
    tail = ""
    if low.rfind("<style") > low.rfind("</style>"):
        tail += "\n</style>\n</head><body>"
    if low.rfind("<script") > low.rfind("</script>"):
        tail += "\n</script>"
    if "</body>" not in low:
        tail += "\n</body>"
    tail += "\n</html>"
    return txt + tail


# ---------------------------------------------------------------------------
# Multi-provider AI (Tab 8): Gemini (above) + Claude + OpenAI-compatible APIs
# ---------------------------------------------------------------------------
AI_PROVIDERS: dict[str, dict] = {
    "gemini": {"label": "Google Gemini", "env": "GEMINI_API_KEY"},
    "claude": {
        "label": "Anthropic Claude",
        "env": "ANTHROPIC_API_KEY",
        "default_model": "claude-opus-5-5",
        "models": ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"],
    },
    "openai": {"label": "OpenAI (ChatGPT)", "env": "OPENAI_API_KEY", "base": "https://api.openai.com/v1"},
    "deepseek": {
        "label": "DeepSeek",
        "env": "DEEPSEEK_API_KEY",
        "base": "https://api.deepseek.com/v1",
        "default_model": "deepseek-chat",
    },
    "groq": {"label": "Groq", "env": "GROQ_API_KEY", "base": "https://api.groq.com/openai/v1"},
    "openrouter": {
        "label": "OpenRouter",
        "env": "OPENROUTER_API_KEY",
        "base": "https://openrouter.ai/api/v1",
        "default_model": "openrouter/auto",
    },
    "mistral": {
        "label": "Mistral AI",
        "env": "MISTRAL_API_KEY",
        "base": "https://api.mistral.ai/v1",
        "default_model": "mistral-large-latest",
    },
    "xai": {"label": "xAI Grok", "env": "XAI_API_KEY", "base": "https://api.x.ai/v1"},
}
# Claude models that accept server-side refusal fallbacks ("default" routing).
_CLAUDE_FALLBACK_MODELS = {"claude-opus-5-5", "claude-sonnet-5-5", "claude-fable-5-2", "claude-fable-5-1", "claude-opus-5"}
_AI_MODELS_CACHE: dict[str, tuple[float, list[str]]] = {}
_AI_BATCH_SEM = _threading.Semaphore(_AI_PARALLEL)
_AI_SYSTEM_PROMPT = (
    "You are an elite creative director, brand strategist, and senior frontend engineer. "
    "You output ONE complete, agency-grade, responsive single-file HTML5 document (rich semantic CSS with :root design tokens, "
    "Google Fonts, interactive vanilla JS components, and accessible WCAG AA contrast) and nothing else: no markdown fences, no commentary."
)


def _ai_provider_key(provider: str, api_key: str) -> str:
    cfg = AI_PROVIDERS.get(provider) or {}
    return (api_key or os.environ.get(cfg.get("env") or "", "") or "").strip()


def _ai_http_json(method: str, url: str, api_key: str, body: dict | None = None, timeout: int = 30, provider: str = ""):
    """Small urllib helper for the OpenAI-compatible providers. Returns (status, json|None, error_text)."""
    import ssl
    import urllib.request
    import urllib.error

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        # Some providers sit behind Cloudflare, which blocks Python's default User-Agent (error 1010).
        "User-Agent": "OperationsControlCenter/1.0 (+https://localhost)",
    }
    if provider == "openrouter":
        headers["X-Title"] = "Operations Control Center"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8", errors="replace")), ""
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        msg = raw[:300]
        try:
            j = json.loads(raw)
            err = j.get("error")
            if isinstance(err, dict):
                msg = err.get("message") or msg
            elif isinstance(err, str):
                msg = err
            elif j.get("message"):
                msg = str(j.get("message"))
        except Exception:
            pass
        return e.code, None, f"HTTP {e.code}: {str(msg)[:240]}"
    except Exception as exc:
        return 0, None, str(exc)[:240]


def _ai_version_key(model_id: str) -> tuple:
    nums = re.findall(r"\d+(?:\.\d+)?", model_id)
    return tuple(float(n) for n in nums[:3]) or (0.0,)


def _ai_list_models(provider: str, api_key: str) -> tuple[list[str], str]:
    """Model ids this key can use (OpenAI-compatible /models). Cached 10 minutes."""
    import time as _time

    cfg = AI_PROVIDERS.get(provider) or {}
    if provider == "claude":
        return list(cfg.get("models") or []), ""
    base = cfg.get("base")
    if not base:
        return [], "Unknown provider."
    ck = provider + ":" + hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    hit = _AI_MODELS_CACHE.get(ck)
    if hit and _time.time() - hit[0] < 600:
        return list(hit[1]), ""
    st, data, err = _ai_http_json("GET", f"{base}/models", api_key, timeout=20, provider=provider)
    if st != 200 or not isinstance(data, dict):
        return [], err or f"HTTP {st}"
    ids = [str(m.get("id")) for m in (data.get("data") or []) if isinstance(m, dict) and m.get("id")]
    skip = ("embed", "whisper", "tts", "audio", "realtime", "image", "dall-e", "moderation", "transcribe",
            "search", "guard", "vision", "ocr", "codex", "babbage", "davinci", "instruct", "computer-use", "speech")
    chat_ids = [m for m in ids if not any(s in m.lower() for s in skip)]
    if provider == "openai":
        chat_ids = [m for m in chat_ids if m.lower().startswith(("gpt-", "o"))]
    if provider == "xai":
        chat_ids = [m for m in chat_ids if "grok" in m.lower()]
    _AI_MODELS_CACHE[ck] = (_time.time(), chat_ids)
    return chat_ids, ""


def _ai_pick_model(provider: str, models: list[str]) -> str:
    cfg = AI_PROVIDERS.get(provider) or {}
    default = cfg.get("default_model") or ""
    if default and (not models or default in models or provider in ("openrouter", "claude")):
        return default
    if not models:
        return default

    def rank(m: str):
        low = m.lower()
        small = any(s in low for s in ("nano", "mini", "small", "tiny", "8b", "1b", "3b", "lite"))
        dated = bool(re.search(r"\d{4}-\d{2}-\d{2}|\d{4}$", low))
        preview = "preview" in low or "beta" in low
        pref = 0
        if provider == "groq" and "versatile" in low:
            pref = -1
        return (pref, small, preview, dated, tuple(-x for x in _ai_version_key(m)))

    return sorted(models, key=rank)[0]


def _ai_claude_generate(api_key: str, model: str, prompt: str, max_tokens: int, timeout: int, test_only: bool = False):
    """Claude via the official Anthropic SDK. Returns (text, stop_reason, used_model, error)."""
    try:
        import anthropic
    except ImportError:
        return "", "", model, "The 'anthropic' package is not installed on the server (pip install anthropic)."

    client = anthropic.Anthropic(api_key=api_key or None, timeout=float(timeout), max_retries=1)
    kwargs: dict = {
        "model": model,
        "max_tokens": max_tokens,
        "system": _AI_SYSTEM_PROMPT if not test_only else "Reply briefly.",
        "messages": [{"role": "user", "content": prompt}],
        "output_config": {"effort": "low" if test_only else ("high" if model.startswith("claude-fable") else "medium")},
    }
    if model in _CLAUDE_FALLBACK_MODELS:
        kwargs["betas"] = ["server-side-fallback-2026-07-01"]
        kwargs["fallbacks"] = "default"
    try:
        # Streaming: a full website is a long answer and would hit HTTP timeouts otherwise.
        with client.beta.messages.stream(**kwargs) as stream:
            msg = stream.get_final_message()
    except anthropic.AuthenticationError:
        return "", "", model, "Claude: invalid API key (401). Create one at console.anthropic.com → API Keys."
    except anthropic.PermissionDeniedError as e:
        return "", "", model, f"Claude: key not allowed to use {model} (403): {getattr(e, 'message', e)}"[:300]
    except anthropic.NotFoundError:
        return "", "", model, f"Claude: model '{model}' not found for this key (404)."
    except anthropic.RateLimitError as e:
        return "", "", model, f"Claude: rate limit / quota reached (429): {getattr(e, 'message', e)}"[:300]
    except anthropic.BadRequestError as e:
        m = str(getattr(e, "message", e))
        if "credit" in m.lower() or "billing" in m.lower():
            return "", "", model, "Claude: the account has no API credit. Add credit at console.anthropic.com → Billing."
        return "", "", model, f"Claude: bad request (400): {m}"[:300]
    except anthropic.APIStatusError as e:
        return "", "", model, f"Claude API error {e.status_code}: {getattr(e, 'message', e)}"[:300]
    except anthropic.APITimeoutError:
        return "", "", model, f"Claude did not finish within {timeout}s."
    except anthropic.APIConnectionError as e:
        return "", "", model, f"Claude: network error ({e})"[:300]

    stop = str(getattr(msg, "stop_reason", "") or "")
    if stop == "refusal":
        cat = getattr(getattr(msg, "stop_details", None), "category", None)
        return "", stop, model, f"Claude declined this request (refusal{', ' + str(cat) if cat else ''})."
    text = "".join(getattr(b, "text", "") for b in (msg.content or []) if getattr(b, "type", "") == "text")
    return text, stop, str(getattr(msg, "model", "") or model), ""


def _ai_openai_compat_generate(provider: str, api_key: str, model: str, prompt: str, max_tokens: int, timeout: int):
    """OpenAI / DeepSeek / Groq / OpenRouter / Mistral / xAI chat completions. Returns (text, finish, model, error)."""
    base = (AI_PROVIDERS.get(provider) or {}).get("base")
    tok_field = "max_completion_tokens" if provider == "openai" else "max_tokens"
    last_err = ""
    for limit in (max_tokens, 8192):
        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": _AI_SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            tok_field: limit,
        }
        st, data, err = _ai_http_json("POST", f"{base}/chat/completions", api_key, body, timeout=timeout, provider=provider)
        if st == 200 and isinstance(data, dict):
            choices = data.get("choices") or []
            if not choices:
                return "", "", model, f"{AI_PROVIDERS[provider]['label']}: empty answer."
            ch = choices[0] or {}
            content = (ch.get("message") or {}).get("content") or ""
            if isinstance(content, list):
                content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
            return str(content), str(ch.get("finish_reason") or ""), str(data.get("model") or model), ""
        last_err = err
        low = (err or "").lower()
        # Some models cap output lower than we ask: retry once with a smaller limit.
        if st == 400 and limit != 8192 and ("token" in low or "max" in low):
            continue
        break
    label = AI_PROVIDERS.get(provider, {}).get("label", provider)
    if last_err.startswith("HTTP 401"):
        return "", "", model, f"{label}: invalid API key (401)."
    if last_err.startswith("HTTP 402"):
        return "", "", model, f"{label}: no credit / payment required (402). Add credit to the account."
    if last_err.startswith("HTTP 429"):
        return "", "", model, f"{label}: rate limit or quota reached (429). {last_err[9:]}"[:300]
    if last_err.startswith("HTTP 404"):
        return "", "", model, f"{label}: model '{model}' not found for this key (404)."
    return "", "", model, f"{label}: {last_err}"[:300]


def _ai_generate_html(provider: str, api_key: str, model: str, prompt: str, timeout: int = 240) -> tuple[str | None, str, str]:
    """Generate a website with a non-Gemini provider. Returns (html|None, used_model, error)."""
    label = AI_PROVIDERS.get(provider, {}).get("label", provider)
    key = _ai_provider_key(provider, api_key)
    if not key and provider != "claude":
        return None, "", f"No {label} API key entered."
    model = (model or "").strip()
    if not model:
        models, _ = _ai_list_models(provider, key) if provider != "claude" else ([], "")
        model = _ai_pick_model(provider, models)
    if not model:
        return None, "", f"{label}: could not find a model for this key — type a model name in the Model box."

    with _AI_BATCH_SEM:  # a few at a time, so a big batch does not trip the provider's rate limit
        if provider == "claude":
            text, finish, used, err = _ai_claude_generate(key, model, prompt, 64000, timeout)
        else:
            text, finish, used, err = _ai_openai_compat_generate(provider, key, model, prompt, 16000, timeout)
    if err:
        return None, used or model, err

    txt = re.sub(r"^```(?:html)?\s*|\s*```$", "", (text or "").strip(), flags=re.I | re.S).strip()
    start = txt.lower().find("<!doctype")
    if start < 0:
        start = txt.lower().find("<html")
    if start > 0:
        txt = txt[start:]
    low = txt.lower()
    truncated = finish in ("max_tokens", "length", "MAX_TOKENS")
    if "</html>" not in low and "<body" in low and len(txt) >= 4000:
        txt = _gemini_close_truncated_html(txt)
        low = txt.lower()
    if "<html" not in low or "</html>" not in low or len(txt) < 1200:
        why = "cut off (output limit)" if truncated else "no full <html> page in the answer"
        return None, used, f"{label} ({used}): incomplete HTML ({len(txt)} chars, {why})."
    if "<!doctype html>" not in low:
        txt = "<!DOCTYPE html>\n" + txt
    return txt, used, ""


def _ai_test_connection(provider: str, api_key: str, model: str = "") -> dict:
    label = AI_PROVIDERS.get(provider, {}).get("label", provider)
    key = _ai_provider_key(provider, api_key)
    if not key and provider != "claude":
        return {"ok": False, "connected": False, "reason": f"No {label} API key entered."}
    prefix = f"{key[:6]}..." if len(key) > 6 else "(server credentials)"
    models: list[str] = []
    if provider != "claude":
        models, lerr = _ai_list_models(provider, key)
        if lerr and not model:
            return {"ok": False, "connected": False, "reason": f"Not connected ({prefix}) — {label}: {lerr}"}
    use_model = (model or "").strip() or _ai_pick_model(provider, models)
    if not use_model:
        return {"ok": False, "connected": False, "reason": f"{label}: key works but no chat model found — type one in the Model box.", "models": models}
    if provider == "claude":
        text, _, used, err = _ai_claude_generate(key, use_model, "Reply with OK", 1024, 60, test_only=True)
    else:
        text, _, used, err = _ai_openai_compat_generate(provider, key, use_model, "Reply with OK", 64, 60)
    if err:
        return {"ok": False, "connected": False, "reason": f"Not connected ({prefix}) — {err}"}
    return {
        "ok": True,
        "connected": True,
        "model": f"{label} • {used or use_model}",
        "reason": f"Connected via {label} ({prefix}).",
        "models": (models or AI_PROVIDERS.get(provider, {}).get("models", []))[:150],
    }


def _get_gemini_models_to_try() -> list[str]:
    env_model = (os.environ.get("GEMINI_MODEL") or "").strip()
    # Full-size models first: "lite" models write noticeably plainer websites, so they are last resorts.
    candidates = [
        env_model,
        "gemini-flash-latest",
        "gemini-2.5-flash",
        "gemini-2.5-pro",
        "gemini-2.0-flash",
        "gemini-flash-lite-latest",
        "gemini-2.5-flash-lite",
        "gemini-2.0-flash-lite",
    ]
    out = []
    for m in candidates:
        if m and m not in out:
            out.append(m)
    return out


def _discover_gemini_studio_models(api_key: str, timeout: int = 10) -> tuple[list[str], bool]:
    """Query Google AI Studio ListModels to discover live generateContent models for this key."""
    import ssl
    import urllib.request

    try:
        req = urllib.request.Request(
            "https://generativelanguage.googleapis.com/v1beta/models?pageSize=100",
            headers={"x-goog-api-key": api_key},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        discovered = []
        for item in data.get("models") or []:
            if not isinstance(item, dict):
                continue
            methods = item.get("supportedGenerationMethods") or []
            if "generateContent" not in methods:
                continue
            name = str(item.get("name") or "").removeprefix("models/").strip()
            low = name.lower()
            if not name or ("gemini" not in low and "gemma-3" not in low):
                continue
            if any(
                skip in low
                for skip in (
                    "embedding",
                    "aqa",
                    "imagen",
                    "veo",
                    "tts",
                    "robotics",
                    "computer-use",
                    "image",
                    "audio",
                    "live",
                    "customtools",
                )
            ):
                continue
            discovered.append(name)

        def _score(m: str) -> tuple[int, int, str]:
            ml = m.lower()
            is_preview = ("preview" in ml) or ("exp" in ml) or ml.startswith("gemini-3")
            # Full-size flash/pro models before any "lite" model (lite pages are visibly plainer).
            if "gemini-2.5-flash" in ml and "lite" not in ml and not is_preview:
                return (0, 0, ml)
            if "gemini" in ml and "flash" in ml and "lite" not in ml and not is_preview:
                return (1, 0, ml)
            if "gemini-2.5-pro" in ml and not is_preview:
                return (2, 0, ml)
            if "gemini-2.0-flash" in ml and "lite" not in ml and not is_preview:
                return (3, 0, ml)
            if "gemini" in ml and "lite" in ml and not is_preview:
                return (5, 0 if "2.5" in ml else 1, ml)
            if "gemini" in ml and not is_preview:
                return (6, 0 if "flash" in ml else 1, ml)
            if "gemini" in ml:
                return (7, 0 if "flash" in ml else 1, ml)
            if "gemma-3-27b" in ml:
                return (8, 0, ml)
            if "gemma-3-12b" in ml:
                return (8, 1, ml)
            if "gemma-3" in ml:
                return (8, 2, ml)
            return (9, 0, ml)

        discovered.sort(key=_score)
        return discovered[:12], True
    except Exception:
        return [], False


def _call_gemini_generate_content(
    api_key: str,
    payload: dict,
    timeout: int = 45,
    html_validator: bool = False,
    max_attempts: int = 0,
    total_budget_s: float = 0,
    preferred_model: str = "",
) -> tuple[dict | None, str, str, str]:
    """Call Gemini API across Google AI Studio and Vertex AI Express endpoints.

    max_attempts / total_budget_s cap how many models are tried and for how long in total
    (0 = no cap), so one slow domain cannot hold the whole deploy for many minutes.
    """
    import ssl
    import urllib.parse
    import urllib.request
    import urllib.error

    key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    static_models = _get_gemini_models_to_try()
    import time as _time
    cached_models = _GEMINI_MODELS_CACHE.get(key_hash)
    if cached_models and (_time.time() - cached_models[0]) < 300:
        discovered, studio_auth_ok = list(cached_models[1]), bool(cached_models[2])
    else:
        discovered, studio_auth_ok = _discover_gemini_studio_models(api_key, timeout=min(timeout, 10))
        if studio_auth_ok:
            _GEMINI_MODELS_CACHE[key_hash] = (_time.time(), list(discovered), True)
    studio_models = []
    seed_studio = [*discovered, *static_models] if not (studio_auth_ok and discovered) else [
        *discovered,
        *[m for m in static_models[:4] if m not in discovered],
    ]
    for m in seed_studio:
        if m and m not in studio_models:
            studio_models.append(m)

    attempts: list[tuple[str, str]] = []
    cached = _GEMINI_ENDPOINT_CACHE.get(key_hash)
    if cached and not (studio_auth_ok and cached[0] == "vertex_express"):
        attempts.append(cached)

    # If ListModels on generativelanguage.googleapis.com succeeded (HTTP 200), this key belongs to
    # Gemini AI Studio even if it starts with AQ.; otherwise keep AQ. routed to Vertex Express first.
    if api_key.startswith("AQ.") and not studio_auth_ok:
        for m in static_models:
            if ("vertex_express", m) not in attempts:
                attempts.append(("vertex_express", m))
        for m in studio_models:
            if ("gemini_studio", m) not in attempts:
                attempts.append(("gemini_studio", m))
    else:
        for m in studio_models:
            if ("gemini_studio", m) not in attempts:
                attempts.append(("gemini_studio", m))
        if api_key.startswith("AQ.") or not studio_auth_ok:
            for m in static_models:
                if ("vertex_express", m) not in attempts:
                    attempts.append(("vertex_express", m))

    ctx = ssl.create_default_context()
    studio_errors: list[tuple[int, str, str]] = []
    vertex_errors: list[tuple[int, str, str]] = []
    skip_vertex = False
    skip_studio = False

    now = _time.time()
    for bad_key in [k for k, exp in _GEMINI_BAD_MODELS.items() if exp < now]:
        _GEMINI_BAD_MODELS.pop(bad_key, None)
    # Never drop models: just try recently-failed ones last, so one bad answer can't lock the key out.
    attempts = [a for a in attempts if (key_hash, a[0], a[1]) not in _GEMINI_BAD_MODELS] + [
        a for a in attempts if (key_hash, a[0], a[1]) in _GEMINI_BAD_MODELS
    ]
    pref = (preferred_model or "").strip().removeprefix("models/")
    if pref:
        # The model typed in Tab 8's Model box goes first.
        pref_kind = "vertex_express" if (api_key.startswith("AQ.") and not studio_auth_ok) else "gemini_studio"
        attempts = [(pref_kind, pref)] + [a for a in attempts if a != (pref_kind, pref)]

    def _mark_bad(kind: str, model: str, ttl: float = _GEMINI_BAD_MODEL_TTL):
        _GEMINI_BAD_MODELS[(key_hash, kind, model)] = _time.time() + ttl

    quota_ids: set[str] = set()
    retry_secs: list[float] = []
    busy_retry_at: dict[tuple[str, str], float] = {}
    busy_tries: dict[tuple[str, str], int] = {}
    busy_models: list[str] = []

    with _GEMINI_BATCH_SEM:
        started_at = _time.time()
        tried = 0
        for provider_kind, model_name in attempts:
            if provider_kind == "vertex_express" and skip_vertex:
                continue
            if provider_kind == "gemini_studio" and skip_studio:
                continue
            if max_attempts and tried >= max_attempts:
                break
            elapsed = _time.time() - started_at
            if total_budget_s and elapsed >= total_budget_s - 5:
                break
            # A model that was busy (HTTP 503 "high demand") is retried once or twice after a pause.
            wait_until = busy_retry_at.get((provider_kind, model_name), 0)
            if wait_until:
                pause = wait_until - _time.time()
                if total_budget_s:
                    pause = min(pause, total_budget_s - 10 - (_time.time() - started_at))
                if pause > 0:
                    _time.sleep(pause)
                elapsed = _time.time() - started_at
                if total_budget_s and elapsed >= total_budget_s - 5:
                    break
            tried += 1
            call_timeout = timeout
            if total_budget_s:
                call_timeout = max(10, min(timeout, int(total_budget_s - elapsed)))

            q_model = urllib.parse.quote(model_name, safe="")
            if provider_kind == "vertex_express":
                endpoint = f"https://aiplatform.googleapis.com/v1/publishers/google/models/{q_model}:generateContent"
                provider_label = "Vertex AI Express"
            else:
                endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{q_model}:generateContent"
                provider_label = "Gemini AI Studio"

            req_payload = dict(payload)
            low_model = model_name.lower()
            # Flash models "think" before answering; for a long HTML page that thinking eats the
            # output budget (cut-off pages) and adds a lot of time. Turn it off for flash models.
            add_thinking_off = (
                ("2.5" in low_model or "flash" in low_model)
                and "pro" not in low_model
                and "gemma" not in low_model
                and isinstance(req_payload.get("generationConfig"), dict)
                and int(req_payload["generationConfig"].get("maxOutputTokens") or 0) > 512
            )
            # Thinking settings to try, in order. Gemini 2.5 accepts thinkingBudget=0 (thinking off);
            # newer models behind the "-latest" aliases may reject it with a bare "invalid argument"
            # and want thinkingLevel instead; as a last resort send no thinking setting at all.
            # The variant that worked is remembered per model so later domains skip failed ones.
            thinking_variants: list = [None]
            if add_thinking_off:
                thinking_variants = [{"thinkingBudget": 0}, {"thinkingLevel": "low"}, None]
                known = _GEMINI_THINKING_OK.get((provider_kind, model_name))
                if known is not None and known in range(len(thinking_variants)):
                    thinking_variants = thinking_variants[known:]
            base_gc = dict(req_payload.get("generationConfig") or {})
            base_gc.pop("thinkingConfig", None)

            for thinking_try, think_cfg in enumerate(thinking_variants):
                gc = dict(base_gc)
                if think_cfg is not None:
                    gc["thinkingConfig"] = dict(think_cfg)
                req_payload["generationConfig"] = gc
                req_bytes = json.dumps(req_payload).encode("utf-8")
                retry_without_thinking = False
                try:
                    req = urllib.request.Request(
                        endpoint,
                        data=req_bytes,
                        headers={
                            "Content-Type": "application/json",
                            "x-goog-api-key": api_key,
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=call_timeout, context=ctx) as resp:
                        raw = json.loads(resp.read().decode("utf-8", errors="replace"))
                    candidates = raw.get("candidates") or []
                    if not candidates:
                        block = ((raw.get("promptFeedback") or {}).get("blockReason")) or "empty candidates"
                        err_item = (200, model_name, f"{provider_label} ({model_name}): {block}")
                        (vertex_errors if provider_kind == "vertex_express" else studio_errors).append(err_item)
                        if cached == (provider_kind, model_name):
                            _GEMINI_ENDPOINT_CACHE.pop(key_hash, None)
                        break
                    if html_validator:
                        cand0 = candidates[0]
                        parts = (cand0.get("content") or {}).get("parts") or []
                        txt = "".join(p.get("text", "") for p in parts if isinstance(p, dict)).strip()
                        txt = re.sub(r"^```(?:html)?\s*|\s*```$", "", txt, flags=re.I | re.S).strip()
                        low = txt.lower()
                        finish = str(cand0.get("finishReason") or "")
                        if (
                            "</html>" not in low
                            and finish == "MAX_TOKENS"
                            and "<body" in low
                            and len(txt) >= 4000
                        ):
                            # Long page that ran out of output tokens: close it instead of throwing
                            # the whole answer away and starting again on another model.
                            txt = _gemini_close_truncated_html(txt)
                            low = txt.lower()
                            cand0 = dict(cand0)
                            cand0["content"] = {"role": "model", "parts": [{"text": txt}]}
                            raw = dict(raw)
                            raw["candidates"] = [cand0, *candidates[1:]]
                        if "<html" not in low or "</html>" not in low or len(txt) < 1200:
                            why = f"finish={finish}" if finish and finish != "STOP" else "no full <html> page in the answer"
                            err_item = (200, model_name, f"{provider_label} ({model_name}): incomplete HTML ({len(txt)} chars, {why})")
                            (vertex_errors if provider_kind == "vertex_express" else studio_errors).append(err_item)
                            if cached == (provider_kind, model_name):
                                _GEMINI_ENDPOINT_CACHE.pop(key_hash, None)
                            break
                    _GEMINI_ENDPOINT_CACHE[key_hash] = (provider_kind, model_name)
                    if add_thinking_off:
                        full = [{"thinkingBudget": 0}, {"thinkingLevel": "low"}, None]
                        _GEMINI_THINKING_OK[(provider_kind, model_name)] = full.index(think_cfg) if think_cfg in full else 2
                    return raw, model_name, provider_label, ""
                except urllib.error.HTTPError as e:
                    if cached == (provider_kind, model_name):
                        _GEMINI_ENDPOINT_CACHE.pop(key_hash, None)
                    try:
                        err_body = json.loads(e.read().decode("utf-8", errors="replace"))
                        msg = ((err_body.get("error") or {}).get("message")) or f"HTTP {e.code}"
                        if e.code == 429:
                            for det in (err_body.get("error") or {}).get("details") or []:
                                for viol in det.get("violations") or []:
                                    qid = str(viol.get("quotaId") or "")
                                    if qid:
                                        quota_ids.add(qid)
                                rd = str(det.get("retryDelay") or "").rstrip("s")
                                if rd.replace(".", "", 1).isdigit():
                                    retry_secs.append(float(rd))
                    except Exception:
                        msg = f"HTTP {e.code}"
                    if (
                        e.code == 400
                        and thinking_try < len(thinking_variants) - 1
                        and ("thinking" in msg.lower() or "invalid argument" in msg.lower())
                        and "thinkingConfig" in (req_payload.get("generationConfig") or {})
                    ):
                        retry_without_thinking = True  # same model, next thinking setting
                    else:
                        tried -= 1  # instant HTTP errors are cheap: don't use up the attempt limit
                        if e.code == 404 or (e.code == 400 and "not found" in msg.lower()):
                            _mark_bad(provider_kind, model_name)
                        elif e.code == 429:
                            # Usually a per-minute rate limit: only push it back briefly.
                            _mark_bad(provider_kind, model_name, 60)
                        elif e.code in (500, 502, 503, 504) or "high demand" in msg.lower() or "overloaded" in msg.lower():
                            # Google is temporarily busy on this model: let other domains use other
                            # models for a bit, and retry this one later in the same call.
                            _mark_bad(provider_kind, model_name, 90)
                            if model_name not in busy_models:
                                busy_models.append(model_name)
                            akey = (provider_kind, model_name)
                            n_busy = busy_tries.get(akey, 0)
                            if n_busy < 2:
                                busy_tries[akey] = n_busy + 1
                                busy_retry_at[akey] = _time.time() + (5 if n_busy == 0 else 15)
                                attempts.append(akey)
                        err_item = (int(e.code), model_name, f"{provider_label} ({model_name}): {msg[:150]}")
                        if provider_kind == "vertex_express":
                            vertex_errors.append(err_item)
                            if e.code in (401, 403):
                                skip_vertex = True
                        else:
                            studio_errors.append(err_item)
                            if e.code in (401, 403) or "api key not valid" in msg.lower():
                                skip_studio = True
                except Exception as exc:
                    if cached == (provider_kind, model_name):
                        _GEMINI_ENDPOINT_CACHE.pop(key_hash, None)
                    err_item = (0, model_name, f"{provider_label} ({model_name}): {str(exc)[:110]}")
                    (vertex_errors if provider_kind == "vertex_express" else studio_errors).append(err_item)
                if not retry_without_thinking:
                    break

    if not studio_errors and not vertex_errors and total_budget_s:
        return None, "", "", f"Gemini did not answer within the {int(total_budget_s)}s time limit."

    real_errors = [x for x in [*studio_errors, *vertex_errors] if x[0] != 404]
    if busy_models and real_errors and all(
        x[0] in (500, 502, 503, 504) or "high demand" in x[2].lower() or "overloaded" in x[2].lower()
        for x in real_errors
    ):
        return (
            None,
            "",
            "",
            f"Google Gemini is overloaded right now (HTTP 503 'high demand' on {', '.join(busy_models[:5])}). "
            "Each model was retried automatically. This is on Google's side, not your key: wait 1–2 minutes and "
            "try again, type a specific model such as gemini-2.5-flash in the Model box, or pick another AI provider.",
        )

    if studio_auth_ok and studio_errors:
        quota_models = [m for code, m, _ in studio_errors if code == 429]
        usable_errors = [x for x in studio_errors if x[0] != 404]  # 404 = model retired, not the real problem
        if quota_models and len(quota_models) >= max(1, len(usable_errors) - 1):
            wait_h = (min(retry_secs) / 3600.0) if retry_secs else 0
            wait_txt = (
                f" Google says retry in about {wait_h:.0f} hour(s)." if wait_h >= 1
                else (f" Google says retry in about {int(min(retry_secs))} seconds." if retry_secs else "")
            )
            if any("PerDay" in q for q in quota_ids):
                free = "free-tier " if any("FreeTier" in q for q in quota_ids) else ""
                return (
                    None,
                    "",
                    "",
                    f"Key is valid, but its {free}DAILY Gemini quota is used up on every available model "
                    f"({', '.join(quota_models[:4])}).{wait_txt} Fix: wait for the daily reset, or enable billing "
                    "on this key's Google Cloud project (aistudio.google.com → Get API key → Set up billing), "
                    "or use a key from a different project.",
                )
            if any("PerMinute" in q for q in quota_ids):
                return (
                    None,
                    "",
                    "",
                    f"Key is valid, but the per-minute Gemini rate limit was hit ({', '.join(quota_models[:4])}).{wait_txt} "
                    "Wait a minute and try again, or deploy fewer domains at once.",
                )
            tested_str = ", ".join(m for _, m, _ in studio_errors[:5])
            return (
                None,
                "",
                "",
                f"Gemini AI Studio key authenticated (ListModels OK), but HTTP 429 quota/billing limit is exhausted on tested models ({tested_str}). Enable billing or check Free Tier quota in Google AI Studio (aistudio.google.com) / Google Cloud Console, or use a key with active quota.",
            )
        uniq_studio = []
        for _, _, msg in studio_errors:
            if msg not in uniq_studio:
                uniq_studio.append(msg)
            if len(uniq_studio) >= 2:
                break
        return None, "", "", " | ".join(uniq_studio)

    all_errors = [msg for _, _, msg in [*studio_errors, *vertex_errors]]
    uniq_errs = []
    for err in all_errors:
        if err not in uniq_errs:
            uniq_errs.append(err)
        if len(uniq_errs) >= 2:
            break
    return None, "", "", (" | ".join(uniq_errs) if uniq_errs else "Could not reach Gemini API.")


def _build_gemini_variation_blueprint(
    domain: str,
    brand: str,
    batch_idx: int = 0,
    total_domains: int = 1,
    website_type: str = "auto",
    industry: str = "auto_domain",
    custom_industry: str = "",
    custom_prompt: str = "",
    regen_seed: int = 0,
    ref_corpus: str = "",
    ref_data: dict | None = None,
) -> dict:
    clean_type = (website_type or "auto").strip().lower()
    digest = hashlib.sha256(f"{domain}::{batch_idx}::{regen_seed}".encode("utf-8")).hexdigest()
    h1 = int(digest[0:8], 16)
    h2 = int(digest[8:16], 16)
    h3 = int(digest[16:24], 16)

    if clean_type == "auto" or clean_type not in WEBSITE_TYPE_CATALOG:
        non_auto = [k for k in GEMINI_AUTO_TYPE_ROTATION if k in WEBSITE_TYPE_CATALOG] or [
            k for k in WEBSITE_TYPE_CATALOG.keys() if k != "auto"
        ]
        resolved_type_key = non_auto[(batch_idx + regen_seed) % len(non_auto)]
    else:
        resolved_type_key = clean_type

    type_label = WEBSITE_TYPE_CATALOG.get(resolved_type_key, (resolved_type_key.title(), []))[0]
    profile = _analyze_domain_profile(
        domain=domain,
        industry=industry,
        custom_industry=custom_industry,
        website_type=resolved_type_key if clean_type != "auto" else "auto",
        custom_prompt=custom_prompt,
        ref_corpus=ref_corpus,
        batch_idx=batch_idx + regen_seed,
    )
    layout_idx = (batch_idx + regen_seed) % len(GEMINI_LAYOUT_BLUEPRINTS)
    pal_idx = (batch_idx + regen_seed) % len(GEMINI_CURATED_PALETTES)
    layout_name, layout_desc = GEMINI_LAYOUT_BLUEPRINTS[layout_idx]
    palette_name, palette_spec, font_stack = GEMINI_CURATED_PALETTES[pal_idx]
    sibling_layouts = [
        GEMINI_LAYOUT_BLUEPRINTS[i][0]
        for i in range(len(GEMINI_LAYOUT_BLUEPRINTS))
        if i != layout_idx
    ]
    prompt_dir = _parse_prompt_directives(custom_prompt)
    if prompt_dir.get("color_key"):
        acc, soft, brd, ink, _ = prompt_dir["color_key"]
        palette_name = f"Prompt-Specified ({palette_name})"
        palette_spec = f"Primary {acc}, Accent {ink}, Surface {soft}, Border {brd}, Text #0f172a"
    elif isinstance(ref_data, dict) and ref_data.get("ok") and ref_data.get("accent_color"):
        ref_pal = _derive_palette_from_hex(ref_data["accent_color"])
        if ref_pal:
            palette_name = f"Reference-Inspired ({ref_data.get('host') or 'URL'})"
            palette_spec = f"Primary {ref_pal['accent']}, Accent {ref_pal['ink']}, Surface {ref_pal['accent_soft']}, Border {ref_pal['border']}, Text #0f172a"

    stem = (domain.split(".")[0] or domain).replace("-", " ").replace("_", " ")
    niche_seed = profile.get("niche_seed") or {}
    return {
        "resolved_type_key": resolved_type_key,
        "type_label": type_label,
        "resolved_industry": profile.get("industry") or industry,
        "sector_label": profile.get("sector_label") or "",
        "niche_seed": niche_seed,
        "layout_name": layout_name,
        "layout_desc": layout_desc,
        "sibling_avoid": ", ".join(sibling_layouts[:3]),
        "palette_name": palette_name,
        "palette_spec": palette_spec,
        "font_stack": font_stack,
        "domain_hint_tokens": stem,
        "batch_position": f"{batch_idx + 1} of {max(1, total_domains)}",
    }


def _generate_gemini_site_with_meta(
    domain: str,
    brand: str,
    website_type: str,
    industry: str,
    custom_prompt: str,
    reference_url: str,
    gemini_api_key: str = "",
    batch_idx: int = 0,
    total_domains: int = 1,
    custom_industry: str = "",
    regen_seed: int = 0,
    include_infoscience: bool = False,
    include_address: bool = False,
    address_country: str = "india",
    address_countries: list[str] | None = None,
    email_from_name: str = "",
    include_newsletter: bool = False,
    include_legal_pages: bool = False,
    include_email_prefs: bool = False,
    include_cookie_banner: bool = False,
    include_faq: bool = False,
    include_social_links: bool = False,
    include_photos: bool = False,
    include_subscriber_count: bool = False,
    subscriber_count_text: str = "",
    ai_provider: str = "gemini",
    ai_model: str = "",
    photos_api_key: str = "",
    photo_ai: dict | None = None,
    site_pages: dict | None = None,
    batch_key: str = "",
) -> tuple[str | None, str, str, dict]:
    ai_provider = (ai_provider or "gemini").strip().lower()
    if ai_provider not in AI_PROVIDERS:
        ai_provider = "gemini"
    ref_data = _get_reference_site_cached(reference_url) if (reference_url or "").strip() else {}
    blueprint = _build_gemini_variation_blueprint(
        domain=domain,
        brand=brand,
        batch_idx=batch_idx,
        total_domains=total_domains,
        website_type=website_type,
        industry=industry,
        custom_industry=custom_industry,
        custom_prompt=custom_prompt,
        regen_seed=regen_seed,
        ref_corpus=ref_data.get("corpus", ""),
        ref_data=ref_data,
    )

    api_key = _ai_provider_key(ai_provider, gemini_api_key)
    if not api_key and ai_provider != "claude":
        return None, "", f"No {AI_PROVIDERS[ai_provider]['label']} API key provided.", blueprint

    resolved_email = _resolve_domain_email(domain, email_from_name)

    if include_address:
        addr_text, country_label = _pick_address_for_countries(domain, address_countries or [address_country])
        address_rule = (
            f"In the contact section, display 'Address: {addr_text}' first and '{resolved_email}' directly underneath "
            f"as plain, unboxed text in regular font weight (font-weight: 400 — NOT bold, and do NOT wrap in bordered boxes or pills). "
            f"Use only this co-working space address in {country_label} and do NOT include any phone number."
        )
    else:
        address_rule = (
            f"In the contact section, display '{resolved_email}' as plain, unboxed text in regular font weight "
            "(font-weight: 400 — NOT bold, and do NOT wrap in a bordered box or pill). "
            "Do NOT include any physical street address or phone number anywhere on the page."
        )

    if include_infoscience:
        footer_rule = (
            f"Include '&copy; 2026 {brand} ({domain}). All rights reserved.' and "
            "'Web Infrastructure by <a href=\"https://infoscience.co\" target=\"_blank\" rel=\"noopener\">Infoscience</a>' in the footer."
        )
    else:
        footer_rule = (
            f"Include '&copy; 2026 {brand} ({domain}). All rights reserved.' in the footer. "
            "Do NOT mention 'Infoscience' or 'infoscience.co' anywhere."
        )

    opt_features = []
    if include_newsletter:
        opt_features.append(
            "a centered dark newsletter card (#0b1120) with a serif heading, short description, pill-shaped email input (you@example.com), white pill Subscribe button, and 'We respect your privacy. Unsubscribe at any time.' linking Unsubscribe to 'unsubscribe.html'"
        )
    if include_legal_pages:
        opt_features.append("Privacy Policy and Terms of Service links/modals in the footer")
    if include_email_prefs:
        opt_features.append("an Unsubscribe / Email Preferences link to 'unsubscribe.html' in the footer")
    if include_cookie_banner:
        opt_features.append("a dismissible Cookie Consent banner")
    if include_faq:
        opt_features.append("an interactive FAQ accordion section with domain-authentic questions and answers")
    if include_social_links:
        opt_features.append("quick navigation links in the footer")
    sub_count_display = (
        _resolve_subscriber_count_display(domain, subscriber_count_text, batch_idx=batch_idx)
        if include_subscriber_count
        else ""
    )
    if include_subscriber_count and sub_count_display:
        opt_features.append(
            f"a subtle subscriber proof badge showing '{sub_count_display}' (placed cleanly inside the newsletter card if newsletter is enabled, or in the hero/reader proof strip)"
        )

    optional_modules_rule = (
        f"9. Include these selected optional modules: {'; '.join(opt_features)}. Add other modules only if the user's prompt asks for them."
        if opt_features
        else "9. Do NOT add newsletter signup boxes, cookie banners, FAQ sections, subscriber counts, or policy modals unless explicitly requested in the user prompt."
    )
    if not include_subscriber_count:
        optional_modules_rule += " Do NOT display any subscriber count or reader-count claim anywhere on the page."

    ai_photos: list[dict] = []
    if include_photos:
        ai_photos, _ = _site_photos.pick_photos(
            domain,
            blueprint.get("resolved_industry") or "",
            bucket=(blueprint.get("niche_seed") or {}).get("bucket", "business") if isinstance(blueprint.get("niche_seed"), dict) else "business",
            sector_label=blueprint.get("sector_label") or "",
            api_key=photos_api_key,
            ai=photo_ai,
            count=8,
            batch_idx=batch_idx,
            batch_key=batch_key,
        )
    if ai_photos:
        photo_list = "; ".join(f"{p['url']} (shows: {p['alt'][:80]})" for p in ai_photos)
        photos_rule = (
            "8. Use these real photos for this business's vertical (and no other image URLs) with <img src=\"...\" alt=\"...\"> "
            "or CSS background-image, e.g. in the hero, the about section and a small gallery, each with object-fit: cover: "
            f"{photo_list}."
        )
    elif include_photos:
        photos_rule = "8. Include 1 or 2 crisp, domain-relevant inline <svg> illustrations/diagrams built cleanly inside CSS containers (do NOT use broken external image URLs)."
    else:
        photos_rule = "8. Do NOT include photos, <img> tags, or decorative <svg> illustrations unless explicitly requested in the user prompt."

    if site_pages is not None:
        menu = [site_pages[k] or SITE_PAGE_DEFAULT_LABELS[k] for k in SITE_PAGE_KEYS if k in site_pages and k != "contact"]
        left_out = [SITE_PAGE_DEFAULT_LABELS[k] for k in SITE_PAGE_KEYS if k not in site_pages]
        nav_rule = (
            "The header menu must have exactly these buttons, in this order, each linking to its own section on the page: "
            + (", ".join(menu) or "(none)")
            + (f"; plus a highlighted '{site_pages['contact'] or 'Contact'}' button linking to the contact section" if "contact" in site_pages else "")
            + "." + (f" Do NOT include these sections or menu buttons: {', '.join(left_out)}." if left_out else "")
        )
    else:
        nav_rule = ""

    niche_hint = ""
    if blueprint.get("sector_label"):
        niche_hint = f"\n- Assigned Real-World Business Sector (build the business authentically around this sector): {blueprint['sector_label']}"
    niche_seed = blueprint.get("niche_seed") or {}
    if isinstance(niche_seed, dict) and niche_seed.get("services"):
        sample_topics = "; ".join(s[0] for s in niche_seed["services"][:3])
        niche_hint += f"\n- Suggested Domain-Authentic Subject Pillars (adapt uniquely to {brand}): {sample_topics}"

    prompt_block = (
        f"You are an elite creative director, brand strategist, and senior frontend engineer.\n"
        f"Build a COMPLETE, agency-grade, modern, publication-quality, single-file HTML5 website (rich CSS with :root variables + polished interactive <script>, ~450-750 lines) "
        f"tailored specifically for the domain '{domain}' (Brand Name: '{brand}', Domain Keywords: '{blueprint['domain_hint_tokens']}').\n\n"
        f"BATCH UNIQUENESS MANDATE (CRITICAL):\n"
        f"- This site is item {blueprint['batch_position']} in a multi-domain deployment batch (variation seed: {regen_seed}).\n"
        f"- EVERY domain in the batch MUST look structurally, visually, and editorially like an unrelated company—NEVER reuse the same layout skeleton, header style, color theme, or section cadence.\n"
        f"- FORBIDDEN sibling styles: {blueprint.get('sibling_avoid', '')}. Follow ONLY your assigned Blueprint below.\n"
        f"- Strictly FORBIDDEN generic AI phrases: 'Empowering your business', 'Unlock your potential', 'Next-gen solutions', 'Transform your workflow', 'Lorem ipsum', 'Acme'. Write crisp, domain-authentic copy grounded in '{brand}' and '{blueprint.get('sector_label') or blueprint['resolved_industry']}'.\n\n"
        f"ASSIGNED ARCHITECTURAL & VISUAL BLUEPRINT (MANDATORY FOR {domain}):\n"
        f"- Website Archetype: {blueprint['type_label']} ({blueprint['resolved_type_key']})\n"
        f"- Industry / Focus: {blueprint['resolved_industry']}{niche_hint}\n"
        f"- MANDATORY Layout Architecture ({blueprint['layout_name']}): {blueprint['layout_desc']}\n"
        f"- Color System ({blueprint['palette_name']}): {blueprint['palette_spec']}\n"
        f"- Typography Stack: Load a Google Font <link> matching {blueprint['font_stack']} and use fluid clamp() scale for headings.\n"
        f"- Reference Inspiration URL: {reference_url or 'None'}\n"
        + (
            f"REFERENCE WEBSITE BRIEF (extracted live from the Reference URL — adapt its visual rhythm, accent palette, navigation flow, and topic focus to '{brand}' ({domain}) WITHOUT copying '{ref_data.get('host') or reference_url}' brand names or verbatim copy):\n"
            f"  * Reference Title: {ref_data.get('title') or ref_data.get('host') or reference_url}\n"
            f"  * Reference Description: {ref_data.get('description') or 'N/A'}\n"
            f"  * Reference Accent Color: {ref_data.get('accent_color') or 'Auto'}\n"
            f"  * Reference Nav Links: {', '.join(ref_data.get('nav_items') or []) or 'N/A'}\n"
            f"  * Reference Headings: {' | '.join((ref_data.get('headings') or [])[:6]) or 'N/A'}\n"
            f"  * Reference CTA Style: {', '.join(ref_data.get('cta_labels') or []) or 'N/A'}\n"
            f"  * Reference Copy Themes: {' | '.join((ref_data.get('snippets') or [])[:3]) or 'N/A'}\n"
            if ref_data.get("ok")
            else ""
        )
        + f"- User Custom Prompt: see the USER INSTRUCTIONS section at the end (it overrides this blueprint).\n\n"
        f"STRICT TECHNICAL & VISUAL CRAFT RULES:\n"
        f"1. Output ONLY raw valid HTML starting with <!DOCTYPE html> and ending with </html>. Do NOT wrap in markdown code fences.\n"
        f"2. Implement authentic, domain-specific section headings, realistic offering names, real-world use cases, and crisp microcopy unique to '{brand}' ({domain}).\n"
        f"3. Define clean CSS custom properties in :root, subtle card elevation/borders, crisp hover states, and high WCAG AA color contrast across all buttons, nav links, cards, and footers.\n"
        f"4. Use '{brand}' as the brand name and '{resolved_email}' for contact email.\n"
        f"5. {address_rule} Do NOT invent fake statistical claims or fabricated named customer quotes.\n"
        f"6. Include responsive CSS for desktop (1280px), tablet (768px), and mobile (390px) with a working mobile hamburger nav toggle, PLUS meaningful JavaScript interactivity (such as an interactive estimator/calculator, tab switcher, live filter pills, FAQ accordion, and contact form submission confirmation without page reload), semantic <title>, and <meta name=\"description\">.\n"
        f"7. Build a clean multi-column footer (brand summary, quick navigation links, contact details) that obeys: {footer_rule}\n"
        f"{photos_rule}\n"
        + (f"9. {nav_rule}\n" if nav_rule else "")
        + f"{optional_modules_rule}"
    )

    user_instr = _expand_prompt_placeholders(custom_prompt, domain=domain, brand=brand).strip()
    if user_instr:
        # The user wrote their own prompt: it is the design brief. The auto blueprint (layout, palette,
        # archetype, sector) only fills gaps the prompt leaves open, so it never overrides what was asked.
        ref_lines = ""
        if ref_data.get("ok"):
            ref_lines = (
                f"- Reference website {ref_data.get('host') or reference_url}: title '{ref_data.get('title') or ''}', "
                f"accent colour {ref_data.get('accent_color') or 'auto'}, nav: {', '.join(ref_data.get('nav_items') or []) or 'n/a'}, "
                f"headings: {' | '.join((ref_data.get('headings') or [])[:6]) or 'n/a'}. Borrow its style and structure "
                f"where the brief allows, never its brand name or verbatim copy.\n"
            )
        elif (reference_url or "").strip():
            ref_lines = f"- Reference website: {reference_url}\n"
        sample_topics_hint = (
            "; ".join(s[0] for s in niche_seed["services"][:3])
            if isinstance(niche_seed, dict) and niche_seed.get("services")
            else ""
        )
        # Drop the blueprint's "BAN: ..." rules so a hint can never forbid something the brief asks for.
        layout_hint = re.sub(r"\s*BAN:.*$", "", blueprint["layout_desc"], flags=re.S).strip()
        prompt_block = (
            "You are an expert web designer and senior frontend engineer.\n"
            f"Build ONE complete single-file HTML5 website for the domain '{domain}' (brand name: '{brand}').\n\n"
            "THE USER'S PROMPT BELOW IS THE DESIGN BRIEF. Follow it exactly: its layout, theme, colours, fonts, "
            "sections, features, tone, content and length all win over everything else in this message.\n"
            f"<<<\n{user_instr[:6000]}\n>>>\n"
            "If the brief asks you to research, identify, list or find things (for example the industry, niche, "
            f"competitors or relevant websites for {domain}), do that thinking yourself and use the results in the "
            "website's content.\n\n"
            "FIXED FACTS (always keep these, whatever the brief says):\n"
            f"- Brand name '{brand}', domain '{domain}', contact email '{resolved_email}'.\n"
            f"- {address_rule}\n"
            f"- Footer: {footer_rule}\n"
            "- Do NOT invent statistics, awards, client logos or named customer quotes.\n"
            f"- {optional_modules_rule[3:]}\n"
            f"- {photos_rule[3:]}\n"
            + (f"- {nav_rule}\n" if nav_rule else "")
            + "\n"
            "TECHNICAL RULES:\n"
            "- Output ONLY raw HTML from <!DOCTYPE html> to </html>: no markdown fences, notes or explanations.\n"
            "- Inline CSS and JS only; it must work responsively on desktop, tablet and mobile, with a working "
            "mobile menu, a semantic <title> and <meta name=\"description\">, and readable WCAG AA contrast.\n"
            "- Any form shows a confirmation without reloading the page.\n\n"
            "DEFAULT HINTS (use ONLY for things the brief does not specify; ignore any hint the brief contradicts):\n"
            f"- Business sector: {blueprint.get('sector_label') or blueprint['resolved_industry']}"
            + (f" (possible services: {sample_topics_hint})" if sample_topics_hint else "")
            + "\n"
            f"- Website type: {blueprint['type_label']}\n"
            f"- Layout idea ({blueprint['layout_name']}): {layout_hint}\n"
            f"- Colours ({blueprint['palette_name']}): {blueprint['palette_spec']}\n"
            f"- Fonts: Google Fonts matching {blueprint['font_stack']}\n"
            f"{ref_lines}"
            f"- This is site {blueprint['batch_position']} of a batch (seed {regen_seed}); where the brief leaves "
            "room, make it look different from its siblings.\n"
        )
    else:
        prompt_block += (
            f"\n\nNo extra user instructions: design a deeply realistic website suited to {brand} ({domain}) "
            "in its assigned sector and layout skeleton."
        )

    if ai_provider != "gemini":
        html_out, used_model, gen_err = _ai_generate_html(ai_provider, api_key, ai_model, prompt_block)
        return html_out, used_model, gen_err, blueprint

    payload = {
        "contents": [{"role": "user", "parts": [{"text": prompt_block}]}],
        "generationConfig": {
            "temperature": 1.0,
            "topP": 0.95,
            # 8192 was too small: full pages were cut off mid-way and rejected, then retried
            # on another model (that was most of the slowness).
            "maxOutputTokens": 24576,
        },
    }

    raw, used_model, _, call_err = _call_gemini_generate_content(
        api_key=api_key,
        payload=payload,
        timeout=150,
        html_validator=True,
        max_attempts=3,
        total_budget_s=260,
        preferred_model=ai_model,
    )
    if not raw:
        return None, "", call_err, blueprint

    candidates = raw.get("candidates") or []
    parts = ((candidates[0].get("content") or {}).get("parts")) if candidates else []
    html_out = "".join(p.get("text", "") for p in parts if isinstance(p, dict)).strip()
    html_out = re.sub(r"^```(?:html)?\s*|\s*```$", "", html_out, flags=re.I | re.S).strip()
    if "<!doctype html>" not in html_out.lower():
        html_out = "<!DOCTYPE html>\n" + html_out
    return html_out, used_model, "", blueprint


def _generate_gemini_full_html(
    domain: str,
    brand: str,
    website_type: str,
    industry: str,
    custom_prompt: str,
    reference_url: str,
    gemini_api_key: str = "",
    batch_idx: int = 0,
    total_domains: int = 1,
    custom_industry: str = "",
    regen_seed: int = 0,
    include_infoscience: bool = False,
    include_address: bool = False,
    address_country: str = "india",
    address_countries: list[str] | None = None,
    email_from_name: str = "",
    include_newsletter: bool = False,
    include_legal_pages: bool = False,
    include_email_prefs: bool = False,
    include_cookie_banner: bool = False,
    include_faq: bool = False,
    include_social_links: bool = False,
    include_photos: bool = False,
) -> str | None:
    html_out, _, _, _ = _generate_gemini_site_with_meta(
        domain=domain,
        brand=brand,
        website_type=website_type,
        industry=industry,
        custom_prompt=custom_prompt,
        reference_url=reference_url,
        gemini_api_key=gemini_api_key,
        batch_idx=batch_idx,
        total_domains=total_domains,
        custom_industry=custom_industry,
        regen_seed=regen_seed,
        include_infoscience=include_infoscience,
        include_address=include_address,
        address_country=address_country,
        address_countries=address_countries,
        email_from_name=email_from_name,
        include_newsletter=include_newsletter,
        include_legal_pages=include_legal_pages,
        include_email_prefs=include_email_prefs,
        include_cookie_banner=include_cookie_banner,
        include_faq=include_faq,
        include_social_links=include_social_links,
        include_photos=include_photos,
    )
    return html_out


@app.post("/api/ai-status")
async def ai_status_handler(request: Request):
    """Test Connection for Tab 8's AI provider (Gemini, Claude, OpenAI-compatible)."""
    try:
        data = await request.json()
    except Exception:
        data = {}
    provider = str(data.get("ai_provider") or "gemini").strip().lower()
    if provider not in AI_PROVIDERS:
        return {"ok": False, "connected": False, "reason": f"Unknown AI provider '{provider}'."}
    api_key = str(data.get("ai_api_key") or "").strip().strip("'").strip('"')
    model = str(data.get("ai_model") or "").strip()
    if provider == "gemini":
        return await asyncio.to_thread(_gemini_status_sync, api_key, model)
    return await asyncio.to_thread(_ai_test_connection, provider, api_key, model)


_AI_CHANGES_RE = re.compile(r"<!--\s*AI-CHANGES:\s*(.*?)-->", re.S | re.I)


def _ai_chat_history_text(history) -> str:
    lines = []
    for h in (history or [])[-8:]:
        if not isinstance(h, dict):
            continue
        role = "User" if str(h.get("role")) == "user" else "Assistant"
        txt = str(h.get("text") or "").strip()
        if txt:
            lines.append(f"{role}: {txt[:600]}")
    return "\n".join(lines)


def _ai_edit_site_html(
    provider: str, api_key: str, model: str, domain: str, current_html: str, instruction: str, history=None
) -> tuple[str | None, str, str]:
    """Apply a chat instruction to an existing page. Returns (html|None, used_model, error)."""
    brand = _humanize_brand(domain)
    hist = _ai_chat_history_text(history)
    prompt = (
        f"You are editing the live website of {brand} ({domain}). Below is the CURRENT full HTML page.\n"
        "Apply the user's request to it. Keep everything the user did not ask to change (brand, contact "
        "email, sections, legal/footer links, scripts) unless the request says otherwise. Keep it one "
        "self-contained, responsive HTML5 file with inline CSS/JS.\n"
        "Right after the opening <head> tag, add ONE HTML comment of the form "
        "<!-- AI-CHANGES: short plain-English summary of what you changed (max 40 words) -->.\n"
        "Answer with ONLY the complete updated HTML document, from <!DOCTYPE html> to </html>.\n"
    )
    if hist:
        prompt += f"\nEarlier conversation (for context):\n{hist}\n"
    prompt += f"\nUSER REQUEST (highest priority):\n<<<\n{instruction[:4000]}\n>>>\n"
    prompt += f"\nCURRENT HTML:\n<<<\n{current_html[:90000]}\n>>>\n"

    if provider != "gemini":
        return _ai_generate_html(provider, api_key, model, prompt)

    payload = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.7, "topP": 0.95, "maxOutputTokens": 32768},
    }
    raw, used_model, _, call_err = _call_gemini_generate_content(
        api_key=api_key, payload=payload, timeout=180, html_validator=True, max_attempts=3, total_budget_s=300,
        preferred_model=model,
    )
    if not raw:
        return None, "", call_err
    cands = raw.get("candidates") or []
    parts = ((cands[0].get("content") or {}).get("parts")) if cands else []
    txt = "".join(p.get("text", "") for p in parts if isinstance(p, dict)).strip()
    txt = re.sub(r"^```(?:html)?\s*|\s*```$", "", txt, flags=re.I | re.S).strip()
    start = txt.lower().find("<!doctype")
    if start < 0:
        start = txt.lower().find("<html")
    if start > 0:
        txt = txt[start:]
    if "<!doctype html>" not in txt.lower():
        txt = "<!DOCTYPE html>\n" + txt
    return txt, used_model, ""


@app.post("/api/s3-ai-chat")
async def s3_ai_chat_handler(request: Request):
    """Tab 8 AI Website Assistant: create or edit one domain's page from a chat request."""
    try:
        data = await request.json()
    except Exception:
        data = {}
    domain = (
        str(data.get("domain") or "").strip().lower()
        .removeprefix("https://").removeprefix("http://").split("/")[0].rstrip(".")
    )
    message = str(data.get("message") or "").strip()
    if not domain or "." not in domain:
        return JSONResponse({"ok": False, "error": "Pick a valid domain first."}, status_code=400)
    if not message:
        return JSONResponse({"ok": False, "error": "Type what you want the AI to build or change."}, status_code=400)
    provider = str(data.get("ai_provider") or "gemini").strip().lower()
    if provider not in AI_PROVIDERS:
        provider = "gemini"
    label = AI_PROVIDERS[provider]["label"]
    model = str(data.get("ai_model") or "").strip()
    api_key = _ai_provider_key(provider, str(data.get("ai_api_key") or "").strip().strip("'").strip('"'))
    if not api_key and provider != "claude":
        return JSONResponse({"ok": False, "error": f"No {label} API key — connect the AI first."}, status_code=400)
    mode = str(data.get("mode") or "edit").strip().lower()
    current_html = str(data.get("current_html") or "")
    history = data.get("history") if isinstance(data.get("history"), list) else []
    if mode == "edit" and len(current_html) < 300:
        mode = "create"  # nothing to edit yet
    mod_opts = _site_module_opts_from_data(data)

    def _run():
        if mode == "edit":
            html_out, used, err = _ai_edit_site_html(provider, api_key, model, domain, current_html, message, history)
        else:
            hist = _ai_chat_history_text([h for h in history if isinstance(h, dict) and h.get("role") == "user"])
            prompt = message if not hist else f"{message}\n\nAlso keep in mind my earlier requests:\n{hist}"
            html_out, used, err, _bp = _generate_gemini_site_with_meta(
                domain=domain,
                brand=_humanize_brand(domain),
                website_type=str(data.get("website_type") or "auto").strip().lower(),
                industry=str(data.get("industry") or "auto_domain").strip().lower(),
                custom_prompt=prompt,
                reference_url=str(data.get("reference_url") or "").strip(),
                gemini_api_key=api_key,
                custom_industry=str(data.get("custom_industry") or "").strip(),
                regen_seed=int(time.time()) % 100000,
                ai_provider=provider,
                ai_model=model,
                include_infoscience=mod_opts["include_infoscience"],
                include_address=mod_opts["include_address"],
                address_country=mod_opts["address_countries"][0],
                address_countries=mod_opts["address_countries"],
                email_from_name=mod_opts["email_from_name"],
                include_newsletter=mod_opts["include_newsletter"],
                include_legal_pages=mod_opts["include_legal_pages"],
                include_email_prefs=mod_opts["include_email_prefs"],
                include_cookie_banner=mod_opts["include_cookie_banner"],
                include_faq=mod_opts["include_faq"],
                include_social_links=mod_opts["include_social_links"],
                include_photos=mod_opts["include_photos"],
                include_subscriber_count=mod_opts["include_subscriber_count"],
                subscriber_count_text=mod_opts["subscriber_count_text"],
            )
        return html_out, used, err

    try:
        html_out, used, err = await asyncio.get_running_loop().run_in_executor(_S3_SITE_POOL, _run)
    except Exception as e:
        return JSONResponse({"ok": False, "error": f"{label}: {e}"}, status_code=500)
    if not html_out:
        return {"ok": False, "error": err or f"{label} returned no page."}
    m = _AI_CHANGES_RE.search(html_out)
    summary = re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
    if m:
        html_out = html_out[: m.start()] + html_out[m.end():]
    html_out, mods_added = _finalize_ai_site(html_out, domain, mod_opts)
    if not summary:
        summary = (
            "Built a new design from your request." if mode == "create" else "Updated the page as requested."
        )
    return {
        "ok": True,
        "domain": domain,
        "mode": mode,
        "html": html_out,
        "reply": summary,
        "model": f"{label} • {used}" if used else label,
        "modules_added": mods_added,
    }


def _gemini_status_sync(api_key: str, model: str = "") -> dict:
    api_key = (api_key or os.environ.get("GEMINI_API_KEY") or "").strip()
    if not api_key:
        return {"ok": False, "connected": False, "reason": "No Gemini API key provided or set in GEMINI_API_KEY."}
    key_prefix = f"{api_key[:6]}..." if len(api_key) > 6 else "(short key)"
    raw, model_name, provider_label, call_err = _call_gemini_generate_content(
        api_key=api_key,
        payload={"contents": [{"role": "user", "parts": [{"text": "Reply with OK"}]}], "generationConfig": {"maxOutputTokens": 16}},
        timeout=15,
        html_validator=False,
        preferred_model=model,
    )
    if raw:
        return {"ok": True, "connected": True, "model": f"{provider_label} • {model_name}",
                "reason": f"Connected via {provider_label} ({key_prefix})."}
    return {"ok": False, "connected": False, "reason": f"Not connected ({key_prefix}) — {call_err}"}


@app.post("/api/gemini-status")
async def gemini_status_handler(request: Request):
    import ssl
    import urllib.parse
    import urllib.request
    import urllib.error
    from urllib.parse import parse_qs

    data = {}
    try:
        raw_bytes = await request.body()
        if raw_bytes:
            text = raw_bytes.decode("utf-8", errors="replace").strip()
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    data.update(parsed)
            except Exception:
                qs = parse_qs(text, keep_blank_values=False)
                for k, vals in qs.items():
                    if vals:
                        data[k] = vals[0]
    except Exception:
        data = {}

    if request.query_params:
        for k, v in request.query_params.items():
            data.setdefault(k, v)

    raw_body_key = str(
        data.get("gemini_api_key") or data.get("api_key") or ""
    ).strip().strip("'").strip('"')
    raw_env_key = str(
        os.environ.get("GEMINI_API_KEY") or ""
    ).strip().strip("'").strip('"')
    api_key = raw_body_key or raw_env_key

    if not api_key:
        return {
            "ok": False,
            "connected": False,
            "reason": "No Gemini API key provided or set in GEMINI_API_KEY.",
        }

    key_prefix = f"{api_key[:6]}..." if len(api_key) > 6 else "(short key)"
    payload = {
        "contents": [{"role": "user", "parts": [{"text": "Reply with OK"}]}],
        "generationConfig": {"maxOutputTokens": 16},
    }
    raw, model_name, provider_label, call_err = _call_gemini_generate_content(
        api_key=api_key,
        payload=payload,
        timeout=15,
        html_validator=False,
    )
    if raw:
        return {
            "ok": True,
            "connected": True,
            "model": f"{provider_label} • {model_name}",
            "reason": f"Connected via {provider_label} ({key_prefix}).",
        }

    return {
        "ok": False,
        "connected": False,
        "reason": f"Not connected ({key_prefix}) — {call_err}",
    }


_S3_REF_SITE_CACHE: dict[str, tuple[float, dict]] = {}
_S3_REF_SITE_LOCK = threading.Lock()


def _normalize_hex_color(raw: str) -> str:
    s = (raw or "").strip()
    if not re.match(r"^#[0-9a-fA-F]{3,6}$", s):
        return ""
    if len(s) == 4:
        return "#" + "".join(c * 2 for c in s[1:]).lower()
    return s.lower() if len(s) == 7 else ""


def _derive_palette_from_hex(hex_color: str) -> dict | None:
    hx = _normalize_hex_color(hex_color)
    if not hx:
        return None
    r, g, b = int(hx[1:3], 16), int(hx[3:5], 16), int(hx[5:7], 16)
    lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255.0
    if lum > 0.88 or lum < 0.08:
        return None
    # Darken very bright accents slightly so white button labels keep strong contrast.
    acc_scale = 0.72 if lum > 0.55 else 1.0
    ar, ag, ab = int(r * acc_scale), int(g * acc_scale), int(b * acc_scale)
    ir, ig, ib = int(r * 0.48), int(g * 0.48), int(b * 0.48)
    mix = lambda ch, t: int(ch + (255 - ch) * t)
    h = lambda c1, c2, c3: f"#{c1:02x}{c2:02x}{c3:02x}"
    return {
        "accent": h(ar, ag, ab),
        "ink": h(ir, ig, ib),
        "accent_soft": h(mix(r, 0.92), mix(g, 0.92), mix(b, 0.92)),
        "border": h(mix(r, 0.68), mix(g, 0.68), mix(b, 0.68)),
        "hero_bg": f"linear-gradient(135deg, {h(mix(r, 0.94), mix(g, 0.94), mix(b, 0.94))} 0%, {h(mix(r, 0.84), mix(g, 0.84), mix(b, 0.84))} 100%)",
    }


def _adapt_ref_text(text: str, ref_host: str, ref_title: str, target_brand: str, target_domain: str) -> str:
    out = re.sub(r"\s+", " ", (text or "")).strip()
    if not out:
        return ""
    clean_host = (ref_host or "").lower().removeprefix("www.")
    if clean_host:
        out = re.sub(rf"(?:https?://)?(?:www\.)?{re.escape(clean_host)}", target_domain, out, flags=re.I)
    stem = clean_host.split(".")[0] if clean_host else ""
    candidates: list[str] = []
    if stem and len(stem) >= 4:
        candidates.append(stem.replace("-", " ").replace("_", " "))
        candidates.append(stem)
        human_stem = _humanize_brand(clean_host)
        if human_stem and len(human_stem) >= 4:
            candidates.append(human_stem)
    if ref_title:
        t_part = re.split(r"\s*[|\-–—:]\s*", ref_title.strip())[0].strip()
        if 3 <= len(t_part) <= 32 and len(t_part.split()) <= 3:
            candidates.append(t_part)
    for tok in sorted(set(c for c in candidates if c and len(c) >= 4), key=len, reverse=True):
        out = re.sub(rf"\b{re.escape(tok)}\b", target_brand, out, flags=re.I)
    return re.sub(r"\s+", " ", out).strip()


def _scrape_reference_site(url: str) -> dict:
    import html as _html
    import ssl
    import urllib.request

    raw_url = (url or "").strip()
    if not raw_url:
        return {"ok": False, "url": "", "error": "Empty URL"}
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url
    parsed = urlparse(raw_url)
    host = (parsed.netloc or "").strip()
    if not host or "." not in host:
        return {"ok": False, "url": raw_url, "host": host, "error": "Invalid reference URL"}

    hdrs = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    raw_html = ""
    fetch_err = ""
    try:
        resp = SHARED_HTTP.get(parsed.geturl(), timeout=12, headers=hdrs, allow_redirects=True)
        if resp.ok and resp.text:
            raw_html = resp.text[:450_000]
        elif resp.status_code:
            fetch_err = f"HTTP {resp.status_code}"
    except Exception as exc:
        fetch_err = str(exc)[:100]

    if not raw_html:
        try:
            req = urllib.request.Request(parsed.geturl(), headers=hdrs)
            with urllib.request.urlopen(req, timeout=12, context=ssl.create_default_context()) as resp:
                raw_html = resp.read(450_000).decode("utf-8", errors="replace")
        except Exception as exc:
            if not fetch_err:
                fetch_err = str(exc)[:100]

    if not raw_html:
        return {"ok": False, "url": parsed.geturl(), "host": host, "error": fetch_err or "Could not fetch reference URL"}

    accent_color = ""
    theme_m = re.search(
        r'<meta[^>]+name=["\']theme-color["\'][^>]+content=["\'](#[0-9a-fA-F]{3,6})["\']',
        raw_html,
        flags=re.I,
    )
    if theme_m:
        accent_color = _normalize_hex_color(theme_m.group(1))
    if not accent_color:
        skip_hex = {
            "#ffffff", "#000000", "#f8fafc", "#f1f5f9", "#e2e8f0", "#cbd5e1",
            "#94a3b8", "#64748b", "#475569", "#334155", "#1e293b", "#0f172a", "#111827",
        }
        for hx in re.findall(r"#([0-9a-fA-F]{6})\b", raw_html):
            cand = f"#{hx.lower()}"
            if cand in skip_hex:
                continue
            r_c, g_c, b_c = int(cand[1:3], 16), int(cand[3:5], 16), int(cand[5:7], 16)
            if (max(r_c, g_c, b_c) - min(r_c, g_c, b_c)) >= 30 and _derive_palette_from_hex(cand):
                accent_color = cand
                break

    def _clean_tag_text(s: str) -> str:
        return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", _html.unescape(s or ""))).strip()

    def _meta_content(attr_name: str, attr_val: str) -> str:
        m = re.search(
            rf'<meta[^>]+{attr_name}=["\']{re.escape(attr_val)}["\'][^>]+content=["\'](.*?)["\']',
            raw_html,
            flags=re.I | re.S,
        ) or re.search(
            rf'<meta[^>]+content=["\'](.*?)["\'][^>]+{attr_name}=["\']{re.escape(attr_val)}["\']',
            raw_html,
            flags=re.I | re.S,
        )
        return re.sub(r"\s+", " ", _html.unescape(m.group(1))).strip() if m else ""

    stripped = re.sub(r"<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", raw_html, flags=re.I | re.S)
    title = ""
    title_m = re.search(r"<title[^>]*>(.*?)</title>", stripped, flags=re.I | re.S)
    if title_m:
        title = _clean_tag_text(title_m.group(1))[:140]
    if not title:
        title = _meta_content("property", "og:title")[:140]
    description = (_meta_content("name", "description") or _meta_content("property", "og:description"))[:260]

    nav_items: list[str] = []
    nav_block = re.search(r"<(nav|header)[^>]*>(.*?)</\1>", stripped, flags=re.I | re.S)
    if nav_block:
        for link in re.findall(r"<a[^>]*>(.*?)</a>", nav_block.group(2), flags=re.I | re.S):
            txt = _clean_tag_text(link)
            if 2 <= len(txt) <= 24 and txt.lower() not in {"skip to content", "menu", "close"}:
                if txt.lower() not in [x.lower() for x in nav_items]:
                    nav_items.append(txt)
            if len(nav_items) >= 5:
                break

    headings: list[str] = []
    for h in re.findall(r"<h[1-3][^>]*>(.*?)</h[1-3]>", stripped, flags=re.I | re.S):
        txt = _clean_tag_text(h)
        if len(txt) >= 4 and txt.lower() not in [x.lower() for x in headings]:
            headings.append(txt[:110])
        if len(headings) >= 10:
            break

    snippets: list[str] = []
    for p in re.findall(r"<p[^>]*>(.*?)</p>", stripped, flags=re.I | re.S):
        txt = _clean_tag_text(p)
        if len(txt) >= 28 and txt not in snippets:
            snippets.append(txt[:220])
        if len(snippets) >= 8:
            break

    cta_labels: list[str] = []
    for btn_m in re.findall(r"<(?:a|button)[^>]*class=[\"'][^\"']*(?:btn|cta|button|primary)[^\"']*[\"'][^>]*>(.*?)</(?:a|button)>", stripped, flags=re.I | re.S):
        txt = _clean_tag_text(btn_m)
        if 3 <= len(txt) <= 28 and txt.lower() not in [x.lower() for x in cta_labels]:
            cta_labels.append(txt)
        if len(cta_labels) >= 4:
            break

    text_only = re.sub(r"\s+", " ", _html.unescape(re.sub(r"<[^>]+>", " ", stripped))).strip().lower()
    corpus = " ".join(x for x in [title.lower(), description.lower(), " ".join(headings).lower(), text_only[:10000]] if x)[:12000]
    ok = bool(title or headings or len(text_only) >= 40)
    return {
        "ok": ok,
        "url": parsed.geturl(),
        "host": host,
        "title": title,
        "description": description,
        "accent_color": accent_color,
        "nav_items": nav_items,
        "headings": headings,
        "snippets": snippets,
        "cta_labels": cta_labels,
        "corpus": corpus,
        "error": "" if ok else "Page had no readable HTML content",
    }


def _get_reference_site_cached(url: str) -> dict:
    key = (url or "").strip()
    if not key:
        return {}
    now = time.time()
    with _S3_REF_SITE_LOCK:
        hit = _S3_REF_SITE_CACHE.get(key)
        if hit and (now - hit[0]) < 1800:
            return hit[1]
    data = _scrape_reference_site(key)
    if data.get("ok"):
        with _S3_REF_SITE_LOCK:
            if len(_S3_REF_SITE_CACHE) >= 100:
                oldest = min(_S3_REF_SITE_CACHE.items(), key=lambda kv: kv[1][0])[0]
                _S3_REF_SITE_CACHE.pop(oldest, None)
            _S3_REF_SITE_CACHE[key] = (now, data)
    return data


def _humanize_brand(domain: str) -> str:
    base = domain.split(".")[0].replace("-", " ").replace("_", " ").strip()
    known_words = (
        "medi", "fintech", "quantum", "pros", "fortune", "guardian", "future", "lend",
        "lending", "equity", "pulse", "invest", "investment", "summit", "edge",
        "finance", "financial", "capital", "wealth", "trust", "prime", "shield",
        "cover", "policy", "insure", "insurance", "auto", "motor", "drive",
        "tech", "cloud", "data", "nexus", "core", "peak", "harbor", "ridge",
        "stone", "bridge", "path", "point", "guard", "pro", "hub", "labs",
        "group", "partners", "global", "smart", "clear", "vanguard", "horizon",
        "atlas", "nova", "credit", "fund", "asset", "reserve", "beacon",
        "sterling", "secure", "haven", "wise", "protection", "protect", "safe",
        "ever", "mortgage", "ventures", "systems", "solutions", "direct", "med",
        "brand", "one", "two", "three", "four", "studio", "works", "craft",
    )
    spaced = base.lower()
    pattern = re.compile(
        "(" + "|".join(re.escape(w) for w in sorted(known_words, key=len, reverse=True)) + ")",
        re.I,
    )
    tokens = [t.strip() for t in pattern.split(spaced) if t and t.strip()]
    words = [w.capitalize() for w in tokens]
    return " ".join(words) or domain


def _build_context_images_html(
    domain: str,
    brand: str,
    bucket: str,
    industry: str,
    website_type: str,
    custom_prompt: str,
    pal: dict,
    card_r: str,
    seed: int,
    include_photos: bool = False,
) -> str:
    import html as _html
    import urllib.parse

    if not include_photos:
        return ""

    prompt_low = (custom_prompt or "").lower()
    if "no image" in prompt_low or "no images" in prompt_low or "text only" in prompt_low:
        return ""

    text_first_types = {"forum", "documentation", "legal"}
    if website_type in text_first_types and "image" not in prompt_low and "photo" not in prompt_low:
        return ""

    scene_labels = {
        "saas": ("Platform Workflow View", "Live Operations Snapshot"),
        "ecommerce": ("Featured Collection Preview", "Curated Catalog Showcase"),
        "portfolio": ("Selected Project Visual", "Design & Build Spotlight"),
        "restaurant": ("Signature Dining Atmosphere", "Seasonal Menu Highlight"),
        "business": ("Advisory & Operations Overview", "Structured Client Workflow"),
        "general": ("Organizational Spotlight", "Program & Community Overview"),
    }
    left_title, right_title = scene_labels.get(bucket, scene_labels["business"])
    ind_tag = industry.replace("_", " ").title()

    def _svg_data_uri(variant: int, title_txt: str) -> str:
        acc = pal["accent"]
        ink = pal["ink"]
        soft = pal["accent_soft"]
        brd = pal["border"]
        if variant == 0:
            svg = (
                f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 340">'
                f'<defs><linearGradient id="g1" x1="0" y1="0" x2="1" y2="1">'
                f'<stop offset="0%" stop-color="{soft}"/><stop offset="100%" stop-color="#ffffff"/>'
                f'</linearGradient></defs>'
                f'<rect width="640" height="340" rx="18" fill="url(#g1)"/>'
                f'<circle cx="540" cy="70" r="95" fill="{acc}" opacity="0.10"/>'
                f'<circle cx="110" cy="290" r="80" fill="{ink}" opacity="0.06"/>'
                f'<rect x="44" y="44" width="552" height="252" rx="14" fill="#ffffff" stroke="{brd}" stroke-width="2"/>'
                f'<rect x="72" y="74" width="150" height="12" rx="6" fill="{acc}" opacity="0.85"/>'
                f'<rect x="72" y="102" width="290" height="10" rx="5" fill="#cbd5e1"/>'
                f'<rect x="72" y="122" width="230" height="10" rx="5" fill="#e2e8f0"/>'
                f'<rect x="72" y="160" width="150" height="96" rx="10" fill="{soft}" stroke="{brd}"/>'
                f'<rect x="244" y="160" width="150" height="96" rx="10" fill="{soft}" stroke="{brd}"/>'
                f'<rect x="416" y="160" width="150" height="96" rx="10" fill="{soft}" stroke="{brd}"/>'
                f'<circle cx="147" cy="198" r="16" fill="{acc}" opacity="0.8"/>'
                f'<rect x="292" y="186" width="54" height="24" rx="6" fill="{ink}" opacity="0.75"/>'
                f'<path d="M452,222 L478,194 L502,210 L530,182" fill="none" stroke="{acc}" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>'
                f'<text x="72" y="280" fill="{ink}" font-family="sans-serif" font-size="13" font-weight="bold">{_html.escape(brand)} • {_html.escape(title_txt)}</text>'
                f'</svg>'
            )
        else:
            svg = (
                f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 340">'
                f'<rect width="640" height="340" rx="18" fill="{soft}"/>'
                f'<rect x="40" y="40" width="265" height="260" rx="14" fill="#ffffff" stroke="{brd}" stroke-width="2"/>'
                f'<rect x="335" y="40" width="265" height="120" rx="14" fill="#ffffff" stroke="{brd}" stroke-width="2"/>'
                f'<rect x="335" y="180" width="265" height="120" rx="14" fill="{acc}" opacity="0.14" stroke="{brd}" stroke-width="2"/>'
                f'<circle cx="172" cy="135" r="44" fill="{acc}" opacity="0.18"/>'
                f'<path d="M150,136 L166,152 L198,120" fill="none" stroke="{acc}" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>'
                f'<rect x="92" y="202" width="160" height="12" rx="6" fill="{ink}" opacity="0.8"/>'
                f'<rect x="112" y="226" width="120" height="9" rx="4.5" fill="#94a3b8"/>'
                f'<text x="360" y="92" fill="{ink}" font-family="sans-serif" font-size="15" font-weight="bold">{_html.escape(ind_tag)}</text>'
                f'<text x="360" y="118" fill="#475569" font-family="sans-serif" font-size="12">{_html.escape(title_txt)}</text>'
                f'<text x="360" y="246" fill="{ink}" font-family="sans-serif" font-size="14" font-weight="bold">{_html.escape(domain)}</text>'
                f'</svg>'
            )
        return "data:image/svg+xml;utf8," + urllib.parse.quote(svg)

    img1_src = _svg_data_uri(seed % 2, left_title)
    img2_src = _svg_data_uri((seed + 1) % 2, right_title)

    return f"""
        <section class="sec" style="padding-top:36px;padding-bottom:36px;">
          <div class="container">
            <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:22px;">
              <figure style="margin:0;background:#ffffff;border:1px solid {pal["border"]};border-radius:{card_r};padding:14px;box-shadow:0 8px 24px -12px rgba(15,23,42,0.08);">
                <img src="{img1_src}" alt="{_html.escape(brand)} - {_html.escape(left_title)}" loading="lazy" style="width:100%;height:auto;border-radius:10px;display:block;" />
                <figcaption style="margin-top:10px;font-size:0.83rem;font-weight:700;color:{pal["ink"]};">{_html.escape(left_title)} — {_html.escape(ind_tag)}</figcaption>
              </figure>
              <figure style="margin:0;background:#ffffff;border:1px solid {pal["border"]};border-radius:{card_r};padding:14px;box-shadow:0 8px 24px -12px rgba(15,23,42,0.08);">
                <img src="{img2_src}" alt="{_html.escape(brand)} - {_html.escape(right_title)}" loading="lazy" style="width:100%;height:auto;border-radius:10px;display:block;" />
                <figcaption style="margin-top:10px;font-size:0.83rem;font-weight:700;color:{pal["ink"]};">{_html.escape(right_title)} — {_html.escape(brand)}</figcaption>
              </figure>
            </div>
          </div>
        </section>"""


def _build_unsubscribe_page_html(
    brand: str,
    domain: str,
    pal: dict,
    font_name: str,
    font_query: str,
) -> str:
    import html as _html

    safe_brand = _html.escape(brand)
    safe_brand_upper = _html.escape(brand.upper())
    safe_domain = _html.escape(domain)
    nav_accent = "#133559"
    page_bg = "#f8f5ef"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Unsubscribe from Newsletter | {safe_brand}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family={font_query}&display=swap" rel="stylesheet" />
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: '{font_name}', -apple-system, BlinkMacSystemFont, sans-serif;
      background: {page_bg};
      color: #0f172a;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }}
    .top-nav {{
      background: {page_bg};
      border-bottom: 1px solid #e6dfd3;
      padding: 16px 32px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      flex-wrap: wrap;
    }}
    .brand-block {{ text-decoration: none; color: #0f172a; display: inline-block; }}
    .brand-title {{ font-family: Georgia, 'Times New Roman', serif; font-size: 1.55rem; font-weight: 700; letter-spacing: -0.02em; line-height: 1.1; }}
    .brand-tag {{ font-size: 0.62rem; letter-spacing: 0.14em; text-transform: uppercase; color: #64748b; margin-top: 3px; }}
    .nav-links {{ display: flex; align-items: center; gap: 24px; flex-wrap: wrap; }}
    .nav-links a {{ text-decoration: none; color: #334155; font-size: 0.9rem; font-weight: 500; }}
    .nav-links a:hover {{ color: {nav_accent}; }}
    .nav-right {{ display: flex; align-items: center; gap: 14px; }}
    .btn-sub {{ background: {nav_accent}; color: #ffffff; text-decoration: none; padding: 9px 20px; border-radius: 9999px; font-size: 0.78rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; }}
    .main-wrap {{ flex: 1; display: flex; align-items: center; justify-content: center; padding: 40px 20px; }}
    .unsub-card {{ width: 100%; max-width: 540px; background: #ffffff; border: 1px solid #e5e7eb; border-radius: 20px; padding: 44px 36px; text-align: center; box-shadow: 0 18px 42px -18px rgba(15, 23, 42, 0.12); }}
    .eyebrow {{ font-size: 0.72rem; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase; color: #475569; margin-bottom: 12px; }}
    h1 {{ font-family: Georgia, 'Times New Roman', serif; font-size: 2.15rem; font-weight: 700; color: #0f172a; line-height: 1.2; margin-bottom: 14px; }}
    .lead {{ font-size: 0.96rem; color: #475569; line-height: 1.6; max-width: 420px; margin: 0 auto 28px auto; }}
    .field-label {{ display: block; text-align: left; max-width: 390px; margin: 0 auto 8px auto; font-size: 0.85rem; font-weight: 700; color: #0f172a; }}
    .email-pill {{ width: 100%; max-width: 390px; display: block; margin: 0 auto 8px auto; padding: 13px 18px; border-radius: 9999px; border: 2px solid #93c5fd; background: #ffffff; font-size: 0.95rem; color: #0f172a; outline: none; }}
    .email-pill:focus {{ border-color: {nav_accent}; }}
    .hint {{ font-size: 0.78rem; color: #64748b; margin-bottom: 22px; }}
    .btn-confirm {{ display: block; width: 100%; max-width: 390px; margin: 0 auto 16px auto; padding: 14px 24px; border-radius: 9999px; border: none; background: {nav_accent}; color: #ffffff; font-size: 0.94rem; font-weight: 700; cursor: pointer; }}
    .keep-link {{ display: inline-block; font-size: 0.9rem; font-weight: 600; color: #0f172a; text-decoration: underline; text-underline-offset: 4px; }}
    #unsubMsg {{ margin-top: 14px; font-size: 0.88rem; font-weight: 700; color: #047857; }}
  </style>
</head>
<body>
  <header class="top-nav">
    <a href="index.html#home" class="brand-block">
      <div class="brand-title">{safe_brand}</div>
      <div class="brand-tag">{safe_domain}</div>
    </a>
    <nav class="nav-links">
      <a href="index.html#home">Home</a>
      <a href="index.html#services">Offerings</a>
      <a href="index.html#about">About</a>
      <a href="index.html#process">Process</a>
      <a href="index.html#contact">Contact</a>
    </nav>
    <div class="nav-right">
      <a href="index.html#newsletter" class="btn-sub">Subscribe</a>
    </div>
  </header>
  <main class="main-wrap">
    <div class="unsub-card">
      <div class="eyebrow">NEWSLETTER • {safe_brand_upper}</div>
      <h1>Unsubscribe from Newsletter</h1>
      <p class="lead">We&rsquo;re sorry to see you go. If you no longer wish to receive our newsletter updates, you can unsubscribe below.</p>
      <form onsubmit="event.preventDefault(); const v=document.getElementById('unsubEmail').value.trim(); document.getElementById('unsubMsg').textContent=v ? (v+' has been unsubscribed from {safe_brand} newsletter updates.') : '';">
        <label for="unsubEmail" class="field-label">Email address</label>
        <input id="unsubEmail" type="email" required placeholder="you@example.com" class="email-pill" />
        <div class="hint">Enter the address you receive our newsletter at.</div>
        <button type="submit" class="btn-confirm">Confirm Unsubscribe</button>
      </form>
      <a href="index.html" class="keep-link">Keep my subscription</a>
      <p id="unsubMsg"></p>
    </div>
  </main>
</body>
</html>"""


def _resolve_subscriber_count_display(domain: str, custom_count: str = "", batch_idx: int = 0) -> str:
    import random as _random

    raw = (custom_count or "").strip()
    if raw:
        m_range = re.match(
            r"^\s*([\d,]+(?:\.\d+)?)\s*([km]?)\s*(?:-|–|—|\bto\b)\s*([\d,]+(?:\.\d+)?)\s*([km]?)\s*(\+)?\s*(.*)$",
            raw,
            flags=re.I,
        )
        if m_range:
            def _to_int(num_s: str, unit_s: str) -> int:
                val = float(num_s.replace(",", ""))
                u = (unit_s or "").lower()
                if u == "k":
                    val *= 1000.0
                elif u == "m":
                    val *= 1000000.0
                return max(0, int(round(val)))

            v1 = _to_int(m_range.group(1), m_range.group(2))
            v2 = _to_int(m_range.group(3), m_range.group(4))
            lo, hi = min(v1, v2), max(v1, v2)
            picked = _random.randint(lo, hi)
            rest = (m_range.group(6) or "").strip()
            suffix = rest if rest else "subscribers"
            return f"{picked:,}+ {suffix}"

        low = raw.lower()
        if any(w in low for w in ("subscriber", "reader", "member", "follower", "community")):
            return raw
        return f"{raw} subscribers"
    digest = hashlib.sha256(f"{domain}::subs::{batch_idx}".encode("utf-8")).hexdigest()
    num_val = ((int(digest[:8], 16) % 440) + 45) * 100 + ((int(digest[8:12], 16) % 9) * 10)
    nouns = (
        "subscribers",
        "monthly readers",
        "active subscribers",
        "newsletter readers",
    )
    noun = nouns[(int(digest[12:16], 16) + batch_idx) % len(nouns)]
    return f"{num_val:,}+ {noun}"


def _build_optional_modules_html(
    brand: str,
    domain: str,
    resolved_email: str,
    pal: dict,
    card_r: str,
    btn_r: str,
    include_newsletter: bool = False,
    include_legal_pages: bool = False,
    include_email_prefs: bool = False,
    include_cookie_banner: bool = False,
    include_social_links: bool = False,
    include_subscriber_count: bool = False,
    subscriber_count_label: str = "",
) -> tuple[str, str, str]:
    import html as _html

    safe_brand = _html.escape(brand)
    safe_domain = _html.escape(domain)
    safe_email = _html.escape(resolved_email)
    safe_sub_label = _html.escape(subscriber_count_label) if (include_subscriber_count and subscriber_count_label) else ""

    sub_pill_dark = (
        f'<div style="display:inline-flex;align-items:center;gap:8px;margin-bottom:16px;padding:6px 14px;border-radius:9999px;background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.18);color:#e2e8f0;font-size:0.82rem;font-weight:700;">'
        f'<span style="display:inline-block;width:8px;height:8px;border-radius:9999px;background:#34d399;"></span>'
        f'<span>Joined by {safe_sub_label}</span></div>'
        if safe_sub_label
        else ""
    )

    newsletter_html = ""
    if include_newsletter:
        newsletter_html = f"""
  <section id="newsletter" style="padding:48px 0;">
    <div class="container">
      <div style="background:#0b1120;color:#ffffff;border-radius:18px;padding:56px 28px;text-align:center;box-shadow:0 20px 44px -16px rgba(11,17,32,0.35);">
        {sub_pill_dark}
        <h2 style="font-family:Georgia, 'Times New Roman', serif;font-size:2.15rem;font-weight:700;color:#ffffff;margin-bottom:14px;letter-spacing:-0.01em;">The {safe_brand} Brief</h2>
        <p style="max-width:560px;margin:0 auto 28px auto;font-size:1.02rem;line-height:1.6;color:#cbd5e1;">
          One practical briefing each week: core updates, field notes, and guidance from {safe_brand}.
        </p>
        <form onsubmit="event.preventDefault(); const inp=this.querySelector('input[type=email]'); const msg=document.getElementById('nlAck'); if(inp&&inp.value){{ msg.textContent='Subscribed '+inp.value+' to {safe_brand} updates.'; inp.value=''; }}" style="display:flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:12px;max-width:520px;margin:0 auto 16px auto;">
          <input type="email" required placeholder="you@example.com" style="flex:1;min-width:240px;margin-bottom:0;background:#1e293b;color:#f8fafc;border:1px solid #334155;border-radius:9999px;padding:15px 22px;font-size:0.96rem;outline:none;" />
          <button type="submit" style="background:#ffffff;color:#0b1120;border:none;border-radius:9999px;padding:15px 30px;font-size:0.96rem;font-weight:700;cursor:pointer;white-space:nowrap;">Subscribe</button>
          <p id="nlAck" style="width:100%;margin-top:6px;font-size:0.86rem;font-weight:700;color:#6ee7b7;"></p>
        </form>
        <p style="font-size:0.84rem;color:#94a3b8;">
          We respect your privacy. <a href="unsubscribe.html" style="color:#cbd5e1;text-decoration:underline;cursor:pointer;">Unsubscribe</a> at any time.
        </p>
      </div>
    </div>
  </section>"""
    elif safe_sub_label:
        newsletter_html = f"""
  <section id="subscribers" style="padding:28px 0;">
    <div class="container">
      <div style="background:{pal["accent_soft"]};border:1px solid {pal["border"]};border-radius:{card_r};padding:22px 28px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px;">
        <div style="display:flex;align-items:center;gap:12px;">
          <span style="display:inline-flex;align-items:center;justify-content:center;width:36px;height:36px;border-radius:9999px;background:{pal["accent"]};color:#ffffff;font-weight:800;font-size:0.95rem;">&#10003;</span>
          <div>
            <div style="font-size:1.05rem;font-weight:800;color:{pal["ink"]};">{safe_sub_label}</div>
            <div style="font-size:0.86rem;color:#475569;">Verified reader community following regular updates from {safe_brand}.</div>
          </div>
        </div>
        <a href="#contact" style="background:{pal["accent"]};color:#ffffff;padding:10px 18px;border-radius:{btn_r};font-size:0.86rem;font-weight:700;text-decoration:none;white-space:nowrap;">Connect with {safe_brand}</a>
      </div>
    </div>
  </section>"""

    footer_links = []
    modals = []
    if include_legal_pages:
        footer_links.append(
            '<a href="#privacy" onclick="event.preventDefault(); document.getElementById(\'modalPrivacy\').style.display=\'flex\';" class="foot-link">Privacy Policy</a>'
        )
        footer_links.append(
            '<a href="#terms" onclick="event.preventDefault(); document.getElementById(\'modalTerms\').style.display=\'flex\';" class="foot-link">Terms of Service</a>'
        )
        modals.append(f"""
  <div id="modalPrivacy" onclick="if(event.target===this)this.style.display='none';" style="display:none;position:fixed;inset:0;background:rgba(15,23,42,0.55);z-index:90;align-items:center;justify-content:center;padding:20px;">
    <div style="background:#ffffff;border-radius:{card_r};max-width:620px;width:100%;padding:28px;box-shadow:0 24px 48px rgba(15,23,42,0.2);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
        <h3 style="color:{pal["ink"]};font-size:1.25rem;">Privacy Policy — {safe_brand}</h3>
        <button type="button" onclick="document.getElementById('modalPrivacy').style.display='none';" style="border:1px solid #cbd5e1;background:#f8fafc;border-radius:8px;padding:4px 10px;font-weight:700;cursor:pointer;">Close</button>
      </div>
      <p style="font-size:0.92rem;color:#475569;margin-bottom:10px;">{safe_brand} ({safe_domain}) collects contact and subscription details voluntarily submitted via forms solely to respond to inquiries and deliver requested updates.</p>
      <p style="font-size:0.92rem;color:#475569;">To request data access, correction, or removal, contact <span style="font-weight:400;">{safe_email}</span>.</p>
    </div>
  </div>
  <div id="modalTerms" onclick="if(event.target===this)this.style.display='none';" style="display:none;position:fixed;inset:0;background:rgba(15,23,42,0.55);z-index:90;align-items:center;justify-content:center;padding:20px;">
    <div style="background:#ffffff;border-radius:{card_r};max-width:620px;width:100%;padding:28px;box-shadow:0 24px 48px rgba(15,23,42,0.2);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
        <h3 style="color:{pal["ink"]};font-size:1.25rem;">Terms of Service — {safe_brand}</h3>
        <button type="button" onclick="document.getElementById('modalTerms').style.display='none';" style="border:1px solid #cbd5e1;background:#f8fafc;border-radius:8px;padding:4px 10px;font-weight:700;cursor:pointer;">Close</button>
      </div>
      <p style="font-size:0.92rem;color:#475569;margin-bottom:10px;">Content on {safe_domain} is provided for general informational purposes. Visitors agree to use inquiry and subscription forms lawfully.</p>
      <p style="font-size:0.92rem;color:#475569;">Questions regarding these terms may be sent to <span style="font-weight:400;">{safe_email}</span>.</p>
    </div>
  </div>""")

    if include_email_prefs:
        footer_links.append('<a href="unsubscribe.html" class="foot-link">Unsubscribe</a>')

    if include_social_links:
        footer_links.append('<a href="#home" class="foot-link">Overview</a>')
        footer_links.append('<a href="#contact" class="foot-link">Support Desk</a>')

    if include_cookie_banner:
        modals.append(f"""
  <div id="cookieBanner" style="position:fixed;bottom:16px;left:16px;right:16px;max-width:960px;margin:0 auto;background:#ffffff;border:1px solid {pal["border"]};border-radius:{card_r};padding:16px 20px;box-shadow:0 16px 36px rgba(15,23,42,0.16);z-index:80;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px;">
    <div style="font-size:0.86rem;color:#334155;flex:1;min-width:240px;">
      <strong>{safe_brand}</strong> uses essential cookies to keep this site reliable and remember your preferences.
    </div>
    <div style="display:flex;gap:8px;">
      <button type="button" onclick="localStorage.setItem('ck_{safe_domain}','essential'); document.getElementById('cookieBanner').style.display='none';" style="background:#f8fafc;border:1px solid #cbd5e1;color:#0f172a;padding:8px 14px;border-radius:{btn_r};font-size:0.82rem;font-weight:700;cursor:pointer;">Essential Only</button>
      <button type="button" onclick="localStorage.setItem('ck_{safe_domain}','all'); document.getElementById('cookieBanner').style.display='none';" style="background:{pal["accent"]};border:none;color:#ffffff;padding:8px 16px;border-radius:{btn_r};font-size:0.82rem;font-weight:700;cursor:pointer;">Accept</button>
    </div>
  </div>
  <script>if(localStorage.getItem('ck_{safe_domain}')){{ const b=document.getElementById('cookieBanner'); if(b) b.style.display='none'; }}</script>""")

    footer_links_html = (" • " + " • ".join(footer_links)) if footer_links else ""
    return newsletter_html, footer_links_html, "\n".join(modals)


_MOD_PAL = {"accent": "#2563eb", "accent_soft": "#eff6ff", "border": "#dbeafe", "ink": "#0f172a"}
_MOD_STYLE = (
    "<style id=\"occ-mod-style\">.occ-mod .container{max-width:1100px;margin:0 auto;padding:0 20px;}"
    ".occ-mod-links{margin-top:10px;font-size:0.86rem;line-height:1.8;}"
    ".occ-mod-links a,.occ-mod-links .foot-link{color:inherit;opacity:.9;text-decoration:underline;margin:0 4px;}"
    ".occ-faq details{border:1px solid #e2e8f0;border-radius:12px;padding:14px 18px;margin-bottom:10px;background:#fff;}"
    ".occ-faq summary{cursor:pointer;font-weight:700;color:#0f172a;}"
    ".occ-faq p{margin:10px 0 0;color:#475569;line-height:1.6;}</style>"
)

SITE_MODULE_KEYS = (
    "include_newsletter", "include_legal_pages", "include_email_prefs", "include_cookie_banner",
    "include_faq", "include_social_links", "include_photos", "include_subscriber_count",
    "include_infoscience", "include_address", "include_seo_pack",
)


def _site_module_opts_from_data(data: dict) -> dict:
    def _b(k, default="false"):
        return str(data.get(k, default)).lower() == "true"

    opts = {k: _b(k) for k in SITE_MODULE_KEYS}
    opts["include_seo_pack"] = _b("include_seo_pack", "true")
    raw_c = data.get("address_countries")
    if isinstance(raw_c, list) and raw_c:
        opts["address_countries"] = [str(c).strip().lower() for c in raw_c if str(c).strip()]
    else:
        opts["address_countries"] = [str(data.get("address_country") or "india").strip().lower()]
    opts["subscriber_count_text"] = str(data.get("subscriber_count_text") or "").strip()
    opts["email_from_name"] = str(data.get("email_from_name") or "").strip()
    return opts


def _insert_before_last(html_doc: str, marker: str, snippet: str) -> str | None:
    i = html_doc.lower().rfind(marker)
    if i < 0:
        return None
    return html_doc[:i] + snippet + html_doc[i:]


def _enforce_site_modules(html_doc: str, domain: str, opts: dict, batch_idx: int = 0) -> tuple[str, list[str]]:
    """Make sure every module ticked in Tab 8 is really on an AI-made page; add the missing ones.

    AI models often skip some requested sections. This checks the page and injects the same
    blocks the built-in engine uses. Returns (html, names of the modules that were added).
    """
    import html as _html

    if not html_doc or "<html" not in html_doc.lower():
        return html_doc, []
    brand = _humanize_brand(domain)
    email = _resolve_domain_email(domain, opts.get("email_from_name", ""))
    low = html_doc.lower()
    footer_m = re.search(r"<footer\b.*?</footer>", html_doc, flags=re.I | re.S)
    footer_low = footer_m.group(0).lower() if footer_m else ""
    added: list[str] = []
    before_footer: list[str] = []  # page sections (go above the footer)
    footer_bits: list[str] = []  # small links/lines (go inside the footer)
    body_end: list[str] = []  # modals, banners

    def _mods(**flags):
        return _build_optional_modules_html(brand, domain, email, _MOD_PAL, "14px", "10px", **flags)

    sub_label = ""
    if opts.get("include_subscriber_count"):
        sub_label = _resolve_subscriber_count_display(domain, opts.get("subscriber_count_text", ""), batch_idx=batch_idx)

    has_newsletter = ("newsletter" in low or "subscribe" in low) and re.search(r"type=[\"']?email", low) and (
        "newsletter" in low or low.count("type=\"email\"") + low.count("type='email'") + low.count("type=email") >= 2
    )
    if opts.get("include_newsletter") and not has_newsletter:
        nl, _, _ = _mods(include_newsletter=True, include_subscriber_count=bool(sub_label), subscriber_count_label=sub_label)
        before_footer.append(nl)
        added.append("Newsletter")
        if sub_label:
            added.append("Subscriber count")
    elif sub_label and sub_label.lower() not in low:
        has_badge = "joined by" in low or re.search(r"\d[\d,.]*\s*[km]?\+?\s*(?:subscribers|readers|members)", low)
        if not has_badge:
            if opts.get("include_newsletter"):
                pill = (
                    '<div style="text-align:center;margin:0 auto 18px;"><span style="display:inline-flex;align-items:center;gap:8px;'
                    'padding:6px 14px;border-radius:9999px;background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;'
                    f'font-size:0.85rem;font-weight:700;">&#10003; Joined by {_html.escape(sub_label)}</span></div>'
                )
                before_footer.append(f'<section class="occ-mod" style="padding:8px 0 0;">{pill}</section>')
            else:
                nl, _, _ = _mods(include_subscriber_count=True, subscriber_count_label=sub_label)
                before_footer.append(nl)
            added.append("Subscriber count")

    if opts.get("include_faq") and not ("faq" in low or "frequently asked" in low):
        qa = [
            (f"How do I get in touch with {brand}?", f"Email {email} or use the contact form on this page. A real person reads every message."),
            ("How quickly will I hear back?", "We aim to reply within one working day, and usually much sooner."),
            ("Is there any obligation when I enquire?", "No. Asking a question or requesting details never commits you to anything."),
            ("How is my information handled?", f"Details you send are used only to answer your enquiry. Ask {email} at any time to have them removed."),
        ]
        items = "".join(
            f"<details><summary>{_html.escape(q)}</summary><p>{_html.escape(a)}</p></details>" for q, a in qa
        )
        before_footer.append(
            '<section id="faq" class="occ-mod occ-faq" style="padding:56px 0;"><div class="container" style="max-width:820px;">'
            '<h2 style="font-size:1.8rem;font-weight:800;margin:0 0 20px;color:#0f172a;">Frequently Asked Questions</h2>'
            f"{items}</div></section>"
        )
        added.append("FAQ")

    if opts.get("include_photos") and "<svg" not in low and "<img" not in low:
        initial = _html.escape((brand[:1] or "B").upper())
        before_footer.insert(0, (
            '<section class="occ-mod" style="padding:32px 0;"><div class="container">'
            '<svg viewBox="0 0 1100 220" role="img" aria-label="' + _html.escape(brand) + ' illustration" '
            'style="width:100%;height:auto;border-radius:18px;display:block;">'
            '<defs><linearGradient id="occg" x1="0" x2="1"><stop offset="0" stop-color="#1e3a8a"/><stop offset="1" stop-color="#0ea5e9"/></linearGradient></defs>'
            '<rect width="1100" height="220" fill="url(#occg)"/>'
            '<circle cx="930" cy="40" r="120" fill="#ffffff" opacity=".08"/><circle cx="1010" cy="200" r="90" fill="#ffffff" opacity=".07"/>'
            '<rect x="70" y="60" width="100" height="100" rx="24" fill="#ffffff" opacity=".95"/>'
            f'<text x="120" y="128" text-anchor="middle" font-family="Georgia,serif" font-size="56" font-weight="700" fill="#1e3a8a">{initial}</text>'
            f'<text x="200" y="105" font-family="system-ui,sans-serif" font-size="34" font-weight="800" fill="#ffffff">{_html.escape(brand)}</text>'
            f'<text x="200" y="145" font-family="system-ui,sans-serif" font-size="18" fill="#e0f2fe">{_html.escape(domain)}</text>'
            "</svg></div></section>"
        ))
        added.append("Illustration")

    if opts.get("include_legal_pages") and not ("privacy" in low and "terms" in low):
        _, links, modals = _mods(include_legal_pages=True)
        footer_bits.append(links.lstrip(" •"))
        body_end.append(modals)
        added.append("Privacy & Terms")

    if (opts.get("include_email_prefs") or opts.get("include_newsletter")) and "unsubscribe" not in low and "Newsletter" not in added:
        footer_bits.append('<a href="unsubscribe.html" class="foot-link">Unsubscribe / Email Preferences</a>')
        added.append("Unsubscribe link")
    elif opts.get("include_email_prefs") and "unsubscribe" not in footer_low:
        footer_bits.append('<a href="unsubscribe.html" class="foot-link">Email Preferences</a>')
        added.append("Unsubscribe link")

    if opts.get("include_social_links") and len(re.findall(r"<a\b", footer_low)) < 3:
        footer_bits.append(
            '<a href="#" class="foot-link">Home</a><a href="#contact" class="foot-link">Contact</a>'
            '<a href="#about" class="foot-link">About</a>'
        )
        added.append("Footer quick links")

    if opts.get("include_cookie_banner") and "cookie" not in low:
        _, _, modals = _mods(include_cookie_banner=True)
        body_end.append(modals)
        added.append("Cookie banner")

    if opts.get("include_address"):
        addr, _ = _pick_address_for_countries(domain, opts.get("address_countries") or ["india"], batch_idx)
        street = addr.split(",")[0].strip().lower()
        if street and street not in low:
            footer_bits.append(f'<span>Address: {_html.escape(addr)}</span>')
            added.append("Address")

    if opts.get("include_infoscience") and "infoscience" not in low:
        footer_bits.append(
            'Web Infrastructure by <a href="https://infoscience.co" target="_blank" rel="noopener" class="foot-link">Infoscience</a>'
        )
        added.append("Infoscience credit")

    if not (before_footer or footer_bits or body_end):
        return html_doc, []

    out = html_doc
    if "occ-mod-style" not in out:
        out = _insert_before_last(out, "</head>", _MOD_STYLE) or out
    if before_footer:
        block = '<div class="occ-mod">' + "\n".join(before_footer) + "</div>"
        out = _insert_before_last(out, "<footer", block) or _insert_before_last(out, "</body>", block) or out + block
    if footer_bits:
        links = '<div class="occ-mod-links">' + " &nbsp;•&nbsp; ".join(footer_bits) + "</div>"
        out = _insert_before_last(out, "</footer>", links) or _insert_before_last(
            out, "</body>", f'<footer class="occ-mod" style="padding:24px 20px;text-align:center;">{links}</footer>'
        ) or out
    if body_end:
        out = _insert_before_last(out, "</body>", "\n".join(body_end)) or out + "\n".join(body_end)
    return out, added


def _apply_seo_pack(html_doc: str, domain: str) -> str:
    """Add the basics a real site has if the page lacks them: viewport, description, favicon, Open Graph."""
    import html as _html

    if not html_doc or "</head>" not in html_doc.lower():
        return html_doc
    low = html_doc.lower()
    brand = _humanize_brand(domain)
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html_doc, flags=re.I | re.S)
    title = re.sub(r"\s+", " ", title_m.group(1)).strip() if title_m else brand
    desc_m = re.search(r"<meta[^>]+name=[\"']description[\"'][^>]*content=[\"']([^\"']*)", html_doc, flags=re.I)
    desc = desc_m.group(1).strip() if desc_m else f"{brand} ({domain}) — get in touch to learn more."
    tags = []
    if not title_m:
        tags.append(f"<title>{_html.escape(brand)}</title>")
    if 'name="viewport"' not in low and "name='viewport'" not in low:
        tags.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    if not desc_m:
        tags.append(f'<meta name="description" content="{_html.escape(desc)}">')
    if 'rel="icon"' not in low and "rel='icon'" not in low and 'rel="shortcut icon"' not in low:
        initial = _html.escape((brand[:1] or "B").upper())
        svg = (
            "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='14' fill='%232563eb'/>"
            f"<text x='32' y='44' text-anchor='middle' font-family='Arial' font-size='36' font-weight='700' fill='white'>{initial}</text></svg>"
        )
        tags.append(f'<link rel="icon" href="data:image/svg+xml,{svg}">')
    if 'property="og:title"' not in low:
        tags.append(f'<meta property="og:title" content="{_html.escape(title)}">')
        tags.append(f'<meta property="og:description" content="{_html.escape(desc)}">')
        tags.append('<meta property="og:type" content="website">')
        tags.append(f'<meta property="og:url" content="https://{_html.escape(domain)}/">')
    if 'rel="canonical"' not in low:
        tags.append(f'<link rel="canonical" href="https://{_html.escape(domain)}/">')
    if not tags:
        return html_doc
    return _insert_before_last(html_doc, "</head>", "".join(tags)) or html_doc


def _seo_side_files(domain: str, pages: list[str] | None = None) -> dict[str, str]:
    import datetime as _dt

    today = _dt.date.today().isoformat()
    urls = "".join(
        f"<url><loc>https://{domain}/{'' if p == 'index.html' else p}</loc><lastmod>{today}</lastmod></url>"
        for p in (pages or ["index.html"])
    )
    return {
        "robots.txt": f"User-agent: *\nAllow: /\nSitemap: https://{domain}/sitemap.xml\n",
        "sitemap.xml": f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>\n',
    }


def _finalize_ai_site(html_doc: str, domain: str, opts: dict, batch_idx: int = 0) -> tuple[str, list[str]]:
    out, added = _enforce_site_modules(html_doc, domain, opts, batch_idx)
    if opts.get("include_seo_pack", True):
        out = _apply_seo_pack(out, domain)
    return out, added



def _build_domain_site_payload(
    domain: str,
    industry: str,
    custom_prompt: str,
    reference_url: str,
    batch_idx: int = 0,
    website_type: str = "auto",
    custom_industry: str = "",
    analysis_out: dict | None = None,
    include_infoscience: bool = False,
    include_address: bool = False,
    address_country: str = "india",
    address_countries: list[str] | None = None,
    email_from_name: str = "",
    include_newsletter: bool = False,
    include_legal_pages: bool = False,
    include_email_prefs: bool = False,
    include_cookie_banner: bool = False,
    include_faq: bool = False,
    include_social_links: bool = False,
    include_photos: bool = False,
    include_subscriber_count: bool = False,
    subscriber_count_text: str = "",
    batch_key: str = "",
    regen_seed: int = 0,
    photos_api_key: str = "",
    photo_ai: dict | None = None,
    site_pages: dict | None = None,
) -> dict:
    import html as _html

    brand = _humanize_brand(domain)
    clean_type = (website_type or "auto").strip().lower()
    all_types = [k for k in WEBSITE_TYPE_CATALOG.keys() if k != "auto"]

    dom_digest = hashlib.sha256(f"{domain}::{clean_type}::{(custom_prompt or '').strip()}::{batch_idx}".encode("utf-8")).hexdigest()
    s1 = int(dom_digest[0:8], 16)
    s2 = int(dom_digest[8:16], 16)
    s3 = int(dom_digest[16:24], 16)
    s5 = int(dom_digest[32:40], 16)
    s7 = int(dom_digest[48:56], 16)

    resolved_type_key = (
        clean_type
        if clean_type in WEBSITE_TYPE_CATALOG and clean_type != "auto"
        else all_types[(s1 + batch_idx) % len(all_types)]
    )

    ref_data = _get_reference_site_cached(reference_url) if (reference_url or "").strip() else {}

    profile = _analyze_domain_profile(
        domain=domain,
        industry=industry,
        custom_industry=custom_industry,
        website_type=resolved_type_key,
        custom_prompt=custom_prompt,
        ref_corpus=ref_data.get("corpus", ""),
        batch_idx=batch_idx,
    )
    if isinstance(analysis_out, dict):
        analysis_out.clear()
        analysis_out.update(profile)

    prompt_dir = _parse_prompt_directives(custom_prompt, domain=domain, brand=brand)
    template_id = prompt_dir["template_override"] if prompt_dir["template_override"] is not None else (batch_idx % 5)

    palettes = [
        {"hero_bg": "linear-gradient(135deg, #eff6ff 0%, #dbeafe 100%)", "accent": "#2563eb", "accent_soft": "#eff6ff", "border": "#bfdbfe", "ink": "#1e3a8a", "foot_bg": "#f1f5f9"},
        {"hero_bg": "linear-gradient(135deg, #ecfdf5 0%, #d1fae5 100%)", "accent": "#059669", "accent_soft": "#ecfdf5", "border": "#a7f3d0", "ink": "#065f46", "foot_bg": "#f0fdf4"},
        {"hero_bg": "linear-gradient(135deg, #fff7ed 0%, #ffedd5 100%)", "accent": "#c2410c", "accent_soft": "#fff7ed", "border": "#fed7aa", "ink": "#7c2d12", "foot_bg": "#fafaf9"},
        {"hero_bg": "linear-gradient(135deg, #eef2ff 0%, #e0e7ff 100%)", "accent": "#4338ca", "accent_soft": "#eef2ff", "border": "#c7d2fe", "ink": "#312e81", "foot_bg": "#f8fafc"},
        {"hero_bg": "linear-gradient(135deg, #f0fdfa 0%, #ccfbf1 100%)", "accent": "#0f766e", "accent_soft": "#f0fdfa", "border": "#99f6e4", "ink": "#134e4a", "foot_bg": "#f0fdfa"},
        {"hero_bg": "linear-gradient(135deg, #fffbeb 0%, #fef3c7 100%)", "accent": "#b45309", "accent_soft": "#fffbeb", "border": "#fde68a", "ink": "#78350f", "foot_bg": "#fafaf9"},
        {"hero_bg": "linear-gradient(135deg, #f7fee7 0%, #ecfccb 100%)", "accent": "#4d7c0f", "accent_soft": "#f7fee7", "border": "#d9f99d", "ink": "#365314", "foot_bg": "#f7fee7"},
        {"hero_bg": "linear-gradient(135deg, #fff1f2 0%, #ffe4e6 100%)", "accent": "#be123c", "accent_soft": "#fff1f2", "border": "#fecdd3", "ink": "#881337", "foot_bg": "#fff1f2"},
    ]
    pal = dict(palettes[batch_idx % len(palettes)])
    if prompt_dir["color_key"]:
        acc, soft, brd, ink, hbg = prompt_dir["color_key"]
        pal.update({"accent": acc, "accent_soft": soft, "border": brd, "ink": ink, "hero_bg": hbg})
    elif ref_data.get("ok") and ref_data.get("accent_color"):
        ref_pal = _derive_palette_from_hex(ref_data["accent_color"])
        if ref_pal:
            pal.update(ref_pal)

    font_profiles = [
        ("Plus Jakarta Sans", "Plus+Jakarta+Sans:wght@400;500;600;700;800", "16px", "10px"),
        ("DM Sans", "DM+Sans:wght@400;500;700", "20px", "12px"),
        ("Space Grotesk", "Space+Grotesk:wght@400;500;600;700", "8px", "6px"),
        ("Outfit", "Outfit:wght@400;500;600;700;800", "18px", "10px"),
        ("Manrope", "Manrope:wght@400;500;600;700;800", "12px", "8px"),
    ]
    font_name, font_query, card_r, btn_r = font_profiles[batch_idx % len(font_profiles)]

    resolved_email = _resolve_domain_email(domain, email_from_name)
    safe_email = _html.escape(resolved_email)

    niche_seed = profile.get("niche_seed") or _site_composer.compose_seed(
        domain, brand, _site_composer.pick_niche(domain, batch_idx=batch_idx, website_type=resolved_type_key), salt=str(batch_idx)
    )
    # Per-site wording (headings, buttons, menu) from the composer; the fixed defaults are kept for
    # older seeds that do not carry these keys.
    sw = {
        "services_h": f"Core Practice Areas at {brand}", "services_k": "", "process_h": f"How {brand} Delivers",
        "process_k": "Execution Framework", "about_k": "Profile", "faq_h": "Frequently Asked Questions", "faq_k": "Questions",
        "cta1": "", "cta2": "", "contact_h": f"Connect with {brand}", "contact_btn": "Send Inquiry",
        "nav": {"about": "Profile", "services": "Capabilities", "process": "Workflow", "contact": "Contact"},
        "section_order": None,
    }
    if niche_seed.get("composed"):
        for _k in sw:
            if niche_seed.get(_k):
                sw[_k] = niche_seed[_k]
        for _k in ("services_h", "process_h", "contact_h", "cta1"):
            sw[_k] = sw[_k].format(brand=brand, domain=domain, email=_resolve_domain_email(domain, email_from_name))
    # The composer can hand back a shared dict: copy it so per-site changes never leak into later sites.
    sw["nav"] = dict(sw["nav"])
    sector_label = profile.get("sector_label") or profile["industry"].replace("_", " ").title()

    def _fill(txt: str) -> str:
        return txt.format(brand=brand, domain=domain, email=resolved_email)

    ref_ok = bool(ref_data.get("ok"))
    ref_host = ref_data.get("host", "")
    ref_title = ref_data.get("title", "")
    # Reference copy (lead, service cards, CTA) is only borrowed when the reference site is in the same
    # industry as this domain; otherwise the reference only inspires the colour palette.
    ref_text_ok = False
    if ref_ok and not prompt_dir["raw"]:
        ref_industry = _analyze_domain_profile(
            domain=ref_host or "reference.site",
            industry="auto_content",
            custom_industry="",
            website_type=resolved_type_key,
            custom_prompt="",
            ref_corpus=ref_data.get("corpus", ""),
            batch_idx=0,
        ).get("industry")
        ref_text_ok = ref_industry == profile["industry"]

    def _adapt_all(items: list) -> list[str]:
        out: list[str] = []
        for raw in items or []:
            txt = _adapt_ref_text(raw, ref_host, ref_title, brand, domain)
            if txt and txt.lower() not in (x.lower() for x in out):
                out.append(txt)
        return out

    ref_headings = _adapt_all(ref_data.get("headings")) if ref_text_ok else []
    ref_snippets = _adapt_all(ref_data.get("snippets")) if ref_text_ok else []
    ref_desc = _adapt_ref_text(ref_data.get("description") or "", ref_host, ref_title, brand, domain) if ref_text_ok else ""
    if ref_text_ok and ref_data.get("cta_labels"):
        sw["cta1"] = _adapt_ref_text(ref_data["cta_labels"][0], ref_host, ref_title, brand, domain)[:28]

    tag_text = sector_label.upper()
    # Headline and About copy stay per-domain (composer) so every site in a batch reads differently.
    headline = prompt_dir["headline"] if prompt_dir["headline"] else _fill(niche_seed["headline"])
    lead_from_snippet = False
    if prompt_dir["lead"]:
        raw_lead = prompt_dir["lead"]
    elif ref_desc:
        raw_lead = ref_desc
    elif ref_snippets:
        raw_lead = ref_snippets[0]
        lead_from_snippet = True
    else:
        raw_lead = _fill(niche_seed["lead"])
    # Snippets not already used as the lead go to the service cards (no repeated paragraphs on a page).
    card_snippets = ref_snippets[1:] if lead_from_snippet else ref_snippets
    about_h = _fill(niche_seed["about_h"])
    about_p1 = _fill(niche_seed["about_p1"])
    about_p2 = _fill(niche_seed["about_p2"])

    short_sector = sector_label.split("&")[0].strip()
    if prompt_dir["topics"]:
        chosen_services = [
            (
                tp,
                f"Dedicated {tp.lower()} delivered by {brand} with clear scope, transparent milestones, and responsive support.",
                [f"Tailored {tp[:22]}", f"{short_sector} Standards", "Direct Specialist Review"],
            )
            for tp in prompt_dir["topics"][:3]
        ]
        while len(chosen_services) < 3:
            sv = niche_seed["services"][len(chosen_services)]
            chosen_services.append((sv[0], _fill(sv[1]), [_fill(b) for b in sv[2]]))
    elif ref_text_ok and len(ref_headings) >= 2:
        chosen_services = []
        card_heads = [h for h in ref_headings[1:8] if 4 <= len(h) <= 68]
        bullet_bank = [
            ["Clear side-by-side options", "Transparent milestone timeline", f"Guided by {brand}"],
            [f"Tailored {short_sector.lower()} fit", "Fast initial evaluation", "Dedicated specialist desk"],
            ["Zero hidden commitments", "Structured onboarding", f"Direct contact: {resolved_email}"],
        ]
        for i in range(3):
            sv = niche_seed["services"][i]
            c_title = card_heads[i][:56] if i < len(card_heads) else sv[0]
            c_desc = card_snippets[i][:190] if i < len(card_snippets) else _fill(sv[1])
            chosen_services.append((c_title, c_desc, bullet_bank[i]))
    else:
        chosen_services = [(sv[0], _fill(sv[1]), [_fill(b) for b in sv[2]]) for sv in niche_seed["services"][:3]]

    steps_list = [(st[0], _fill(st[1])) for st in niche_seed["steps"][:4]]
    chosen_faqs = [(_fill(q), _fill(a)) for q, a in niche_seed["faqs"][:3]]

    raw_stats = niche_seed.get("stats")
    if isinstance(raw_stats, list) and len(raw_stats) == 4 and isinstance(raw_stats[0], tuple):
        stats_pair = raw_stats
    else:
        stats_pair = [
            (steps_list[0][0], "Stage 01"),
            (steps_list[1][0], "Stage 02"),
            (chosen_services[0][0][:18], "Core Pillar"),
            (sector_label.split("&")[0].strip(), "Focus Area"),
        ]

    safe_brand = _html.escape(brand)
    safe_domain = _html.escape(domain)
    safe_headline = _html.escape(headline)
    subhead = _html.escape(raw_lead)

    resolved_address, _ = (
        _pick_address_for_countries(domain, address_countries or [address_country], batch_idx=batch_idx)
        if include_address
        else ("", "")
    )
    safe_address = _html.escape(resolved_address)

    contact_info_lines = []
    if safe_address:
        contact_info_lines.append(
            f'<p style="margin-top:12px;margin-bottom:6px;color:#334155;font-weight:400;font-size:0.94rem;line-height:1.55;">Address: {safe_address}</p>'
        )
    contact_info_lines.append(
        f'<p style="margin-top:{4 if safe_address else 12}px;margin-bottom:0;color:#334155;font-weight:400;font-size:0.94rem;line-height:1.55;">Email: {safe_email}</p>'
    )
    contact_info_html = "\n        ".join(contact_info_lines)

    infoscience_footer_html = (
        ' • Web Infrastructure by <a href="https://infoscience.co" target="_blank" rel="noopener" class="foot-link">Infoscience</a>'
        if include_infoscience
        else ""
    )
    footer_right_html = (
        f'<div style="font-weight:400;color:#475569;">{safe_email}{f" • {safe_address}" if safe_address else ""}</div>'
    )

    if profile["industry"] == "finance":
        interactive_widget_html = f"""
                <div class="light-frame interactive-widget" id="occWidget">
                  <div class="gc-head-light"><span>{safe_brand} &bull; Interactive Estimator</span><span class="live-pill">Live Estimate</span></div>
                  <div class="iw-body">
                    <div class="iw-row">
                      <div class="iw-lbl"><span>Requested Amount</span><strong id="iwAmtOut">$75,000</strong></div>
                      <input type="range" id="iwAmt" min="10000" max="500000" step="5000" value="75000" oninput="occCalcUpdate()" />
                    </div>
                    <div class="iw-row">
                      <div class="iw-lbl"><span>Preferred Term</span><strong id="iwTermOut">36 months</strong></div>
                      <div class="iw-pills" id="iwTermPills">
                        <button type="button" class="iw-pill" onclick="occSetTerm(12,this)">12 mo</button>
                        <button type="button" class="iw-pill" onclick="occSetTerm(24,this)">24 mo</button>
                        <button type="button" class="iw-pill active" onclick="occSetTerm(36,this)">36 mo</button>
                        <button type="button" class="iw-pill" onclick="occSetTerm(60,this)">60 mo</button>
                      </div>
                    </div>
                    <div class="iw-result">
                      <div><small>Estimated Monthly Range</small><strong id="iwEstOut">$2,340 – $2,520 / mo</strong></div>
                      <button type="button" class="iw-apply" onclick="occApplyEstimate()">Apply with {safe_brand} &rarr;</button>
                    </div>
                  </div>
                </div>"""
        interactive_js = """
    var occTerm = 36;
    function occSetTerm(m, btn) {
      occTerm = m;
      document.querySelectorAll('#iwTermPills .iw-pill').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      occCalcUpdate();
    }
    function occCalcUpdate() {
      var amt = Number(document.getElementById('iwAmt')?.value || 75000);
      document.getElementById('iwAmtOut').textContent = '$' + amt.toLocaleString();
      document.getElementById('iwTermOut').textContent = occTerm + ' months';
      var low = Math.round((amt * 1.075) / occTerm);
      var high = Math.round((amt * 1.14) / occTerm);
      document.getElementById('iwEstOut').textContent = '$' + low.toLocaleString() + ' – $' + high.toLocaleString() + ' / mo';
    }
    function occApplyEstimate() {
      var amt = Number(document.getElementById('iwAmt')?.value || 75000);
      var subj = document.getElementById('contactSubject');
      if (subj) subj.value = 'Estimate Inquiry: $' + amt.toLocaleString() + ' over ' + occTerm + ' months';
      document.getElementById('contact')?.scrollIntoView({ behavior: 'smooth' });
    }"""
    elif profile["bucket"] == "saas" or profile["industry"] == "technology_saas":
        interactive_widget_html = f"""
                <div class="light-frame interactive-widget" id="occWidget">
                  <div class="gc-head-light"><span>{safe_brand} &bull; Capacity Planner</span><span class="live-pill">Interactive</span></div>
                  <div class="iw-body">
                    <div class="iw-row">
                      <div class="iw-lbl"><span>Active Team Seats</span><strong id="iwAmtOut">25 seats</strong></div>
                      <input type="range" id="iwAmt" min="5" max="250" step="5" value="25" oninput="occCalcUpdate()" />
                    </div>
                    <div class="iw-row">
                      <div class="iw-lbl"><span>Deployment Tier</span><strong id="iwTermOut">Growth</strong></div>
                      <div class="iw-pills" id="iwTermPills">
                        <button type="button" class="iw-pill" onclick="occSetTier('Starter',12,this)">Starter</button>
                        <button type="button" class="iw-pill active" onclick="occSetTier('Growth',18,this)">Growth</button>
                        <button type="button" class="iw-pill" onclick="occSetTier('Scale',26,this)">Scale</button>
                      </div>
                    </div>
                    <div class="iw-result">
                      <div><small>Estimated Workspace Allocation</small><strong id="iwEstOut">$450 / mo</strong></div>
                      <button type="button" class="iw-apply" onclick="occApplyEstimate()">Request Pilot &rarr;</button>
                    </div>
                  </div>
                </div>"""
        interactive_js = """
    var occTier = 'Growth', occRate = 18;
    function occSetTier(name, rate, btn) {
      occTier = name; occRate = rate;
      document.querySelectorAll('#iwTermPills .iw-pill').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      occCalcUpdate();
    }
    function occCalcUpdate() {
      var seats = Number(document.getElementById('iwAmt')?.value || 25);
      document.getElementById('iwAmtOut').textContent = seats + ' seats';
      document.getElementById('iwTermOut').textContent = occTier;
      document.getElementById('iwEstOut').textContent = '$' + (seats * occRate).toLocaleString() + ' / mo';
    }
    function occApplyEstimate() {
      var seats = Number(document.getElementById('iwAmt')?.value || 25);
      var subj = document.getElementById('contactSubject');
      if (subj) subj.value = occTier + ' Pilot Request (' + seats + ' seats)';
      document.getElementById('contact')?.scrollIntoView({ behavior: 'smooth' });
    }"""
    else:
        interactive_widget_html = f"""
                <div class="light-frame interactive-widget" id="occWidget">
                  <div class="gc-head-light"><span>{safe_brand} &bull; Scope Explorer</span><span class="live-pill">Interactive</span></div>
                  <div class="iw-body">
                    <div class="iw-pills" id="iwScopeTabs">
                      <button type="button" class="iw-pill active" onclick="occPickScope(0,this)">{_html.escape(chosen_services[0][0])}</button>
                      <button type="button" class="iw-pill" onclick="occPickScope(1,this)">{_html.escape(chosen_services[1][0])}</button>
                      <button type="button" class="iw-pill" onclick="occPickScope(2,this)">{_html.escape(chosen_services[2][0])}</button>
                    </div>
                    <div class="iw-panel" id="iwScopePanel">
                      <strong id="iwScopeTitle">{_html.escape(chosen_services[0][0])}</strong>
                      <div class="iw-tags" id="iwScopeTags">{"".join(f"<span>{_html.escape(b)}</span>" for b in chosen_services[0][2])}</div>
                    </div>
                    <div class="iw-result">
                      <div><small>Selected Focus Area</small><strong id="iwScopePick">{_html.escape(chosen_services[0][0][:24])}</strong></div>
                      <button type="button" class="iw-apply" onclick="occApplyScope()">Inquire Now &rarr;</button>
                    </div>
                  </div>
                </div>"""
        scope_json = json.dumps([{"t": s[0], "b": s[2]} for s in chosen_services]).replace("</", "<\\/")
        interactive_js = f"""
    var occScopes = {scope_json};
    var occActiveScope = 0;
    function occPickScope(i, btn) {{
      occActiveScope = i;
      var s = occScopes[i] || occScopes[0];
      document.querySelectorAll('#iwScopeTabs .iw-pill').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      document.getElementById('iwScopeTitle').textContent = s.t;
      document.getElementById('iwScopePick').textContent = s.t.slice(0, 26);
      document.getElementById('iwScopeTags').innerHTML = (s.b || []).map(function(x){{ var sp=document.createElement('span'); sp.textContent=x; return sp.outerHTML; }}).join('');
    }}
    function occApplyScope() {{
      var s = occScopes[occActiveScope] || occScopes[0];
      var subj = document.getElementById('contactSubject');
      if (subj) subj.value = 'Inquiry: ' + s.t;
      document.getElementById('contact')?.scrollIntoView({{ behavior: 'smooth' }});
    }}"""

    # ---- Design: every site gets its own layout, colours, fonts and shapes (see site_designer.py).
    hero_override = {0: "split", 1: "bento", 2: "centered", 3: "asym"}.get(prompt_dir["template_override"])
    design = _site_designer.pick_design(
        domain=domain,
        industry=profile["industry"],
        batch_idx=batch_idx,
        batch_key=batch_key,
        regen_seed=regen_seed,
        hero_override=hero_override,
        color_override=prompt_dir["color_key"],
    )
    pal = design["pal"]
    card_r, _, btn_r = design["radius"][1], None, design["radius"][2]
    font_name, font_query = design["font"][1], design["font"][4] or design["font"][3]

    # ---- Real vertical photos (optional): Pexels with a key, Openverse without one.
    photos: list[dict] = []
    photo_note = ""
    if include_photos:
        photos, photo_note = _site_photos.pick_photos(
            domain,
            profile["industry"],
            bucket=profile["bucket"],
            sector_label=sector_label,
            api_key=photos_api_key,
            ai=photo_ai,
            count=8,
            batch_idx=batch_idx,
            batch_key=batch_key,
        )
    illustrations_html = "" if photos else _build_context_images_html(
        domain=domain,
        brand=brand,
        bucket=profile["bucket"],
        industry=profile["industry"],
        website_type=resolved_type_key,
        custom_prompt=custom_prompt,
        pal=pal,
        card_r=card_r,
        seed=s5 + batch_idx,
        include_photos=include_photos,
    )

    sub_count_label = (
        _resolve_subscriber_count_display(domain, subscriber_count_text, batch_idx=batch_idx)
        if include_subscriber_count
        else ""
    )
    newsletter_html, footer_links_html, optional_modals_html = _build_optional_modules_html(
        brand=brand,
        domain=domain,
        resolved_email=resolved_email,
        pal=pal,
        card_r=card_r,
        btn_r=btn_r,
        include_newsletter=include_newsletter,
        include_legal_pages=include_legal_pages,
        include_email_prefs=include_email_prefs,
        include_cookie_banner=include_cookie_banner,
        include_social_links=include_social_links,
        include_subscriber_count=include_subscriber_count,
        subscriber_count_label=sub_count_label,
    )

    content = {
        "brand": brand,
        "domain": domain,
        "email": resolved_email,
        "address": resolved_address,
        "sector_label": sector_label,
        "tag_text": sector_label,
        "headline": headline,
        "lead": raw_lead,
        "cta1": sw["cta1"],
        "cta2": sw["cta2"],
        "nav": sw["nav"],
        "about_k": sw["about_k"],
        "about_h": about_h,
        "about_p1": about_p1,
        "about_p2": about_p2,
        "services_k": sw["services_k"] or sector_label,
        "services_h": sw["services_h"],
        "services": chosen_services,
        "process_k": sw["process_k"],
        "process_h": sw["process_h"],
        "steps": steps_list,
        "faq_k": sw["faq_k"],
        "faq_h": sw["faq_h"],
        "faqs": chosen_faqs,
        "show_faq": bool(include_faq or "faq" in prompt_dir["raw"].lower()),
        "stats": stats_pair,
        "contact_h": sw["contact_h"],
        "contact_btn": sw["contact_btn"],
        "footer_blurb": f"{sector_label} — clear guidance, structured delivery and direct contact with the {brand} team.",
        "photos": photos,
        "illustrations_html": illustrations_html,
        "widget_html": interactive_widget_html,
        "widget_js": interactive_js,
        "newsletter_html": newsletter_html,
        "footer_links_html": footer_links_html,
        "modals_html": optional_modals_html,
        "infoscience_html": infoscience_footer_html,
        "pages": site_pages,
    }
    html_doc = _site_designer.render_page(content, design)

    unsubscribe_html = (
        _build_unsubscribe_page_html(
            brand=brand,
            domain=domain,
            pal=pal,
            font_name=font_name,
            font_query=font_query,
        )
        if (include_newsletter or include_email_prefs)
        else None
    )

    return {
        "html": html_doc,
        "unsubscribe_html": unsubscribe_html,
        "design_fingerprint": design["fingerprint"],
        "photos_used": len(photos),
        "photo_note": photo_note,
        "reference_summary": {
            "requested": bool((reference_url or "").strip()),
            "ok": bool(ref_data.get("ok")),
            "host": ref_data.get("host", ""),
            "title": ref_data.get("title", ""),
            "error": ref_data.get("error", ""),
        },
    }


SITE_PAGE_KEYS = ("home", "about", "services", "process", "gallery", "faq", "contact")
SITE_PAGE_DEFAULT_LABELS = {"home": "Home", "about": "About", "services": "Services", "process": "Process",
                            "gallery": "Gallery", "faq": "FAQ", "contact": "Contact"}


def _site_pages_from_data(data: dict) -> dict | None:
    """Tab 8 "Website Menu Buttons": {key: custom label or ""} for the ticked buttons, or None for all (default)."""
    raw = data.get("site_pages")
    if not isinstance(raw, dict):
        return None
    out = {}
    for k in SITE_PAGE_KEYS:
        if k in raw:
            label = re.sub(r"[<>\"]+", "", str(raw.get(k) or "")).strip()[:30]
            out[k] = label
    return out


def _photo_ai_config(data: dict, request: Request, include_photos: bool) -> dict | None:
    """Settings for AI-generated photos (Tab 8), or None to use stock photos."""
    source = (data.get("photo_source") or "stock").strip().lower()
    if not include_photos or source not in ("ai_pool", "ai_unique"):
        return None
    provider = (data.get("ai_provider") or "gemini").strip().lower()
    key = _ai_provider_key(provider, (data.get("ai_api_key") or data.get("gemini_api_key") or "").strip())
    try:
        pool_size = max(5, min(40, int(data.get("photo_pool_size") or 10)))
    except (TypeError, ValueError):
        pool_size = 10
    return {
        "mode": "unique" if source == "ai_unique" else "pool",
        "provider": provider,
        "key": key,
        "model": (data.get("ai_image_model") or "").strip(),
        "base_url": str(request.base_url),
        "pool_size": pool_size,
    }


@app.get("/ai-photos/{name}")
async def ai_photo_file(name: str):
    path = _ai_images.file_path(name)
    if not path:
        return JSONResponse({"error": "not found"}, status_code=404)
    return FileResponse(path, headers={"Cache-Control": "public, max-age=31536000, immutable"})


@app.post("/api/s3-preview-generate")
async def s3_preview_generate_handler(request: Request):
    """Generate real unique per-domain HTML previews (Gemini AI + Local Engine fallback) without deploying to S3."""
    try:
        data = await request.json()
        raw_text = (data.get("domains_text") or "").strip()
        domains = []
        seen = set()
        for line in raw_text.replace("\\r\\n", "\n").replace("\\n", "\n").replace(",", "\n").splitlines():
            d = (
                line.strip()
                .lower()
                .removeprefix("https://")
                .removeprefix("http://")
                .split("/")[0]
                .split(":")[0]
                .rstrip(".")
            )
            if d and "." in d and d not in seen:
                seen.add(d)
                domains.append(d)
        if not domains:
            return JSONResponse({"ok": False, "error": "Enter at least one valid domain."}, status_code=400)

        website_type = (data.get("website_type") or "auto").strip().lower()
        industry = (data.get("industry") or "auto_domain").strip().lower()
        custom_industry = (data.get("custom_industry") or "").strip()
        reference_url = (data.get("reference_url") or "").strip()
        custom_prompt = (data.get("custom_prompt") or "").strip()
        use_gemini = str(data.get("use_gemini", "false")).lower() == "true"
        ai_provider = (data.get("ai_provider") or "gemini").strip().lower()
        if ai_provider not in AI_PROVIDERS:
            ai_provider = "gemini"
        ai_model = (data.get("ai_model") or "").strip()
        gemini_api_key = (data.get("ai_api_key") or data.get("gemini_api_key") or "").strip()
        ai_label = AI_PROVIDERS[ai_provider]["label"]
        regen_seed = int(data.get("regen_seed") or 0)
        include_infoscience = str(data.get("include_infoscience", "false")).lower() == "true"
        include_address = str(data.get("include_address", "false")).lower() == "true"
        raw_countries = data.get("address_countries")
        if isinstance(raw_countries, list) and raw_countries:
            address_countries = [str(c).strip().lower() for c in raw_countries if str(c).strip()]
        else:
            address_countries = [(data.get("address_country") or "india").strip().lower()]
        address_country = address_countries[0] if address_countries else "india"
        email_from_name = (data.get("email_from_name") or "").strip()
        include_newsletter = str(data.get("include_newsletter", "false")).lower() == "true"
        include_legal_pages = str(data.get("include_legal_pages", "false")).lower() == "true"
        include_email_prefs = str(data.get("include_email_prefs", "false")).lower() == "true"
        include_cookie_banner = str(data.get("include_cookie_banner", "false")).lower() == "true"
        include_faq = str(data.get("include_faq", "false")).lower() == "true"
        include_social_links = str(data.get("include_social_links", "false")).lower() == "true"
        include_photos = str(data.get("include_photos", "false")).lower() == "true"
        include_subscriber_count = str(data.get("include_subscriber_count", "false")).lower() == "true"
        subscriber_count_text = (data.get("subscriber_count_text") or "").strip()

        photos_api_key = (data.get("photos_api_key") or "").strip()
        photo_ai = _photo_ai_config(data, request, include_photos)
        site_pages = _site_pages_from_data(data)
        # One id per batch: the design system deals each batch its own non-repeating set of layouts.
        batch_key = hashlib.sha1("\n".join(domains).encode("utf-8")).hexdigest()[:16]
        mod_opts = _site_module_opts_from_data(data)
        shared_ref_data = _get_reference_site_cached(reference_url) if reference_url else {}

        def _preview_one(dom: str, b_idx: int) -> dict:
            gem_html = None
            gem_model = ""
            gem_err = ""
            bp = _build_gemini_variation_blueprint(
                domain=dom,
                brand=_humanize_brand(dom),
                batch_idx=b_idx,
                total_domains=len(domains),
                website_type=website_type,
                industry=industry,
                custom_industry=custom_industry,
                custom_prompt=custom_prompt,
                regen_seed=regen_seed,
                ref_corpus=shared_ref_data.get("corpus", ""),
                ref_data=shared_ref_data,
            )
            if use_gemini:
                gem_html, gem_model, gem_err, bp = _generate_gemini_site_with_meta(
                    domain=dom,
                    brand=_humanize_brand(dom),
                    website_type=website_type,
                    industry=industry,
                    custom_prompt=custom_prompt,
                    reference_url=reference_url,
                    gemini_api_key=gemini_api_key,
                    ai_provider=ai_provider,
                    ai_model=ai_model,
                    batch_idx=b_idx,
                    total_domains=len(domains),
                    custom_industry=custom_industry,
                    regen_seed=regen_seed,
                    include_infoscience=include_infoscience,
                    include_address=include_address,
                    address_country=address_country,
                    address_countries=address_countries,
                    email_from_name=email_from_name,
                    include_newsletter=include_newsletter,
                    include_legal_pages=include_legal_pages,
                    include_email_prefs=include_email_prefs,
                    include_cookie_banner=include_cookie_banner,
                    include_faq=include_faq,
                    include_social_links=include_social_links,
                    include_photos=include_photos,
                    include_subscriber_count=include_subscriber_count,
                    subscriber_count_text=subscriber_count_text,
                    photos_api_key=photos_api_key,
                    photo_ai=photo_ai,
                    site_pages=site_pages,
                    batch_key=batch_key,
                )

            analysis = {}
            payload = _build_domain_site_payload(
                dom,
                industry,
                custom_prompt,
                reference_url,
                batch_idx=b_idx + regen_seed,
                website_type=bp.get("resolved_type_key") or website_type,
                custom_industry=custom_industry,
                analysis_out=analysis,
                include_infoscience=include_infoscience,
                include_address=include_address,
                address_country=address_country,
                address_countries=address_countries,
                email_from_name=email_from_name,
                include_newsletter=include_newsletter,
                include_legal_pages=include_legal_pages,
                include_email_prefs=include_email_prefs,
                include_cookie_banner=include_cookie_banner,
                include_faq=include_faq,
                include_social_links=include_social_links,
                include_photos=include_photos,
                include_subscriber_count=include_subscriber_count,
                subscriber_count_text=subscriber_count_text,
                batch_key=batch_key,
                regen_seed=regen_seed,
                photos_api_key=photos_api_key,
                photo_ai=photo_ai,
                site_pages=site_pages,
            )
            mods_added: list[str] = []
            if gem_html:
                gem_html, mods_added = _finalize_ai_site(gem_html, dom, mod_opts, b_idx)
            final_html = gem_html or (
                _apply_seo_pack(payload["html"], dom) if mod_opts.get("include_seo_pack") else payload["html"]
            )
            ref_sum = payload.get("reference_summary") or {}
            ref_tag = ""
            if ref_sum.get("requested"):
                ref_tag = (
                    f" • Ref: {ref_sum.get('host') or 'URL'}"
                    if ref_sum.get("ok")
                    else f" • Ref URL unreachable ({ref_sum.get('error') or 'failed'})"
                )
            engine_label = (
                f"{ai_label} ({gem_model})" + (f" + added: {', '.join(mods_added)}" if mods_added else "") + ref_tag
                if gem_html
                else ((f"Local Fallback ({gem_err})" if use_gemini and gem_err else "Local Design Engine") + ref_tag)
            )
            # A prompt-led AI page follows the user's brief, not the auto blueprint, so label it that way.
            prompt_led = bool(gem_html and custom_prompt)
            return {
                "domain": dom,
                "website_type": "From your prompt" if prompt_led else (bp.get("type_label") or analysis.get("recommended_type") or website_type),
                "industry": bp.get("resolved_industry") or analysis.get("industry") or industry,
                "design": (
                    "AI design from your prompt" if prompt_led
                    else f"{bp.get('layout_name', 'Custom')} • {bp.get('palette_name', '')}" if gem_html
                    else payload.get("design_fingerprint", "")
                ) + (
                    (f" • {payload['photos_used']} {'AI ' if photo_ai and not payload.get('photo_note') else ''}photos"
                     + (f" ({payload['photo_note']})" if payload.get("photo_note") else ""))
                    if (not gem_html and payload.get("photos_used"))
                    else (f" • no photos: {payload['photo_note']}" if (include_photos and not gem_html and payload.get("photo_note")) else "")
                ),
                "engine": engine_label,
                "gemini_used": bool(gem_html),
                "gemini_error": gem_err,
                "modules_added": mods_added,
                "reference_summary": ref_sum,
                "preview_html": final_html,
            }

        loop = asyncio.get_running_loop()
        items = await asyncio.gather(*[loop.run_in_executor(_S3_SITE_POOL, _preview_one, dom, idx) for idx, dom in enumerate(domains)])
        return {"ok": True, "items": items}
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Preview generation failed: {exc}"}, status_code=500)


_UPLOAD_MAX_BYTES = 300 * 1024 * 1024
_UPLOAD_SKIP_RE = re.compile(r"(^|/)(\.|__MACOSX/|Thumbs\.db$|desktop\.ini$)", re.I)


def _upload_content_type(key: str) -> str:
    import mimetypes
    ext = key.rsplit(".", 1)[-1].lower() if "." in key else ""
    known = {
        "html": "text/html; charset=utf-8", "htm": "text/html; charset=utf-8",
        "css": "text/css; charset=utf-8", "js": "application/javascript; charset=utf-8",
        "mjs": "application/javascript; charset=utf-8", "json": "application/json",
        "svg": "image/svg+xml", "webp": "image/webp", "avif": "image/avif",
        "ico": "image/x-icon", "woff": "font/woff", "woff2": "font/woff2",
        "ttf": "font/ttf", "otf": "font/otf", "txt": "text/plain; charset=utf-8",
        "xml": "application/xml", "webmanifest": "application/manifest+json",
        "mp4": "video/mp4", "webm": "video/webm", "pdf": "application/pdf",
    }
    return known.get(ext) or mimetypes.guess_type(key)[0] or "application/octet-stream"


def _strip_common_folder(files: dict) -> dict:
    """If every file sits in one top folder (e.g. 'mysite/index.html'), serve that folder as the site root."""
    while files and "index.html" not in files:
        tops = {k.split("/", 1)[0] for k in files}
        if len(tops) != 1 or any("/" not in k for k in files):
            break
        files = {k.split("/", 1)[1]: v for k, v in files.items()}
    return files


def _parse_uploaded_site_files(data: dict, domains: list) -> tuple:
    """Turn the uploaded files (from a folder picker, single files or ZIPs) into {domain: {s3_key: bytes}}.

    upload_mode 'same': every domain gets the same site.
    upload_mode 'per_domain': a top folder or ZIP named after the domain (brand.com/ or brand.com.zip) goes to that domain.
    """
    import base64
    import io
    import zipfile

    items = data.get("upload_files") or []
    if not isinstance(items, list) or not items:
        return None, "Choose your website files (a folder or a .zip) first."
    flat: dict = {}
    total = 0
    for it in items:
        if not isinstance(it, dict):
            continue
        path = str(it.get("path") or "").replace("\\", "/").lstrip("/")
        try:
            raw = base64.b64decode(it.get("b64") or "", validate=False)
        except Exception:
            return None, f"Could not read uploaded file {path}."
        if not path:
            continue
        if path.lower().endswith(".zip"):
            stem = path[:-4]
            try:
                zf = zipfile.ZipFile(io.BytesIO(raw))
            except zipfile.BadZipFile:
                return None, f"{path} is not a valid ZIP file."
            for info in zf.infolist():
                if info.is_dir():
                    continue
                total += info.file_size
                if total > _UPLOAD_MAX_BYTES:
                    return None, "Uploaded files are larger than 300 MB."
                name = info.filename.replace("\\", "/").lstrip("/")
                flat[f"{stem}/{name}"] = zf.read(info)
        else:
            total += len(raw)
            flat[path] = raw
        if total > _UPLOAD_MAX_BYTES:
            return None, "Uploaded files are larger than 300 MB."

    clean = {}
    for k, v in flat.items():
        parts = [p for p in k.split("/") if p not in ("", ".")]
        if ".." in parts:
            continue
        k = "/".join(parts)
        if k and not _UPLOAD_SKIP_RE.search(k):
            clean[k] = v
    if not clean:
        return None, "No usable files were found in the upload."

    mode = (data.get("upload_mode") or "same").strip().lower()
    # A folder named after a domain, at any depth (e.g. inside a ZIP: sites.zip/brand.com/index.html),
    # holds that domain's site. If the upload has such folders, use them even in "same" mode.
    names = {}
    for d in domains:
        names[d] = d
        names[f"www.{d}"] = d
    groups: dict = {}
    for k, v in clean.items():
        parts = k.split("/")
        # A single page named after its domain (brand.com.html) is that domain's home page.
        base = parts[-1].strip().lower()
        for ext in (".html", ".htm"):
            if base.endswith(ext) and names.get(base[: -len(ext)]):
                groups.setdefault(names[base[: -len(ext)]], {})["index.html"] = v
                break
        else:
            base = ""
        if base:
            continue
        for i, seg in enumerate(parts[:-1]):
            d = names.get(seg.strip().lower())
            if d:
                groups.setdefault(d, {})["/".join(parts[i + 1:])] = v
                break
    if groups:
        mode = "per_domain"
    out: dict = {}
    if mode == "per_domain":
        for d in domains:
            if groups.get(d):
                out[d] = _strip_common_folder(groups[d])
        if not out:
            return None, (
                "Per-domain upload: no folder or ZIP matched a domain in the list. "
                "Name each one after its domain, e.g. brandone.com/ (folder), brandone.com.zip or brandone.com.html."
            )
    else:
        site = _strip_common_folder(clean)
        for d in domains:
            out[d] = site
    for d, files in out.items():
        if "index.html" not in files:
            return None, f"No index.html at the top of the files for {d}. The site's home page must be named index.html."
    return out, ""


@app.post("/api/s3-deploy")
async def s3_deploy_handler(request: Request):
    import html as _html
    import ssl
    import urllib.request
    import urllib.parse
    import urllib.error

    try:
        from botocore.exceptions import ClientError
    except ImportError:
        return JSONResponse(
            {"ok": False, "error": "boto3 is not installed. Run: pip install boto3"},
            status_code=500,
        )

    try:
        data = await request.json()
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Invalid JSON payload: {exc}"}, status_code=400)

    _ssl_ctx = ssl.create_default_context()

    def _cf_headers(cred: str) -> dict:
        cred = cred.strip()
        if ":" in cred and "@" in cred.split(":", 1)[0]:
            email, gkey = cred.split(":", 1)
            return {
                "X-Auth-Email": email.strip(),
                "X-Auth-Key": gkey.strip(),
                "Content-Type": "application/json",
            }
        return {
            "Authorization": f"Bearer {cred}",
            "Content-Type": "application/json",
        }

    def _cf_call(method: str, url: str, headers: dict, body_obj=None):
        raw_data = json.dumps(body_obj).encode("utf-8") if body_obj is not None else None
        req = urllib.request.Request(url, data=raw_data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=25, context=_ssl_ctx) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8", errors="replace"))
            except Exception:
                return e.code, {}
        except Exception as e:
            return 0, {"errors": [{"message": str(e)}]}

    def _website_endpoint(bucket: str, region: str) -> str:
        dot_regions = {
            "us-east-1", "us-west-1", "us-west-2",
            "eu-west-1", "ap-southeast-1", "ap-southeast-2",
            "ap-northeast-1", "sa-east-1", "us-gov-west-1",
        }
        if region in dot_regions:
            return f"{bucket}.s3-website-{region}.amazonaws.com"
        return f"{bucket}.s3-website.{region}.amazonaws.com"

    try:
        raw_text = data.get("domains_text", "") or ""
        seen = set()
        domains = []
        for line in raw_text.replace("\\r\\n", "\n").replace("\\n", "\n").replace(",", "\n").splitlines():
            d = (
                line.strip()
                .lower()
                .removeprefix("https://")
                .removeprefix("http://")
                .split("/")[0]
                .split(":")[0]
                .rstrip(".")
            )
            if d and "." in d and d not in seen:
                seen.add(d)
                domains.append(d)

        if not domains:
            return JSONResponse({"ok": False, "error": "No valid root domains provided."}, status_code=400)
        batch_key = hashlib.sha1("\n".join(domains).encode("utf-8")).hexdigest()[:16]

        action = (data.get("s3_action") or data.get("action") or "deploy").strip().lower()
        website_type = (data.get("website_type") or "auto").strip().lower()
        industry = (data.get("industry") or "auto_domain").strip().lower()
        custom_industry = (data.get("custom_industry") or "").strip()
        reference_url = (data.get("reference_url") or "").strip()
        custom_prompt = (data.get("custom_prompt") or "").strip()
        use_gemini = str(data.get("use_gemini", "false")).lower() == "true"
        ai_provider = (data.get("ai_provider") or "gemini").strip().lower()
        if ai_provider not in AI_PROVIDERS:
            ai_provider = "gemini"
        ai_model = (data.get("ai_model") or "").strip()
        gemini_api_key = (data.get("ai_api_key") or data.get("gemini_api_key") or "").strip()
        ai_label = AI_PROVIDERS[ai_provider]["label"]
        include_infoscience = str(data.get("include_infoscience", "false")).lower() == "true"
        include_address = str(data.get("include_address", "false")).lower() == "true"

        raw_countries = data.get("address_countries")
        if isinstance(raw_countries, list) and raw_countries:
            address_countries = [str(c).strip().lower() for c in raw_countries if str(c).strip()]
        else:
            address_countries = [(data.get("address_country") or "india").strip().lower()]
        address_country = address_countries[0] if address_countries else "india"

        email_from_name = (data.get("email_from_name") or "").strip()

        # Sites already generated in "Preview & Queue": publish exactly those, no second AI run.
        prebuilt_html: dict[str, str] = {}
        if isinstance(data.get("prebuilt_html"), dict):
            for k, v in data["prebuilt_html"].items():
                if isinstance(v, str) and "<html" in v.lower() and "</html>" in v.lower() and len(v) < 3_000_000:
                    prebuilt_html[str(k).strip().lower()] = v

        # "Upload my own files": deploy the user's site files instead of generating a site.
        own_site_files: dict = {}
        site_source = (data.get("site_source") or "generate").strip().lower()
        if action == "deploy" and site_source == "upload":
            own_site_files, upload_err = _parse_uploaded_site_files(data, domains)
            if upload_err:
                return JSONResponse({"ok": False, "error": upload_err}, status_code=400)

        include_newsletter = str(data.get("include_newsletter", "false")).lower() == "true"
        include_legal_pages = str(data.get("include_legal_pages", "false")).lower() == "true"
        include_email_prefs = str(data.get("include_email_prefs", "false")).lower() == "true"
        include_cookie_banner = str(data.get("include_cookie_banner", "false")).lower() == "true"
        include_faq = str(data.get("include_faq", "false")).lower() == "true"
        include_social_links = str(data.get("include_social_links", "false")).lower() == "true"
        include_photos = str(data.get("include_photos", "false")).lower() == "true"
        include_subscriber_count = str(data.get("include_subscriber_count", "false")).lower() == "true"
        subscriber_count_text = (data.get("subscriber_count_text") or "").strip()
        photos_api_key = (data.get("photos_api_key") or "").strip()
        photo_ai = _photo_ai_config(data, request, include_photos)
        site_pages = _site_pages_from_data(data)
        mod_opts = _site_module_opts_from_data(data)

        aws_access_key = (data.get("aws_access_key") or data.get("access_key") or "").strip()
        aws_secret_key = (data.get("aws_secret_key") or data.get("secret_key") or "").strip()
        aws_region = (data.get("aws_region") or data.get("region") or "us-east-1").strip()
        cf_tokens = [t.strip() for t in data.get("cf_tokens", []) if t and t.strip()]

        add_www = str(data.get("add_www", "true")).lower() == "true"
        set_flex = str(data.get("set_flexible_ssl", "true")).lower() == "true"
        always_https = str(data.get("always_https", "true")).lower() == "true"
        confirm_overwrite = str(data.get("confirm_overwrite", "false")).lower() == "true"

        if action in ("deploy", "teardown") and (not aws_access_key or not aws_secret_key):
            return JSONResponse(
                {"ok": False, "error": "AWS Access Key ID and Secret Access Key are required in the S3 panel."},
                status_code=400,
            )

        s3_client = (
            boto3.client(
                "s3",
                region_name=aws_region,
                aws_access_key_id=aws_access_key,
                aws_secret_access_key=aws_secret_key,
            )
            if (aws_access_key and aws_secret_key)
            else None
        )

        def _find_cf_zone(domain: str):
            for tok in cf_tokens:
                hdrs = _cf_headers(tok)
                st, res = _cf_call(
                    "GET",
                    f"https://api.cloudflare.com/client/v4/zones?name={urllib.parse.quote(domain)}",
                    hdrs,
                )
                if st == 200 and res.get("result"):
                    z = res["result"][0]
                    return hdrs, z["id"], (z.get("account") or {}).get("name") or "Cloudflare"
            return None, None, f"AWS S3 ({aws_region})"

        def _empty_and_delete_bucket(bucket: str):
            try:
                ver_paginator = s3_client.get_paginator("list_object_versions")
                for page in ver_paginator.paginate(Bucket=bucket):
                    batch = [{"Key": o["Key"], "VersionId": o["VersionId"]} for o in page.get("Versions", [])]
                    batch += [{"Key": d["Key"], "VersionId": d["VersionId"]} for d in page.get("DeleteMarkers", [])]
                    if batch:
                        s3_client.delete_objects(Bucket=bucket, Delete={"Objects": batch})
            except Exception:
                pass

            obj_paginator = s3_client.get_paginator("list_objects_v2")
            for page in obj_paginator.paginate(Bucket=bucket):
                batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if batch:
                    s3_client.delete_objects(Bucket=bucket, Delete={"Objects": batch})

            s3_client.delete_bucket(Bucket=bucket)

        def _process_one(domain: str, idx: int = 0):
            s3_endpoint = _website_endpoint(domain, aws_region)
            hdrs, zone_id, acct_name = _find_cf_zone(domain)

            if action == "status":
                bucket_state = "Not Checked (No S3 Keys)"
                index_state = "Not Checked (No S3 Keys)"
                dns_state = "Skipped (CF Zone Not Found)"
                live_state = "Unreachable"
                overall_ok = False

                if s3_client is not None:
                    try:
                        s3_client.head_bucket(Bucket=domain)
                        try:
                            s3_client.get_bucket_website(Bucket=domain)
                            bucket_state = f"Active Website ({aws_region})"
                        except ClientError:
                            bucket_state = f"Bucket Exists — No Website Config ({aws_region})"

                        try:
                            s3_client.head_object(Bucket=domain, Key="index.html")
                            index_state = "index.html Present"
                        except ClientError as oe:
                            ocode = oe.response.get("Error", {}).get("Code", "")
                            index_state = f"index.html Missing ({ocode or '404'})"
                    except ClientError as be:
                        bcode = be.response.get("Error", {}).get("Code", "")
                        bucket_state = f"Bucket Missing/Denied ({bcode or 'Error'})"
                        index_state = "index.html Unavailable"
                    except Exception as exc:
                        bucket_state = f"S3 Check Failed ({exc})"
                        index_state = "index.html Unavailable"

                if hdrs and zone_id:
                    st, rdata = _cf_call(
                        "GET",
                        f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?per_page=100",
                        hdrs,
                    )
                    if st == 200:
                        matched = []
                        for rec in rdata.get("result") or []:
                            rname = (rec.get("name") or "").lower()
                            rtype = rec.get("type") or ""
                            rprox = "Proxied" if rec.get("proxied") else "DNS Only"
                            if rname in (domain, f"www.{domain}") and rtype in ("A", "AAAA", "CNAME"):
                                matched.append(f"{rname} {rtype} ({rprox})")
                        dns_state = f"Active ({', '.join(matched)})" if matched else "Zone Found — No A/CNAME"
                    else:
                        dns_state = f"CF DNS Check Failed (HTTP {st})"

                checked_live = False
                for scheme in ("https", "http"):
                    try:
                        req = urllib.request.Request(
                            f"{scheme}://{domain}",
                            headers={"User-Agent": "Mozilla/5.0 (OperationsControlCenter/1.0)"},
                        )
                        with urllib.request.urlopen(req, timeout=12, context=_ssl_ctx) as resp:
                            live_state = f"{scheme.upper()} Live (HTTP {resp.status})"
                            overall_ok = True
                            checked_live = True
                            break
                    except urllib.error.HTTPError as he:
                        live_state = f"{scheme.upper()} Responded (HTTP {he.code})"
                        overall_ok = he.code < 500
                        checked_live = True
                        break
                    except Exception:
                        continue

                if not checked_live:
                    live_state = f"Down / Unreachable ({s3_endpoint})"
                    overall_ok = False

                return {
                    "domain": domain,
                    "ok": overall_ok,
                    "account": acct_name,
                    "website_created": bucket_state,
                    "website_deployed": f"{index_state} • {live_state}",
                    "records_added": dns_state,
                    "ssl_status": live_state if live_state.startswith("HTTPS") else f"Check SSL ({live_state})",
                    "detail": (
                        f"Website Created: {bucket_state} | "
                        f"Website Deployed: {index_state} • {live_state} | "
                        f"Records Added: {dns_state} | "
                        f"SSL Status: {live_state}"
                    ),
                }

            if action == "verify":
                try:
                    req = urllib.request.Request(
                        f"https://{domain}",
                        headers={"User-Agent": "Mozilla/5.0 (OperationsControlCenter/1.0)"},
                    )
                    with urllib.request.urlopen(req, timeout=15, context=_ssl_ctx) as resp:
                        return {
                            "domain": domain,
                            "ok": True,
                            "account": acct_name,
                            "detail": f"HTTPS Live (HTTP {resp.status}) → {s3_endpoint}",
                        }
                except Exception as exc:
                    return {
                        "domain": domain,
                        "ok": False,
                        "account": acct_name,
                        "detail": f"HTTPS check failed: {exc}",
                    }

            if action == "teardown":
                steps = []
                try:
                    _empty_and_delete_bucket(domain)
                    steps.append(f"S3 bucket '{domain}' deleted ({aws_region})")
                except ClientError as ce:
                    code = ce.response.get("Error", {}).get("Code", "")
                    if code == "NoSuchBucket":
                        steps.append(f"S3 bucket '{domain}' already absent")
                    else:
                        return {
                            "domain": domain,
                            "ok": False,
                            "account": acct_name,
                            "detail": f"S3 teardown error: {ce}",
                        }
                except Exception as exc:
                    return {
                        "domain": domain,
                        "ok": False,
                        "account": acct_name,
                        "detail": f"S3 teardown error: {exc}",
                    }

                if hdrs and zone_id:
                    st, rdata = _cf_call(
                        "GET",
                        f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?type=CNAME&per_page=100",
                        hdrs,
                    )
                    removed = 0
                    if st == 200:
                        for rec in rdata.get("result") or []:
                            rname = (rec.get("name") or "").lower()
                            rcontent = (rec.get("content") or "").lower()
                            # Only records this tool created: anything pointing at an S3 website endpoint,
                            # plus the www -> root CNAME. Other root / www records are left alone.
                            if "s3-website" in rcontent or (rname == f"www.{domain}" and rcontent.rstrip(".") == domain):
                                dst, _ = _cf_call(
                                    "DELETE",
                                    f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{rec['id']}",
                                    hdrs,
                                )
                                if dst == 200:
                                    removed += 1
                    steps.append(f"Removed {removed} CF CNAME(s)")
                else:
                    steps.append("CF zone not matched (skipped CF cleanup)")

                return {
                    "domain": domain,
                    "ok": True,
                    "account": acct_name,
                    "detail": " | ".join(steps),
                }

            website_created = "Pending"
            website_deployed = "Pending"
            records_added = "Pending"
            ssl_status = "Pending"

            try:
                already_mine = False
                try:
                    s3_client.head_bucket(Bucket=domain)
                    already_mine = True  # in us-east-1 create_bucket would silently "succeed" on our own bucket
                except ClientError:
                    pass
                try:
                    if already_mine:
                        website_created = f"Exists ({aws_region})"
                    elif aws_region == "us-east-1":
                        s3_client.create_bucket(Bucket=domain)
                        website_created = f"Created ({aws_region})"
                    else:
                        s3_client.create_bucket(
                            Bucket=domain,
                            CreateBucketConfiguration={"LocationConstraint": aws_region},
                        )
                        website_created = f"Created ({aws_region})"
                except ClientError as ce:
                    err_code = ce.response.get("Error", {}).get("Code", "")
                    if err_code == "BucketAlreadyOwnedByYou":
                        # Our own bucket from an earlier run: reuse it (this is what Retry needs).
                        website_created = f"Exists ({aws_region})"
                    elif err_code == "BucketAlreadyExists":
                        raise RuntimeError(
                            f"Bucket name '{domain}' is already taken by another AWS account. "
                            "S3 website hosting needs a bucket named exactly like the domain."
                        ) from ce
                    else:
                        # BucketAlreadyExists = the name belongs to another AWS account; anything else is a real error.
                        raise

                if not confirm_overwrite:
                    try:
                        s3_client.head_object(Bucket=domain, Key="index.html")
                        website_deployed = "Skipped (Already Exists)"
                        return {
                            "domain": domain,
                            "ok": False,
                            "account": acct_name,
                            "website_created": website_created,
                            "website_deployed": website_deployed,
                            "records_added": "Skipped",
                            "ssl_status": "Skipped",
                            "detail": (
                                f"Website Created: {website_created} | "
                                f"Website Deployed: {website_deployed} | "
                                f"Records Added: Skipped | "
                                f"SSL Status: Skipped"
                            ),
                        }
                    except ClientError:
                        pass

                s3_client.delete_public_access_block(Bucket=domain)
                policy = {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "PublicReadGetObject",
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": f"arn:aws:s3:::{domain}/*",
                        }
                    ],
                }
                try:
                    s3_client.put_bucket_policy(Bucket=domain, Policy=json.dumps(policy))
                except ClientError as pe:
                    if pe.response.get("Error", {}).get("Code", "") == "AccessDenied":
                        raise RuntimeError(
                            "AccessDenied setting the public-read bucket policy. Turn off account-level "
                            "'Block Public Access' (S3 console → Block Public Access settings for this account) "
                            "and make sure the IAM user has s3:PutBucketPolicy."
                        ) from pe
                    raise
                s3_client.put_bucket_website(
                    Bucket=domain,
                    WebsiteConfiguration={
                        "IndexDocument": {"Suffix": "index.html"},
                        "ErrorDocument": {"Key": "index.html"},
                    },
                )

                if site_source == "upload":
                    files = own_site_files.get(domain)
                    if not files:
                        raise RuntimeError(
                            f"No uploaded folder or ZIP is named {domain} (per-domain upload needs {domain}/ or {domain}.zip)"
                        )
                    for file_key, file_bytes in files.items():
                        s3_client.put_object(
                            Bucket=domain,
                            Key=file_key,
                            Body=file_bytes,
                            ContentType=_upload_content_type(file_key),
                        )
                    gen_engine = f"Your files • {len(files)} uploaded"
                    bp_info = {"layout_name": "Your uploaded files"}
                    gem_err = ""
                    site_html = files["index.html"].decode("utf-8", errors="replace")
                else:
                    gen_engine = "Local Engine"
                    site_html = None
                    gem_err = ""
                    bp_info = {}
                    if domain in prebuilt_html:
                        site_html = prebuilt_html[domain]
                        gen_engine = "Previewed Design (reused, no regeneration)"
                    elif use_gemini:
                        site_html, gem_model, gem_err, bp_info = _generate_gemini_site_with_meta(
                            domain=domain,
                            brand=_humanize_brand(domain),
                            website_type=website_type,
                            industry=industry,
                            custom_prompt=custom_prompt,
                            reference_url=reference_url,
                            gemini_api_key=gemini_api_key,
                            ai_provider=ai_provider,
                            ai_model=ai_model,
                            batch_idx=idx,
                            total_domains=len(domains),
                            custom_industry=custom_industry,
                            include_infoscience=include_infoscience,
                            include_address=include_address,
                            address_country=address_country,
                            address_countries=address_countries,
                            email_from_name=email_from_name,
                            include_newsletter=include_newsletter,
                            include_legal_pages=include_legal_pages,
                            include_email_prefs=include_email_prefs,
                            include_cookie_banner=include_cookie_banner,
                            include_faq=include_faq,
                            include_social_links=include_social_links,
                            include_photos=include_photos,
                            include_subscriber_count=include_subscriber_count,
                            subscriber_count_text=subscriber_count_text,
                            photos_api_key=photos_api_key,
                            photo_ai=photo_ai,
                            site_pages=site_pages,
                            batch_key=batch_key,
                        )
                        if site_html:
                            gen_engine = f"{ai_label} • {gem_model}"
                        else:
                            short_err = re.sub(r"\s+", " ", str(gem_err or "unknown error"))[:220]
                            gen_engine = f"Local Fallback — {ai_label} failed: {short_err}"

                    site_payload = _build_domain_site_payload(
                        domain,
                        industry,
                        custom_prompt,
                        reference_url,
                        batch_idx=idx,
                        website_type=bp_info.get("resolved_type_key") or website_type,
                        custom_industry=custom_industry,
                        include_infoscience=include_infoscience,
                        include_address=include_address,
                        address_country=address_country,
                        address_countries=address_countries,
                        email_from_name=email_from_name,
                        include_newsletter=include_newsletter,
                        include_legal_pages=include_legal_pages,
                        include_email_prefs=include_email_prefs,
                        include_cookie_banner=include_cookie_banner,
                        include_faq=include_faq,
                        include_social_links=include_social_links,
                        include_photos=include_photos,
                        include_subscriber_count=include_subscriber_count,
                        subscriber_count_text=subscriber_count_text,
                        batch_key=batch_key,
                        photos_api_key=photos_api_key,
                        photo_ai=photo_ai,
                        site_pages=site_pages,
                    )
                    if site_html:
                        site_html, mods_added = _finalize_ai_site(site_html, domain, mod_opts, idx)
                        if mods_added:
                            gen_engine += f" + added: {', '.join(mods_added)}"
                    else:
                        site_html = site_payload["html"]
                        if mod_opts.get("include_seo_pack"):
                            site_html = _apply_seo_pack(site_html, domain)
                    ref_sum = site_payload.get("reference_summary") or {}
                    if ref_sum.get("requested") and "Previewed Design" not in gen_engine:
                        gen_engine += f" • Ref: {ref_sum.get('host') or 'URL'}" if ref_sum.get("ok") else " • Ref unreachable"

                    # Copy stock photos into the bucket so the live site does not hotlink them.
                    try:
                        site_html, photo_files = _site_photos.localize_photos(site_html)
                    except Exception:
                        photo_files = {}
                    for photo_key, photo_bytes in photo_files.items():
                        s3_client.put_object(
                            Bucket=domain,
                            Key=photo_key,
                            Body=photo_bytes,
                            ContentType={"png": "image/png", "webp": "image/webp"}.get(photo_key.rsplit(".", 1)[-1], "image/jpeg"),
                        )
                    if photo_files:
                        gen_engine += f" • {len(photo_files)} photos uploaded"

                    s3_client.put_object(
                        Bucket=domain,
                        Key="index.html",
                        Body=site_html.encode("utf-8"),
                        ContentType="text/html; charset=utf-8",
                    )

                    if mod_opts.get("include_seo_pack"):
                        seo_pages = ["index.html"]
                        if website_type == "mpa":
                            seo_pages = list(WEBSITE_TYPE_CATALOG.get(website_type, WEBSITE_TYPE_CATALOG["corporate"])[1])
                        for seo_key, seo_body in _seo_side_files(domain, seo_pages).items():
                            s3_client.put_object(
                                Bucket=domain,
                                Key=seo_key,
                                Body=seo_body.encode("utf-8"),
                                ContentType="text/plain; charset=utf-8" if seo_key.endswith(".txt") else "application/xml",
                            )

                    if site_payload.get("unsubscribe_html"):
                        s3_client.put_object(
                            Bucket=domain,
                            Key="unsubscribe.html",
                            Body=site_payload["unsubscribe_html"].encode("utf-8"),
                            ContentType="text/html; charset=utf-8",
                        )

                    if website_type == "mpa":
                        _, mpa_pages = WEBSITE_TYPE_CATALOG.get(website_type, WEBSITE_TYPE_CATALOG["corporate"])
                        for page_file in mpa_pages:
                            if page_file == "index.html":
                                continue
                            slug = page_file.removesuffix(".html")
                            page_html = site_html.replace(
                                'href="#home"', 'href="index.html"'
                            ).replace(
                                f'href="#{slug}"', f'href="{page_file}"'
                            )
                            s3_client.put_object(
                                Bucket=domain,
                                Key=f"{page_file}",
                                Body=page_html.encode("utf-8"),
                                ContentType="text/html; charset=utf-8",
                            )

                website_deployed = f"Deployed ({gen_engine}) • http://{s3_endpoint}"
            except Exception as exc:
                website_deployed = f"Failed ({exc})"
                return {
                    "domain": domain,
                    "ok": False,
                    "account": acct_name,
                    "website_created": website_created,
                    "website_deployed": website_deployed,
                    "records_added": records_added,
                    "ssl_status": ssl_status,
                    "detail": (
                        f"Website Created: {website_created} | "
                        f"Website Deployed: {website_deployed} | "
                        f"Records Added: {records_added} | "
                        f"SSL Status: {ssl_status}"
                    ),
                }

            cf_failed = False
            if hdrs and zone_id:
                added_hosts = []
                failed_hosts = []
                targets = [(domain, s3_endpoint)] + ([(f"www.{domain}", domain)] if add_www else [])
                for host, target in targets:
                    _, existing = _cf_call(
                        "GET",
                        f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?name={urllib.parse.quote(host)}",
                        hdrs,
                    )
                    for rec in existing.get("result") or []:
                        if rec.get("type") in ("A", "AAAA", "CNAME"):
                            _cf_call(
                                "DELETE",
                                f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{rec['id']}",
                                hdrs,
                            )
                    cst, cres = _cf_call(
                        "POST",
                        f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records",
                        hdrs,
                        {
                            "type": "CNAME",
                            "name": host,
                            "content": target,
                            "proxied": True,
                            "ttl": 1,
                        },
                    )
                    if cst in (200, 201) and cres.get("success") is not False:
                        added_hosts.append(f"{host} CNAME")
                    else:
                        cerr = ((cres.get("errors") or [{}])[0]).get("message") or f"HTTP {cst}"
                        failed_hosts.append(f"{host} ({cerr})")

                parts = []
                if added_hosts:
                    parts.append(f"Added ({', '.join(added_hosts)})")
                if failed_hosts:
                    parts.append(f"CNAME Failed: {'; '.join(failed_hosts)}")
                records_added = " • ".join(parts) or "No records changed"
                cf_failed = any(f.startswith(f"{domain} (") for f in failed_hosts)  # the root CNAME is required

                ssl_parts = []
                if set_flex:
                    sst, sres = _cf_call(
                        "PATCH",
                        f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/ssl",
                        hdrs,
                        {"value": "flexible"},
                    )
                    if sst == 200 and sres.get("success") is not False:
                        ssl_parts.append("Flexible SSL Enabled")
                    else:
                        serr = ((sres.get("errors") or [{}])[0]).get("message") or f"HTTP {sst}"
                        ssl_parts.append(f"Flexible SSL Failed ({serr})")
                if always_https:
                    hst, hres = _cf_call(
                        "PATCH",
                        f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/always_use_https",
                        hdrs,
                        {"value": "on"},
                    )
                    if hst == 200 and hres.get("success") is not False:
                        ssl_parts.append("Always HTTPS On")
                    else:
                        herr = ((hres.get("errors") or [{}])[0]).get("message") or f"HTTP {hst}"
                        ssl_parts.append(f"Always HTTPS Failed ({herr})")
                ssl_status = " • ".join(ssl_parts) if ssl_parts else "Default"
            else:
                records_added = "Skipped (CF Zone Not Found)"
                ssl_status = "Not Configured (CF Zone Not Found)"

            return {
                "domain": domain,
                "ok": not cf_failed,
                "account": acct_name,
                "website_created": website_created,
                "website_deployed": website_deployed,
                "records_added": records_added,
                "ssl_status": ssl_status,
                "gen_engine": gen_engine,
                "gemini_error": gem_err if (use_gemini and gen_engine.startswith("Local Fallback")) else "",
                "live_url": f"https://{domain}",
                "s3_url": f"http://{s3_endpoint}",
                "layout_name": bp_info.get("layout_name") or f"Template #{(idx % 5) + 1}",
                "preview_html": site_html,
                "detail": (
                    f"Website Created: {website_created} | "
                    f"Website Deployed: {website_deployed} | "
                    f"Records Added: {records_added} | "
                    f"SSL Status: {ssl_status}"
                ),
            }

        def _safe_process(domain: str, idx: int) -> dict:
            try:
                return _process_one(domain, idx)
            except Exception as exc:  # one bad domain must not sink the whole batch
                return {"domain": domain, "ok": False, "account": "", "detail": f"Unexpected error: {exc}"}

        if str(data.get("stream", "false")).lower() == "true":
            # NDJSON stream: {"type":"start"} -> {"type":"working",idx} / {"type":"row",idx,row} per domain -> {"type":"done"}
            async def _ndjson():
                loop = asyncio.get_running_loop()
                queue: asyncio.Queue = asyncio.Queue()

                def _run(domain: str, idx: int):
                    loop.call_soon_threadsafe(queue.put_nowait, {"type": "working", "idx": idx, "domain": domain})
                    row = _safe_process(domain, idx)
                    loop.call_soon_threadsafe(queue.put_nowait, {"type": "row", "idx": idx, "row": row})

                yield json.dumps({"type": "start", "total": len(domains), "domains": domains, "action": action}) + "\n"
                tasks = [loop.run_in_executor(_S3_SITE_POOL, _run, d, i) for i, d in enumerate(domains)]
                results_s: list = [None] * len(domains)
                done = passed = 0
                try:
                    while done < len(domains):
                        msg = await queue.get()
                        if msg["type"] == "row":
                            results_s[msg["idx"]] = msg["row"]
                            done += 1
                            passed += 1 if msg["row"].get("ok") else 0
                            msg.update({"done": done, "passed": passed, "failed": done - passed, "total": len(domains)})
                        yield json.dumps(msg) + "\n"
                finally:
                    for t in tasks:
                        t.cancel()  # client gone: drop the queue-waiting wrappers (running threads finish on their own)
                yield json.dumps({"type": "done", "ok": True, "total": len(domains), "passed": passed,
                                  "failed": len(domains) - passed, "results": results_s}) + "\n"

            return StreamingResponse(_ndjson(), media_type="application/x-ndjson",
                                     headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

        loop = asyncio.get_running_loop()
        results = await asyncio.gather(*(loop.run_in_executor(_S3_SITE_POOL, _safe_process, d, idx) for idx, d in enumerate(domains)))
        ok_count = sum(1 for r in results if r["ok"])
        return {
            "ok": True,
            "total": len(results),
            "passed": ok_count,
            "failed": len(results) - ok_count,
            "results": results,
        }
    except Exception as exc:
        return JSONResponse(
            {"ok": False, "error": f"Server error in s3_deploy: {exc}"},
            status_code=500,
        )


@app.post("/api/jobs/save")
async def save_job(request: Request):
    data = await request.json()
    results = data.get("results", [])
    ok_count = sum(1 for r in results if r.get("ok"))
    fail_count = len(results) - ok_count
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO jobs (created_at, tab_id, endpoint, label, total, ok, fail, results_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            datetime.now().strftime("%Y-%m-%d %I:%M:%S %p"),
            data.get("tab_id", "dns"),
            data.get("endpoint", ""),
            data.get("label", "batch"),
            len(results),
            ok_count,
            fail_count,
            json.dumps(results),
        ),
    )
    conn.commit()
    conn.close()
    return {"saved": True}


@app.delete("/api/jobs/{job_id}")
async def delete_job(request: Request, job_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
    conn.commit()
    conn.close()
    return {"deleted": True}


# ==========================================
# TAB 18: GOOGLE WORKSPACE BULK DOMAINS & USERS
# ==========================================
GOOGLE_WORKSPACE_MX_RECORDS = [
    (1, "aspmx.l.google.com"),
    (5, "alt1.aspmx.l.google.com"),
    (5, "alt2.aspmx.l.google.com"),
    (10, "alt3.aspmx.l.google.com"),
    (10, "alt4.aspmx.l.google.com"),
]


def _gws_resolve_access_token(
    access_token: str = "",
    refresh_token: str = "",
    client_id: str = "",
    client_secret: str = "",
) -> tuple[str, str]:
    tok = (access_token or "").strip()
    rt = (refresh_token or "").strip()
    cid = (client_id or "").strip()
    csec = (client_secret or "").strip()

    if tok:
        # Quick validity check only when refresh credentials are also available so we auto-refresh expired ya29 tokens
        if rt and cid and csec:
            try:
                ti = SHARED_HTTP.get(
                    "https://oauth2.googleapis.com/tokeninfo",
                    params={"access_token": tok},
                    timeout=8,
                )
                if ti.status_code == 200 and int((ti.json() or {}).get("expires_in", 0)) > 60:
                    return tok, ""
            except Exception:
                pass
        else:
            return tok, ""

    if rt and cid and csec:
        try:
            r = SHARED_HTTP.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": cid,
                    "client_secret": csec,
                    "refresh_token": rt,
                    "grant_type": "refresh_token",
                },
                timeout=15,
            )
            data = r.json() if r.text else {}
            new_tok = (data.get("access_token") or "").strip()
            if new_tok:
                return new_tok, ""
            err = data.get("error_description") or data.get("error") or f"OAuth refresh HTTP {r.status_code}"
            return "", str(err)
        except Exception as exc:
            return "", f"OAuth refresh failed: {exc}"

    return tok, ("" if tok else "Provide a Google Workspace OAuth2 Access Token (ya29...) or Client ID + Secret + Refresh Token.")


def _gws_safe_json(resp) -> dict:
    try:
        parsed = resp.json() if getattr(resp, "text", "") else {}
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _gws_generate_password(length: int = 14) -> str:
    import secrets as _secrets
    import string as _string

    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    syms = "!@#$%^&*"
    pool = upper + lower + digits + syms
    chars = [
        _secrets.choice(upper),
        _secrets.choice(lower),
        _secrets.choice(digits),
        _secrets.choice(syms),
        *(_secrets.choice(pool) for _ in range(max(8, length) - 4)),
    ]
    _secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


_GWS_FEMALE_FIRST_NAMES = [
    "Abigail", "Alice", "Amelia", "Audrey", "Ava", "brooke", "Camila", "Caroline", "Charlotte", "Chloe",
    "Claire", "Clara", "Eleanor", "Elena", "Elizabeth", "Ella", "Emily", "Emma", "Evelyn", "Faith",
    "Grace", "Hailey", "Hannah", "Harper", "Hazel", "Isabella", "Jade", "Julia", "Katherine", "Kayla",
    "Lauren", "Layla", "Leah", "Lillian", "Lily", "Lucy", "Madeline", "Madison", "Maya", "Megan",
    "Mia", "Natalie", "Nora", "Olivia", "Paige", "Penelope", "Rachel", "Rebecca", "Riley", "Ruby",
    "Samantha", "Sarah", "Savannah", "Scarlett", "Sofia", "Sophia", "Stella", "Sydney", "Taylor", "Victoria",
    "Violet", "Zoe",
]
_GWS_FEMALE_FIRST_NAMES = [n.capitalize() for n in _GWS_FEMALE_FIRST_NAMES]

_GWS_MALE_FIRST_NAMES = [
    "Aaron", "Adam", "Aiden", "Alexander", "Andrew", "Anthony", "Arthur", "Asher", "Austin", "Benjamin",
    "Blake", "Brandon", "Brian", "Caleb", "Carter", "Charles", "Christian", "Christopher", "Cole", "Connor",
    "Daniel", "David", "Dominic", "Dylan", "Edward", "Eli", "Elijah", "Ethan", "Evan", "Gabriel",
    "Gavin", "George", "Grant", "Grayson", "Harrison", "Henry", "Hudson", "Hunter", "Ian", "Isaac",
    "Jack", "Jackson", "Jacob", "James", "Jason", "Jeremy", "John", "Jonathan", "Jordan", "Joseph",
    "Joshua", "Julian", "Justin", "Kevin", "Kyle", "Landon", "Leo", "Levi", "Liam", "Logan",
    "Lucas", "Luke", "Mason", "Matthew", "Michael", "Miles", "Nathan", "Nicholas", "Noah", "Nolan",
    "Oliver", "Owen", "Parker", "Patrick", "Paul", "Peter", "Philip", "Preston", "Raymond", "Richard",
    "Robert", "Ryan", "Samuel", "Scott", "Sebastian", "Simon", "Spencer", "Stephen", "Thomas", "Timothy",
    "Trevor", "Tyler", "Victor", "Vincent", "Wesley", "William", "Wyatt", "Zachary",
]

_GWS_EXEC_FIRST_NAMES = [
    "Arthur", "Beatrice", "Benjamin", "Caroline", "Catherine", "Charles", "Charlotte", "Edward", "Eleanor",
    "Elizabeth", "Frederick", "George", "Graham", "grant", "Harriet", "Harrison", "Helen", "Henry",
    "Hugh", "James", "Jonathan", "Josephine", "Katherine", "Lawrence", "louisa", "Margaret", "Martin",
    "Oliver", "Patricia", "Philip", "Rebecca", "Richard", "Robert", "stephen", "Thomas", "Victoria",
    "Walter", "William", "Winston",
]
_GWS_EXEC_FIRST_NAMES = [n.capitalize() for n in _GWS_EXEC_FIRST_NAMES]

_GWS_TECH_FIRST_NAMES = [
    "Aiden", "Alex", "Aria", "Asher", "Ava", "Blake", "Caleb", "Chloe", "Cole", "Dylan",
    "Eli", "Ella", "Ethan", "Eva", "Finn", "Grace", "Harper", "Hazel", "Hudson", "Hunter",
    "Iris", "Jaxon", "Jordan", "Jude", "Kai", "Kendall", "Leo", "Liam", "Logan", "Lucas",
    "Maya", "Mila", "Miles", "Noah", "Nora", "Owen", "Parker", "Quinn", "Riley", "Rowan",
    "Ruby", "Ryan", "Sage", "Sam", "Skylar", "Stella", "Theo", "Zane", "Zoe",
]

_GWS_LAST_NAMES = [
    "Adams", "Allen", "Anderson", "Armstrong", "Arnold", "Austin", "Bailey", "Baker", "Barnes", "Bell",
    "Bennett", "Bishop", "Black", "Bowman", "Boyd", "Bradley", "Brooks", "Brown", "Bryant", "Burke",
    "Burns", "Burton", "Butler", "Campbell", "Carlson", "Carpenter", "Carr", "Carroll", "Carter", "Chambers",
    "Chapman", "Clark", "Clarke", "Cole", "Coleman", "Collins", "Cook", "Cooper", "Cox", "Craig",
    "Crawford", "Cross", "Cunningham", "Curtis", "Daniels", "Davidson", "Davis", "Dawson", "Dean", "Dixon",
    "Douglas", "Duncan", "Dunn", "Edwards", "Elliott", "Ellis", "Evans", "Ferguson", "Fisher", "Fleming",
    "Fletcher", "Ford", "Foster", "Fowler", "Fox", "Franklin", "Freeman", "Gardner", "Garrett", "Gibson",
    "Gilbert", "Gordon", "Graham", "Grant", "Gray", "Green", "Greene", "Griffin", "Hall", "Hamilton",
    "Hammond", "Hanson", "Harper", "Harris", "Harrison", "Hart", "Harvey", "Hawkins", "Hayes", "Henderson",
    "Henry", "Hicks", "Hill", "Hoffman", "Holland", "Holmes", "Holt", "Hopkins", "Howard", "Howell",
    "Hudson", "Hughes", "Hunt", "Hunter", "Ingram", "Irving", "Irwin", "Ivory", "Jackson", "Jacobs", "James", "Jenkins", "Jensen", "Johnson",
    "Johnston", "Jones", "Jordan", "Keller", "Kelley", "Kelly", "Kennedy", "King", "Knight", "Lambert",
    "Lane", "Larson", "Lawrence", "Lawson", "Lee", "Lewis", "Little", "Lloyd", "Long", "Lucas",
    "Lynch", "Marshall", "Martin", "Mason", "Matthews", "May", "McCoy", "McDonald", "Meyer", "Miller",
    "Mills", "Mitchell", "Montgomery", "Moore", "Morgan", "Morris", "Morrison", "Murphy", "Murray", "Myers",
    "Nelson", "Newman", "Newton", "Nichols", "Norman", "Norris", "Oliver", "Olson", "Osborne", "Owen",
    "Palmer", "Parker", "Patterson", "Payne", "Pearson", "Perkins", "Perry", "Peters", "Peterson", "Phillips",
    "Pierce", "Porter", "Powell", "Price", "Quinn", "Ray", "Reed", "Reid", "Reynolds", "Rhodes",
    "Rice", "Richards", "Richardson", "Riley", "Roberts", "Robertson", "Robinson", "Rogers", "Rose", "Ross",
    "Russell", "Ryan", "Sanders", "Schmidt", "Scott", "Sharp", "Shaw", "Shelton", "Sherman", "Simmons",
    "Simpson", "Sims", "Smith", "Snyder", "Spencer", "Stanley", "Stephens", "Stevens", "Stewart", "Stone",
    "Sullivan", "Sutton", "Taylor", "Thomas", "Thompson", "Thornton", "Todd", "Tucker", "Turner", "Vaughan",
    "Wade", "Wagner", "Walker", "Wallace", "Walsh", "Walters", "Ward", "Warner", "Warren", "Washington",
    "Waters", "Watkins", "Watson", "Watts", "Weaver", "Webb", "Weber", "Webster", "Welch", "Wells",
    "West", "Wheeler", "White", "Wilkins", "Wilkinson", "Williams", "Williamson", "Willis", "Wilson", "Winters",
    "Wood", "Woods", "Wright", "Wyatt", "York", "Young", "Zeller", "Zimmerman",
]


def _sanitize_gws_local(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9._-]+", "", str(raw or "").strip().lower())
    cleaned = re.sub(r"\.{2,}", ".", cleaned).strip("._-")
    return cleaned or "user"


def _format_gws_email_local(first_name: str, last_name: str, email_format: str = "first.last") -> str:
    fn = re.sub(r"[^a-z0-9]", "", str(first_name or "").strip().lower()) or "user"
    ln = re.sub(r"[^a-z0-9]", "", str(last_name or "").strip().lower()) or "team"
    fi = fn[:1]
    li = ln[:1]
    fmt = (email_format or "first.last").strip().lower()
    mapping = {
        "first.last": f"{fn}.{ln}",
        "first": fn,
        "f.last": f"{fi}.{ln}",
        "flast": f"{fi}{ln}",
        "firstlast": f"{fn}{ln}",
        "first_last": f"{fn}_{ln}",
        "first-last": f"{fn}-{ln}",
        "first.l": f"{fn}.{li}",
        "last.first": f"{ln}.{fn}",
        "last": ln,
    }
    return _sanitize_gws_local(mapping.get(fmt, f"{fn}.{ln}"))


def _pick_english_name_pool(name_style: str) -> tuple[list[str], list[str], bool]:
    style = (name_style or "balanced_modern").strip().lower()
    if style == "gender_female":
        return _GWS_FEMALE_FIRST_NAMES, _GWS_LAST_NAMES, False
    if style == "gender_male":
        return _GWS_MALE_FIRST_NAMES, _GWS_LAST_NAMES, False
    if style == "classic_executive":
        return _GWS_EXEC_FIRST_NAMES, _GWS_LAST_NAMES, False
    if style == "tech_startup":
        return _GWS_TECH_FIRST_NAMES, _GWS_LAST_NAMES, False
    if style == "alliterative":
        last_initials = {ln[:1].lower() for ln in _GWS_LAST_NAMES}
        mixed = sorted({fn for fn in (_GWS_FEMALE_FIRST_NAMES + _GWS_MALE_FIRST_NAMES) if fn[:1].lower() in last_initials})
        return mixed, _GWS_LAST_NAMES, True
    mixed = sorted(set(_GWS_FEMALE_FIRST_NAMES + _GWS_MALE_FIRST_NAMES + _GWS_TECH_FIRST_NAMES))
    return mixed, _GWS_LAST_NAMES, False


def _generate_unique_gws_users_for_domain(
    dom: str,
    count: int,
    name_style: str,
    email_format: str,
    used_emails: set[str],
    used_locals_domain: set[str],
    used_locals_global: set[str] | None = None,
    prefer_global_unique: bool = True,
    default_password: str = "",
    auto_gen_password: bool = True,
    force_admin_first: bool = False,
) -> tuple[list[dict], int]:
    import secrets as _secrets

    if count <= 0:
        return [], 0
    firsts, lasts, alliterative = _pick_english_name_pool(name_style)
    rng = _secrets.SystemRandom()
    out: list[dict] = []
    collisions_prevented = 0

    for idx in range(count):
        chosen_fn = ""
        chosen_ln = ""
        chosen_local = ""
        for attempt in range(80):
            fn = rng.choice(firsts)
            if alliterative:
                matching_lasts = [ln for ln in lasts if ln[:1].lower() == fn[:1].lower()]
                ln = rng.choice(matching_lasts or lasts)
            else:
                ln = rng.choice(lasts)
            cand_local = _format_gws_email_local(fn, ln, email_format)
            cand_email = f"{cand_local}@{dom}"
            global_clash = bool(prefer_global_unique and used_locals_global is not None and cand_local in used_locals_global and attempt < 40)
            if cand_local not in used_locals_domain and cand_email not in used_emails and not global_clash:
                chosen_fn, chosen_ln, chosen_local = fn, ln, cand_local
                break
            collisions_prevented += 1
        if not chosen_local:
            fn = rng.choice(firsts)
            if alliterative:
                matching_lasts = [ln for ln in lasts if ln[:1].lower() == fn[:1].lower()]
                ln = rng.choice(matching_lasts or lasts)
            else:
                ln = rng.choice(lasts)
            base_local = _format_gws_email_local(fn, ln, email_format)
            suffix = 2
            while f"{base_local}{suffix}" in used_locals_domain or f"{base_local}{suffix}@{dom}" in used_emails:
                suffix += 1
                collisions_prevented += 1
            chosen_fn, chosen_ln, chosen_local = fn, ln, f"{base_local}{suffix}"

        email_val = f"{chosen_local}@{dom}"
        used_locals_domain.add(chosen_local)
        used_emails.add(email_val)
        if used_locals_global is not None:
            used_locals_global.add(chosen_local)

        pw = default_password or (_gws_generate_password() if auto_gen_password else "")
        out.append({
            "email": email_val,
            "first_name": chosen_fn,
            "last_name": chosen_ln,
            "password": pw,
            "recovery_email": "",
            "org_unit": "/",
            "aliases": [],
            "is_admin": bool(force_admin_first and idx == 0),
            "source": "generated",
        })
    return out, collisions_prevented


@app.get("/api/gws/health")
async def gws_health_check():
    return {"ok": True, "build": "gws-v3", "json_native": True}


@app.post("/api/gws/check-token")
async def gws_check_token(request: Request):
    try:
        try:
            data = await request.json()
        except Exception as exc:
            return JSONResponse({"ok": False, "server_build": "gws-v3", "error": f"Invalid JSON payload: {exc}"}, status_code=400)
        if not isinstance(data, dict):
            return JSONResponse({"ok": False, "server_build": "gws-v3", "error": "Invalid JSON object."}, status_code=400)
        tok, tok_err = _gws_resolve_access_token(
            access_token=data.get("token") or "",
            refresh_token=data.get("refresh_token") or "",
            client_id=data.get("client_id") or "",
            client_secret=data.get("client_secret") or "",
        )
        if not tok:
            return {"ok": False, "server_build": "gws-v3", "error": tok_err or "Empty OAuth token."}
        r = SHARED_HTTP.get(
            "https://oauth2.googleapis.com/tokeninfo",
            params={"access_token": tok},
            timeout=TIMEOUT,
        )
        info = r.json() if r.text else {}
        if not isinstance(info, dict):
            info = {}
        if r.status_code != 200:
            return {"ok": False, "server_build": "gws-v3", "error": info.get("error_description") or info.get("error") or "Token expired or invalid"}
        expires_in = int(info.get("expires_in", 0))
        raw_cust_id = str(data.get("customer_id") or "my_customer").strip() or "my_customer"
        customer_id = "my_customer" if raw_cust_id.isdigit() else raw_cust_id
        customer_domain = ""
        detected_customer_id = ""
        try:
            cust_r = SHARED_HTTP.get(
                f"https://admin.googleapis.com/admin/directory/v1/customers/{urllib.parse.quote(customer_id)}",
                headers={"Authorization": f"Bearer {tok}"},
                timeout=8,
            )
            if cust_r.status_code != 200 and customer_id != "my_customer":
                cust_r = SHARED_HTTP.get(
                    "https://admin.googleapis.com/admin/directory/v1/customers/my_customer",
                    headers={"Authorization": f"Bearer {tok}"},
                    timeout=8,
                )
            if cust_r.status_code == 200:
                cj = cust_r.json() or {}
                if isinstance(cj, dict):
                    customer_domain = cj.get("customerDomain") or ""
                    detected_customer_id = cj.get("id") or ""
        except Exception:
            pass
        return {
            "ok": expires_in > 0,
            "server_build": "gws-v3",
            "expires_in": expires_in,
            "email": info.get("email", ""),
            "scope": info.get("scope", ""),
            "customer_domain": customer_domain,
            "detected_customer_id": detected_customer_id,
            "replaced_numeric_id": raw_cust_id.isdigit(),
            "refreshed_token": tok if tok != str(data.get("token") or "").strip() else "",
        }
    except Exception as exc:
        return JSONResponse({"ok": False, "server_build": "gws-v3", "error": f"{type(exc).__name__}: {str(exc)[:180]}"}, status_code=200)


def _parse_gws_dkim_inputs(dkim_text: str, default_selector: str = "google") -> tuple[str, dict[str, tuple[str, str]]]:
    sel_clean = re.sub(r"[^a-z0-9._-]+", "", str(default_selector or "google").strip().lower()).strip(".") or "google"
    sel_clean = sel_clean.removesuffix("._domainkey") or "google"
    shared_val = ""
    per_domain: dict[str, tuple[str, str]] = {}

    def _norm_dkim_val(raw_v: str) -> str:
        val = str(raw_v or "").strip().strip('"').strip("'")
        if not val:
            return ""
        if "p=" not in val.lower() and re.match(r"^[A-Za-z0-9+/=]{64,}$", val):
            return f"v=DKIM1; k=rsa; p={val}"
        return val

    for raw_ln in str(dkim_text or "").splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        # Detect per-domain mapping: domain,txt_val OR domain,selector,txt_val OR domain|txt_val
        dom_match = re.match(r"^([a-z0-9.-]+\.[a-z]{2,})\s*[,|:\t]\s*(.+)$", ln, re.I)
        if dom_match:
            dom_k = dom_match.group(1).strip().lower().rstrip(".")
            rest = dom_match.group(2).strip()
            row_sel = sel_clean
            txt_part = rest
            sub_match = re.match(r"^([a-z0-9._-]+)\s*[,|:\t]\s*(.+)$", rest, re.I)
            if sub_match and "v=dkim" in sub_match.group(2).lower():
                cand_sel = re.sub(r"[^a-z0-9._-]+", "", sub_match.group(1).strip().lower()).removesuffix("._domainkey")
                if cand_sel:
                    row_sel = cand_sel
                txt_part = sub_match.group(2).strip()
            norm_v = _norm_dkim_val(txt_part)
            if norm_v:
                per_domain[dom_k] = (row_sel, norm_v)
        elif not shared_val:
            norm_v = _norm_dkim_val(ln)
            if norm_v:
                shared_val = norm_v

    return shared_val, per_domain


@app.post("/api/bulk-gws")
async def bulk_gws_handler(request: Request):
    try:
        data = await request.json()
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Invalid JSON payload: {exc}"}, status_code=400)

    mode = (data.get("gws_mode") or "add_verify_and_users").strip().lower()
    raw_customer_id = (data.get("customer_id") or "my_customer").strip() or "my_customer"
    customer_id = "my_customer" if raw_customer_id.isdigit() else raw_customer_id
    dry_run = str(data.get("dry_run", "false")).lower() == "true"

    user, _ = check_tab_permission(request, required_tab="gws", require_write=(not dry_run and mode != "check_status"))

    user_templates = data.get("user_templates") if isinstance(data.get("user_templates"), list) else []
    custom_users_text = str(data.get("custom_users_text") or "").strip()
    preview_users = data.get("preview_users") if isinstance(data.get("preview_users"), list) else []
    name_style = str(data.get("name_style") or "balanced_modern").strip().lower()
    email_format = str(data.get("email_format") or "first.last").strip().lower()
    try:
        default_users_per_domain = max(0, min(500, int(data.get("default_users_per_domain") or 0)))
    except Exception:
        default_users_per_domain = 0
    raw_per_domain_counts = data.get("per_domain_counts") if isinstance(data.get("per_domain_counts"), dict) else {}
    per_domain_counts: dict[str, int] = {}
    for k, v in raw_per_domain_counts.items():
        dk = str(k or "").strip().lower().rstrip(".")
        if dk:
            try:
                per_domain_counts[dk] = max(0, min(500, int(v)))
            except Exception:
                pass
    prefer_global_unique = str(data.get("prefer_global_unique", "true")).lower() == "true"
    avoid_existing_users = str(data.get("avoid_existing_users", "true")).lower() == "true"
    force_admin_first = str(data.get("force_admin_first", "false")).lower() == "true"
    default_password = str(data.get("default_password") or "").strip()
    auto_gen_password = str(data.get("auto_generate_password", "true")).lower() == "true"
    change_pwd_next = str(data.get("change_password_next_login", "false")).lower() == "true"
    verify_dns_cf = str(data.get("verify_dns_cf", "true")).lower() == "true"
    setup_mx_cf = str(data.get("setup_mx_cf", "true")).lower() == "true"
    setup_spf_cf = str(data.get("setup_spf_cf", "true")).lower() == "true"
    setup_dmarc_cf = str(data.get("setup_dmarc_cf", "false")).lower() == "true"
    setup_dkim_cf = str(data.get("setup_dkim_cf", "false")).lower() == "true"
    dkim_selector = str(data.get("dkim_selector") or "google").strip() or "google"
    dkim_shared_val, dkim_per_domain = _parse_gws_dkim_inputs(str(data.get("dkim_records_text") or ""), dkim_selector)
    dkim_default_sel = re.sub(r"[^a-z0-9._-]+", "", dkim_selector.lower()).removesuffix("._domainkey") or "google"

    raw_domains = str(data.get("domains_text") or "")
    domains: list[str] = []
    seen_dom = set()
    for line in raw_domains.splitlines():
        raw_entry = line.strip()
        if not raw_entry or raw_entry.startswith("#"):
            continue
        inline_count = None
        dom_candidate = raw_entry
        m_inline = re.match(r"^(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})(?:[:, \t]+(\d+))?$", raw_entry, re.I)
        if m_inline:
            dom_candidate = m_inline.group(1)
            if m_inline.group(2) is not None:
                inline_count = max(0, min(500, int(m_inline.group(2))))
        d = (
            dom_candidate.strip()
            .lower()
            .removeprefix("https://")
            .removeprefix("http://")
            .split("/")[0]
            .split(":")[0]
            .rstrip(".")
        )
        if d and "." in d and d not in seen_dom:
            seen_dom.add(d)
            domains.append(d)
            if inline_count is not None and d not in per_domain_counts:
                per_domain_counts[d] = inline_count

    cf_tokens = [str(t).strip() for t in (data.get("cf_tokens") or []) if str(t).strip()]
    gws_token = ""
    if not dry_run:
        gws_token, tok_err = _gws_resolve_access_token(
            access_token=str(data.get("gws_token") or ""),
            refresh_token=str(data.get("gws_refresh_token") or ""),
            client_id=str(data.get("gws_client_id") or ""),
            client_secret=str(data.get("gws_client_secret") or ""),
        )
        if not gws_token:
            return JSONResponse({"ok": False, "error": tok_err or "Missing Google Workspace OAuth2 token."}, status_code=400)

    # Parse exact custom CSV users grouped by domain (if provided)
    custom_by_domain: dict[str, list[dict]] = {}
    if custom_users_text:
        for ln in custom_users_text.splitlines():
            line = ln.strip()
            if not line or line.lower().startswith("email,") or line.startswith("#"):
                continue
            parts = [p.strip() for p in next(csv.reader([line]))]
            email_val = (parts[0] if len(parts) > 0 else "").lower()
            if "@" not in email_val or "." not in email_val.split("@", 1)[1]:
                continue
            dom_part = email_val.split("@", 1)[1]
            local_part = email_val.split("@", 1)[0]
            fn = parts[1] if len(parts) > 1 and parts[1] else local_part.split(".")[0].capitalize()
            l_name = parts[2] if len(parts) > 2 and parts[2] else (local_part.split(".")[1].capitalize() if "." in local_part else "Team")
            pw = parts[3] if len(parts) > 3 else ""
            rec_em = parts[4] if len(parts) > 4 else ""
            ou_path = parts[5] if len(parts) > 5 and parts[5] else "/"
            aliases_raw = parts[6] if len(parts) > 6 else ""
            is_adm = (parts[7].lower() in ("true", "1", "yes", "admin")) if len(parts) > 7 else False
            custom_by_domain.setdefault(dom_part, []).append({
                "email": email_val,
                "first_name": fn,
                "last_name": l_name,
                "password": pw,
                "recovery_email": rec_em,
                "org_unit": ou_path if ou_path.startswith("/") else f"/{ou_path}",
                "aliases": [a.strip() for a in aliases_raw.replace(";", ",").split(",") if a.strip()],
                "is_admin": is_adm,
            })
            if dom_part not in seen_dom and mode == "create_users_only":
                seen_dom.add(dom_part)
                domains.append(dom_part)

    preview_by_domain: dict[str, list[dict]] = {}
    for prow in preview_users:
        if not isinstance(prow, dict):
            continue
        email_val = str(prow.get("email") or "").strip().lower()
        if "@" not in email_val or "." not in email_val.split("@", 1)[1]:
            continue
        dom_part = email_val.split("@", 1)[1]
        preview_by_domain.setdefault(dom_part, []).append({
            "email": email_val,
            "first_name": str(prow.get("first_name") or "").strip() or "User",
            "last_name": str(prow.get("last_name") or "").strip() or "Team",
            "password": str(prow.get("password") or "").strip(),
            "recovery_email": str(prow.get("recovery_email") or "").strip(),
            "org_unit": str(prow.get("org_unit") or "/").strip() or "/",
            "aliases": prow.get("aliases") if isinstance(prow.get("aliases"), list) else [a.strip() for a in str(prow.get("aliases") or "").replace(";", ",").split(",") if a.strip()],
            "is_admin": bool(prow.get("is_admin")),
            "source": str(prow.get("source") or "generated"),
        })
        if dom_part not in seen_dom and mode == "create_users_only":
            seen_dom.add(dom_part)
            domains.append(dom_part)

    if not domains:
        return JSONResponse({"ok": False, "error": "Enter at least one valid domain."}, status_code=400)

    log_activity(user, "bulk_gws_run", "domains", str(len(domains)), f"mode={mode}, dry_run={dry_run}")

    cf_sessions_and_caches = [(create_session(tok), {}) for tok in cf_tokens]
    cf_lock = threading.Lock()
    global_local_lock = threading.Lock()
    used_locals_global: set[str] = set()
    dup_stats_lock = threading.Lock()
    user_create_lock = threading.Lock()
    user_halt_reason = {"msg": ""}
    total_duplicates_prevented = 0

    def _find_cf_zone(root_dom: str):
        with cf_lock:
            for sess, cache_map in cf_sessions_and_caches:
                zid, acc = get_zone_cached(sess, root_dom, cache_map)
                if zid:
                    return sess, zid, acc
        return None, None, "-"

    def _build_users_for_domain(dom: str, live_existing_emails: set[str] | None = None) -> tuple[list[dict], int]:
        brand_word = _humanize_brand(dom)
        specs: list[dict] = []
        seen_emails: set[str] = set()
        seen_locals: set[str] = set()
        dup_prevented = 0

        if live_existing_emails:
            for ex_em in live_existing_emails:
                em_low = str(ex_em or "").strip().lower()
                if "@" in em_low and em_low.endswith(f"@{dom}"):
                    seen_locals.add(em_low.split("@", 1)[0])

        # Priority 1: Exact Preview rows (already reviewed/edited in UI)
        if preview_by_domain.get(dom):
            for row in preview_by_domain[dom]:
                em = row["email"]
                local_p = _sanitize_gws_local(em.split("@", 1)[0])
                clean_em = f"{local_p}@{dom}"
                # Check duplicates inside preview + optional live collision for auto-generated rows
                if clean_em in seen_emails or local_p in seen_locals or (live_existing_emails and clean_em in live_existing_emails and row.get("source") == "generated"):
                    dup_prevented += 1
                    base_lp = local_p
                    suf = 2
                    while f"{base_lp}{suf}" in seen_locals or f"{base_lp}{suf}@{dom}" in seen_emails or (live_existing_emails and f"{base_lp}{suf}@{dom}" in live_existing_emails):
                        suf += 1
                    local_p = f"{base_lp}{suf}"
                    clean_em = f"{local_p}@{dom}"
                seen_emails.add(clean_em)
                seen_locals.add(local_p)
                with global_local_lock:
                    used_locals_global.add(local_p)
                pw = row["password"] or default_password or (_gws_generate_password() if auto_gen_password else "")
                rec_em = (row["recovery_email"] or "").replace("{domain}", dom)
                ou_p = row["org_unit"] if str(row["org_unit"]).startswith("/") else f"/{row['org_unit']}"
                aliases = [
                    (a.strip().lower() if "@" in a else f"{a.strip().lower()}@{dom}")
                    for a in (row.get("aliases") or [])
                    if str(a).strip()
                ]
                specs.append({
                    **row,
                    "email": clean_em,
                    "password": pw,
                    "recovery_email": rec_em,
                    "org_unit": ou_p,
                    "aliases": aliases,
                })
            return specs, dup_prevented

        # Priority 2: Option B CSV explicit rows
        for row in custom_by_domain.get(dom, []):
            em = row["email"]
            lp = em.split("@", 1)[0]
            if em in seen_emails or lp in seen_locals:
                dup_prevented += 1
                continue
            pw = row["password"] or default_password or (_gws_generate_password() if auto_gen_password else "")
            rec_em = (row["recovery_email"] or "").replace("{domain}", dom)
            seen_emails.add(em)
            seen_locals.add(lp)
            with global_local_lock:
                used_locals_global.add(lp)
            specs.append({**row, "password": pw, "recovery_email": rec_em, "source": "csv"})

        # Priority 3: Option A prefix templates
        for tpl in user_templates:
            if not isinstance(tpl, dict):
                continue
            raw_prefix = _sanitize_gws_local(str(tpl.get("prefix") or "").strip().lower().split("@")[0])
            if not raw_prefix:
                continue
            email_val = f"{raw_prefix}@{dom}"
            if email_val in seen_emails or raw_prefix in seen_locals:
                dup_prevented += 1
                continue
            seen_emails.add(email_val)
            seen_locals.add(raw_prefix)
            with global_local_lock:
                used_locals_global.add(raw_prefix)
            fn = str(tpl.get("first_name") or "").strip().replace("{domain}", dom).replace("{brand}", brand_word)
            ln = str(tpl.get("last_name") or "").strip().replace("{domain}", dom).replace("{brand}", brand_word)
            if not fn:
                fn = raw_prefix.split(".")[0].capitalize()
            if not ln:
                ln = brand_word.split()[0] if brand_word else "Team"
            pw = str(tpl.get("password") or "").strip() or default_password or (_gws_generate_password() if auto_gen_password else "")
            rec_em = str(tpl.get("recovery_email") or "").strip().replace("{domain}", dom)
            ou_path = str(tpl.get("org_unit") or "/").strip() or "/"
            if not ou_path.startswith("/"):
                ou_path = f"/{ou_path}"
            aliases_raw = str(tpl.get("aliases") or "").strip()
            aliases = [
                (a.strip().lower() if "@" in a else f"{a.strip().lower()}@{dom}")
                for a in aliases_raw.replace(";", ",").split(",")
                if a.strip()
            ]
            is_adm = bool(tpl.get("is_admin"))
            specs.append({
                "email": email_val,
                "first_name": fn,
                "last_name": ln,
                "password": pw,
                "recovery_email": rec_em,
                "org_unit": ou_path,
                "aliases": aliases,
                "is_admin": is_adm,
                "source": "template",
            })

        # Priority 4: Auto-generate N unique English users for this domain
        target_count = per_domain_counts.get(dom, default_users_per_domain)
        if target_count > 0:
            with global_local_lock:
                gen_rows, gen_dups = _generate_unique_gws_users_for_domain(
                    dom=dom,
                    count=target_count,
                    name_style=name_style,
                    email_format=email_format,
                    used_emails=seen_emails,
                    used_locals_domain=seen_locals,
                    used_locals_global=used_locals_global,
                    prefer_global_unique=prefer_global_unique,
                    default_password=default_password,
                    auto_gen_password=auto_gen_password,
                    force_admin_first=force_admin_first,
                )
            dup_prevented += gen_dups
            specs.extend(gen_rows)

        return specs, dup_prevented

    def _process_gws_domain(dom: str) -> dict:
        nonlocal total_duplicates_prevented
        root, _ = extract_root_and_sub(dom)

        if dry_run:
            dom_users, dup_cnt = _build_users_for_domain(dom)
            with dup_stats_lock:
                total_duplicates_prevented += dup_cnt
            dns_plan = []
            if verify_dns_cf and mode in ("add_verify_and_users", "add_domains_only", "verify_domains_only"):
                dns_plan.append("TXT (Google Site Verification)")
            if setup_mx_cf and mode in ("add_verify_and_users", "add_domains_only", "verify_domains_only"):
                dns_plan.append("5 MX (Google Workspace)")
            if setup_spf_cf and mode in ("add_verify_and_users", "add_domains_only", "verify_domains_only"):
                dns_plan.append("SPF Smart Merge")
            if setup_dmarc_cf and mode in ("add_verify_and_users", "add_domains_only", "verify_domains_only"):
                dns_plan.append("TXT (_dmarc)")
            if setup_dkim_cf and mode in ("add_verify_and_users", "add_domains_only", "verify_domains_only"):
                d_sel, d_val = dkim_per_domain.get(dom, (dkim_default_sel, dkim_shared_val))
                dns_plan.append(f"TXT ({d_sel}._domainkey DKIM)" if d_val else f"DKIM Missing Key ({d_sel}._domainkey)")
            user_preview = [
                {
                    "email": u["email"],
                    "password": u["password"] or "(missing password!)",
                    "name": f"{u['first_name']} {u['last_name']}",
                    "first_name": u["first_name"],
                    "last_name": u["last_name"],
                    "org_unit": u["org_unit"],
                    "aliases": u["aliases"],
                    "role": "Admin" if u.get("is_admin") else "User",
                    "ok": True,
                    "state": "dry_run",
                    "status": "DRY-RUN Ready",
                }
                for u in dom_users
            ]
            cf_sess, zid, cf_acc = _find_cf_zone(root) if cf_tokens else (None, None, "No CF Tokens")
            return {
                "domain": dom,
                "ok": True,
                "account": cf_acc if zid else customer_id,
                "gws_domain_status": f"[DRY-RUN] {mode}",
                "verification_status": "[DRY-RUN] " + ("Verify TXT" if verify_dns_cf else "Skipped"),
                "dns_status": "[DRY-RUN] " + (", ".join(dns_plan) if dns_plan else "None"),
                "users_status": f"[DRY-RUN] {len(dom_users)} unique user(s)",
                "users_created_count": 0,
                "users_exists_count": 0,
                "users_failed_count": 0,
                "duplicates_prevented": dup_cnt,
                "created_users": user_preview,
                "detail": f"GWS: [DRY-RUN] {mode} | DNS: {', '.join(dns_plan) or 'None'} | Users: {len(dom_users)}",
            }

        headers = {"Authorization": f"Bearer {gws_token}", "Content-Type": "application/json"}
        gws_sess = build_resilient_session(headers)

        domain_status = "Skipped"
        ver_status = "Skipped"
        dns_status = "Skipped"
        users_status = "Skipped"
        created_users_out: list[dict] = []
        cf_acc_label = customer_id

        # Status audit mode
        if mode == "check_status":
            try:
                dr = gws_sess.get(
                    f"https://admin.googleapis.com/admin/directory/v1/customer/{urllib.parse.quote(customer_id)}/domains/{urllib.parse.quote(dom)}",
                    timeout=TIMEOUT,
                )
                djson = _gws_safe_json(dr)
                if dr.status_code == 200:
                    is_ver = bool(djson.get("verified"))
                    is_prim = bool(djson.get("isPrimary"))
                    domain_status = "Primary Domain" if is_prim else "Secondary Domain"
                    ver_status = "Verified" if is_ver else "Unverified"
                else:
                    msg = (djson.get("error") or {}).get("message") or f"HTTP {dr.status_code}"
                    domain_status = f"Not Found ({msg[:60]})"
                    ver_status = "Unknown"

                ur = gws_sess.get(
                    "https://admin.googleapis.com/admin/directory/v1/users",
                    params={"customer": customer_id, "domain": dom, "maxResults": 100},
                    timeout=TIMEOUT,
                )
                ujson = _gws_safe_json(ur)
                if ur.status_code == 200:
                    ulist = ujson.get("users") or []
                    users_status = f"{len(ulist)} user(s) found"
                    for uitem in ulist[:50]:
                        created_users_out.append({
                            "email": uitem.get("primaryEmail") or "",
                            "password": "(existing)",
                            "name": (uitem.get("name") or {}).get("fullName") or "",
                            "org_unit": uitem.get("orgUnitPath") or "/",
                            "aliases": uitem.get("aliases") or [],
                            "status": "Suspended" if uitem.get("suspended") else "Active",
                        })
                else:
                    users_status = f"Lookup HTTP {ur.status_code}"
                ok_flag = dr.status_code == 200
                return {
                    "domain": dom,
                    "ok": ok_flag,
                    "account": customer_id,
                    "gws_domain_status": domain_status,
                    "verification_status": ver_status,
                    "dns_status": dns_status,
                    "users_status": users_status,
                    "created_users": created_users_out,
                    "detail": f"Domain: {domain_status} | Verified: {ver_status} | Users: {users_status}",
                }
            except Exception as exc:
                return {
                    "domain": dom,
                    "ok": False,
                    "account": customer_id,
                    "gws_domain_status": f"Error ({str(exc)[:60]})",
                    "verification_status": "Failed",
                    "dns_status": "-",
                    "users_status": "-",
                    "created_users": [],
                    "detail": str(exc)[:140],
                }

        # Step 1: Add domain to Google Workspace
        overall_ok = True
        if mode in ("add_verify_and_users", "add_domains_only"):
            try:
                add_r = gws_sess.post(
                    f"https://admin.googleapis.com/admin/directory/v1/customer/{urllib.parse.quote(customer_id)}/domains",
                    json={"domainName": dom},
                    timeout=TIMEOUT,
                )
                add_j = _gws_safe_json(add_r)
                if add_r.status_code in (200, 201):
                    domain_status = "Added to GWS"
                    if add_j.get("verified"):
                        ver_status = "Already Verified"
                elif add_r.status_code == 409 or "already exists" in json.dumps(add_j).lower():
                    domain_status = "Already in GWS"
                else:
                    err_m = (add_j.get("error") or {}).get("message") or f"HTTP {add_r.status_code}"
                    domain_status = f"Add Failed ({err_m[:80]})"
                    overall_ok = False
            except Exception as exc:
                domain_status = f"Add Failed ({str(exc)[:80]})"
                overall_ok = False
        else:
            domain_status = "Existing (Skipped Add)"

        # Step 2: Cloudflare DNS + Site Verification TXT + MX/SPF/DMARC/DKIM
        cf_sess, zone_id, found_cf_acc = _find_cf_zone(root) if (cf_tokens and (verify_dns_cf or setup_mx_cf or setup_spf_cf or setup_dmarc_cf or setup_dkim_cf)) else (None, None, "-")
        if found_cf_acc and found_cf_acc != "-":
            cf_acc_label = found_cf_acc

        dns_notes = []
        if mode in ("add_verify_and_users", "add_domains_only", "verify_domains_only"):
            if verify_dns_cf and ver_status != "Already Verified":
                try:
                    # First check if already verified in GWS
                    chk_r = gws_sess.get(
                        f"https://admin.googleapis.com/admin/directory/v1/customer/{urllib.parse.quote(customer_id)}/domains/{urllib.parse.quote(dom)}",
                        timeout=TIMEOUT,
                    )
                    chk_j = _gws_safe_json(chk_r)
                    if chk_r.status_code == 200 and chk_j.get("verified"):
                        ver_status = "Already Verified"
                    else:
                        tok_r = gws_sess.post(
                            "https://www.googleapis.com/siteVerification/v1/token",
                            json={"verificationMethod": "DNS_TXT", "site": {"type": "INET_DOMAIN", "identifier": dom}},
                            timeout=TIMEOUT,
                        )
                        tok_j = _gws_safe_json(tok_r)
                        sv_txt = tok_j.get("token") or ""
                        if not sv_txt:
                            sv_err = (tok_j.get("error") or {}).get("message") or f"SiteVer Token HTTP {tok_r.status_code}"
                            ver_status = f"Token Failed ({sv_err[:70]})"
                            overall_ok = False
                        elif not zone_id or cf_sess is None:
                            ver_status = f"No CF Zone for TXT ({sv_txt[:28]}...)"
                            overall_ok = False
                        else:
                            d_ok, d_msg = manage_dns_record(cf_sess, zone_id, root, "add_if_missing", "TXT", "@", sv_txt, proxied=False)
                            if not d_ok:
                                ver_status = f"CF TXT Failed ({d_msg[:60]})"
                                overall_ok = False
                            else:
                                dns_notes.append("TXT Verification Added")
                                verified_ok = False
                                last_v_err = ""
                                for wait_sec in (4.0, 5.0, 6.0, 8.0):
                                    time.sleep(wait_sec)
                                    vr = gws_sess.post(
                                        "https://www.googleapis.com/siteVerification/v1/webResource",
                                        params={"verificationMethod": "DNS_TXT"},
                                        json={"site": {"type": "INET_DOMAIN", "identifier": dom}},
                                        timeout=TIMEOUT,
                                    )
                                    vj = _gws_safe_json(vr)
                                    if vr.status_code in (200, 201):
                                        verified_ok = True
                                        break
                                    last_v_err = (vj.get("error") or {}).get("message") or f"Verify HTTP {vr.status_code}"
                                    low_ve = last_v_err.lower()
                                    if not any(k in low_ve for k in ("could not be found", "verification token", "try again", "timed out")):
                                        break
                                if verified_ok:
                                    ver_status = "Verified via DNS TXT"
                                else:
                                    ver_status = f"TXT Added — Pending ({last_v_err[:60]})"
                                    overall_ok = False
                except Exception as exc:
                    ver_status = f"Verify Error ({str(exc)[:70]})"
                    overall_ok = False

            if zone_id and cf_sess is not None:
                if setup_mx_cf:
                    mx_ok_cnt = 0
                    for mx_prio, mx_host in GOOGLE_WORKSPACE_MX_RECORDS:
                        mok, _ = manage_dns_record(cf_sess, zone_id, root, "add_if_missing", "MX", "@", mx_host, proxied=False, priority=mx_prio)
                        if mok:
                            mx_ok_cnt += 1
                    dns_notes.append(f"MX {mx_ok_cnt}/5")
                if setup_spf_cf:
                    sok, smsg = smart_merge_spf_record(cf_sess, zone_id, root, "@", "v=spf1 include:_spf.google.com ~all", ttl=1)
                    dns_notes.append("SPF Merged" if sok else f"SPF Err ({smsg[:30]})")
                if setup_dmarc_cf:
                    dok, _ = manage_dns_record(cf_sess, zone_id, root, "add_if_missing", "TXT", "_dmarc", f"v=DMARC1; p=none; rua=mailto:dmarc@{root}", proxied=False)
                    dns_notes.append("DMARC Added" if dok else "DMARC Failed")
                if setup_dkim_cf:
                    d_sel, d_val = dkim_per_domain.get(dom) or dkim_per_domain.get(root) or (dkim_default_sel, dkim_shared_val)
                    if not d_val:
                        dns_notes.append(f"DKIM Skipped (Paste key for {d_sel}._domainkey)")
                    else:
                        dk_host = f"{d_sel}._domainkey"
                        dk_sub = dom[:-len(root)].rstrip(".") if dom != root and dom.endswith("." + root) else ""
                        dk_name = f"{dk_host}.{dk_sub}" if dk_sub else dk_host
                        dk_ok, dk_msg = manage_dns_record(cf_sess, zone_id, root, "replace", "TXT", dk_name, d_val, proxied=False)
                        dns_notes.append(f"DKIM Added ({dk_name})" if dk_ok else f"DKIM Failed ({dk_msg[:30]})")
            elif setup_mx_cf or setup_spf_cf or setup_dmarc_cf or setup_dkim_cf:
                dns_notes.append("CF Zone Not Found")
            dns_status = ", ".join(dns_notes) if dns_notes else "No DNS Changes Requested"

        # Step 3: Bulk Create Users (+ Duplicate Check vs Live GWS Directory + Aliases & Admin Role)
        users_created_count = 0
        users_exists_count = 0
        users_failed_count = 0
        dup_cnt = 0
        if mode in ("add_verify_and_users", "create_users_only"):
            live_existing: set[str] = set()
            if avoid_existing_users:
                try:
                    page_tok = ""
                    for _ in range(4):
                        q_params = {"customer": customer_id, "domain": dom, "maxResults": 500}
                        if page_tok:
                            q_params["pageToken"] = page_tok
                        lr = gws_sess.get("https://admin.googleapis.com/admin/directory/v1/users", params=q_params, timeout=TIMEOUT)
                        if lr.status_code != 200:
                            break
                        lj = _gws_safe_json(lr)
                        for ex_u in (lj.get("users") or []):
                            pe = str(ex_u.get("primaryEmail") or "").strip().lower()
                            if pe:
                                live_existing.add(pe)
                            for al in (ex_u.get("aliases") or []):
                                live_existing.add(str(al).strip().lower())
                        page_tok = str(lj.get("nextPageToken") or "").strip()
                        if not page_tok:
                            break
                except Exception:
                    pass

            dom_users, dup_cnt = _build_users_for_domain(dom, live_existing_emails=live_existing)
            with dup_stats_lock:
                total_duplicates_prevented += dup_cnt

            if not dom_users:
                users_status = "No user rows configured"
            else:
                for u in dom_users:
                    pw = u["password"]
                    u_role = "Admin" if u.get("is_admin") else "User"
                    with user_create_lock:
                        halted_msg = user_halt_reason["msg"]
                    if halted_msg:
                        users_failed_count += 1
                        overall_ok = False
                        created_users_out.append({
                            "email": u["email"],
                            "password": pw,
                            "name": f"{u['first_name']} {u['last_name']}",
                            "first_name": u["first_name"],
                            "last_name": u["last_name"],
                            "org_unit": u["org_unit"],
                            "aliases": u["aliases"],
                            "role": u_role,
                            "ok": False,
                            "state": "failed",
                            "error": f"Stopped to protect GWS account: {halted_msg}"[:240],
                            "status": "Stopped: GWS Account Anti-Abuse Lock",
                        })
                        continue
                    if not pw or len(pw) < 8:
                        users_failed_count += 1
                        overall_ok = False
                        created_users_out.append({
                            "email": u["email"],
                            "password": pw,
                            "name": f"{u['first_name']} {u['last_name']}",
                            "first_name": u["first_name"],
                            "last_name": u["last_name"],
                            "org_unit": u["org_unit"],
                            "aliases": u["aliases"],
                            "role": u_role,
                            "ok": False,
                            "state": "failed",
                            "error": "Password must be at least 8 chars",
                            "status": "Failed: Password must be at least 8 chars",
                        })
                        continue
                    user_body: dict = {
                        "primaryEmail": u["email"],
                        "name": {"givenName": u["first_name"], "familyName": u["last_name"]},
                        "password": pw,
                        "orgUnitPath": u["org_unit"] or "/",
                        "changePasswordAtNextLogin": change_pwd_next,
                    }
                    if u.get("recovery_email"):
                        user_body["recoveryEmail"] = u["recovery_email"]
                    try:
                        with user_create_lock:
                            if user_halt_reason["msg"]:
                                cr = None
                                cj = {}
                            else:
                                time.sleep(0.45)
                                cr = gws_sess.post(
                                    "https://admin.googleapis.com/admin/directory/v1/users",
                                    json=user_body,
                                    timeout=TIMEOUT,
                                )
                                cj = _gws_safe_json(cr)
                                if cr.status_code == 400 and domain_status in ("Added to GWS", "Already in GWS") and "domain not found" in json.dumps(cj).lower():
                                    time.sleep(2.5)
                                    cr = gws_sess.post(
                                        "https://admin.googleapis.com/admin/directory/v1/users",
                                        json=user_body,
                                        timeout=TIMEOUT,
                                    )
                                    cj = _gws_safe_json(cr)
                        if cr is None:
                            users_failed_count += 1
                            overall_ok = False
                            created_users_out.append({
                                "email": u["email"],
                                "password": pw,
                                "name": f"{u['first_name']} {u['last_name']}",
                                "first_name": u["first_name"],
                                "last_name": u["last_name"],
                                "org_unit": u["org_unit"],
                                "aliases": u["aliases"],
                                "role": u_role,
                                "ok": False,
                                "state": "failed",
                                "error": f"Stopped to protect GWS account: {user_halt_reason['msg']}"[:240],
                                "status": "Stopped: GWS Account Anti-Abuse Lock",
                            })
                            continue
                        if cr.status_code in (200, 201):
                            u_state = "Created"
                            if u.get("is_admin"):
                                try:
                                    mr = gws_sess.post(
                                        f"https://admin.googleapis.com/admin/directory/v1/users/{urllib.parse.quote(u['email'])}/makeAdmin",
                                        json={"status": True},
                                        timeout=TIMEOUT,
                                    )
                                    if mr.status_code in (200, 204):
                                        u_state += " + Admin"
                                except Exception:
                                    pass
                            created_aliases = []
                            for al in u.get("aliases") or []:
                                try:
                                    ar = gws_sess.post(
                                        f"https://admin.googleapis.com/admin/directory/v1/users/{urllib.parse.quote(u['email'])}/aliases",
                                        json={"alias": al},
                                        timeout=TIMEOUT,
                                    )
                                    if ar.status_code in (200, 201, 409):
                                        created_aliases.append(al)
                                except Exception:
                                    pass
                            users_created_count += 1
                            created_users_out.append({
                                "email": u["email"],
                                "password": pw,
                                "name": f"{u['first_name']} {u['last_name']}",
                                "first_name": u["first_name"],
                                "last_name": u["last_name"],
                                "org_unit": u["org_unit"],
                                "aliases": created_aliases or u["aliases"],
                                "role": u_role,
                                "ok": True,
                                "state": "created",
                                "error": "",
                                "status": u_state,
                            })
                        elif cr.status_code == 409 or "duplicate" in json.dumps(cj).lower() or "already exists" in json.dumps(cj).lower():
                            users_exists_count += 1
                            created_users_out.append({
                                "email": u["email"],
                                "password": "(unchanged - exists)",
                                "name": f"{u['first_name']} {u['last_name']}",
                                "first_name": u["first_name"],
                                "last_name": u["last_name"],
                                "org_unit": u["org_unit"],
                                "aliases": u["aliases"],
                                "role": u_role,
                                "ok": True,
                                "state": "exists",
                                "error": "",
                                "status": "Already Exists",
                            })
                        else:
                            users_failed_count += 1
                            overall_ok = False
                            u_err = (cj.get("error") or {}).get("message") or f"HTTP {cr.status_code}"
                            low_ue = u_err.lower()
                            if "abusive behavior" in low_ue or "user account creation is disallowed" in low_ue or "insufficient licenses" in low_ue:
                                with user_create_lock:
                                    if not user_halt_reason["msg"]:
                                        user_halt_reason["msg"] = u_err[:200]
                            created_users_out.append({
                                "email": u["email"],
                                "password": pw,
                                "name": f"{u['first_name']} {u['last_name']}",
                                "first_name": u["first_name"],
                                "last_name": u["last_name"],
                                "org_unit": u["org_unit"],
                                "aliases": u["aliases"],
                                "role": u_role,
                                "ok": False,
                                "state": "failed",
                                "error": u_err[:240],
                                "status": f"Failed: {u_err[:140]}",
                            })
                    except Exception as exc:
                        users_failed_count += 1
                        overall_ok = False
                        created_users_out.append({
                            "email": u["email"],
                            "password": pw,
                            "name": f"{u['first_name']} {u['last_name']}",
                            "first_name": u["first_name"],
                            "last_name": u["last_name"],
                            "org_unit": u["org_unit"],
                            "aliases": u["aliases"],
                            "role": u_role,
                            "ok": False,
                            "state": "failed",
                            "error": str(exc)[:120],
                            "status": f"Error: {str(exc)[:70]}",
                        })
                ok_total = users_created_count + users_exists_count
                parts_stat = [f"{users_created_count} created"]
                if users_exists_count:
                    parts_stat.append(f"{users_exists_count} existed")
                if users_failed_count:
                    parts_stat.append(f"{users_failed_count} failed")
                users_status = f"{ok_total}/{len(dom_users)} OK (" + ", ".join(parts_stat) + ")"

        return {
            "domain": dom,
            "ok": overall_ok,
            "account": cf_acc_label,
            "gws_domain_status": domain_status,
            "verification_status": ver_status,
            "dns_status": dns_status,
            "users_status": users_status,
            "users_created_count": users_created_count,
            "users_exists_count": users_exists_count,
            "users_failed_count": users_failed_count,
            "duplicates_prevented": dup_cnt,
            "created_users": created_users_out,
            "detail": f"Domain: {domain_status} | Verify: {ver_status} | DNS: {dns_status} | Users: {users_status}",
        }

    try:
        results = await asyncio.gather(*[asyncio.to_thread(_process_gws_domain, d) for d in domains])
        passed_count = sum(1 for r in results if r.get("ok"))
        all_users_flat = [u for r in results for u in (r.get("created_users") or [])]
        u_succeeded = sum(1 for u in all_users_flat if u.get("ok"))
        u_failed = sum(1 for u in all_users_flat if not u.get("ok"))
        return {
            "ok": True,
            "total": len(results),
            "passed": passed_count,
            "failed": len(results) - passed_count,
            "users_total": len(all_users_flat),
            "users_succeeded": u_succeeded,
            "users_failed": u_failed,
            "duplicates_prevented": total_duplicates_prevented,
            "results": results,
        }
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:220]}"}, status_code=500)


@app.post("/api/gws/fetch-users")
async def gws_fetch_users(request: Request):
    user, err = check_tab_permission(request, required_tab="gws", require_write=False)
    if err:
        return JSONResponse({"ok": False, "error": err}, status_code=403)
    try:
        data = await request.json()
        if not isinstance(data, dict):
            return JSONResponse({"ok": False, "error": "Invalid JSON object."}, status_code=400)
        raw_cust_id = str(data.get("customer_id") or "my_customer").strip() or "my_customer"
        customer_id = "my_customer" if raw_cust_id.isdigit() else raw_cust_id
        gws_token, tok_err = _gws_resolve_access_token(
            access_token=str(data.get("gws_token") or data.get("token") or ""),
            refresh_token=str(data.get("gws_refresh_token") or data.get("refresh_token") or ""),
            client_id=str(data.get("gws_client_id") or data.get("client_id") or ""),
            client_secret=str(data.get("gws_client_secret") or data.get("client_secret") or ""),
        )
        if not gws_token:
            return JSONResponse({"ok": False, "error": tok_err or "Missing Google Workspace OAuth2 token."}, status_code=400)

        filter_domains = {
            str(d or "").strip().lower().rstrip(".")
            for d in (data.get("domains") or [])
            if str(d or "").strip() and "." in str(d)
        }

        def _fetch_sync() -> dict:
            headers = {"Authorization": f"Bearer {gws_token}", "Content-Type": "application/json"}
            gws_sess = build_resilient_session(headers)

            # 1. Fetch all domains in GWS account
            account_domains: list[dict] = []
            dr = gws_sess.get(
                f"https://admin.googleapis.com/admin/directory/v1/customer/{urllib.parse.quote(customer_id)}/domains",
                timeout=TIMEOUT,
            )
            dj = _gws_safe_json(dr)
            if dr.status_code == 200:
                for item in (dj.get("domains") or []):
                    dn = str(item.get("domainName") or "").strip().lower()
                    if dn:
                        account_domains.append({
                            "domain": dn,
                            "verified": bool(item.get("verified")),
                            "is_primary": bool(item.get("isPrimary")),
                        })

            # 2. Fetch current users across the account (or scoped by filter_domains)
            users_out: list[dict] = []
            domain_counts: dict[str, int] = {}
            target_dom_list = sorted(filter_domains) if (filter_domains and len(filter_domains) <= 5) else [None]

            for scope_dom in target_dom_list:
                page_tok = ""
                for _ in range(25):
                    q_params = {"customer": customer_id, "maxResults": 500}
                    if scope_dom:
                        q_params["domain"] = scope_dom
                    if page_tok:
                        q_params["pageToken"] = page_tok
                    ur = gws_sess.get(
                        "https://admin.googleapis.com/admin/directory/v1/users",
                        params=q_params,
                        timeout=TIMEOUT,
                    )
                    uj = _gws_safe_json(ur)
                    if ur.status_code != 200:
                        msg = (uj.get("error") or {}).get("message") or f"HTTP {ur.status_code}"
                        return {"ok": False, "error": f"Failed fetching GWS users: {msg}"}
                    for uitem in (uj.get("users") or []):
                        em = str(uitem.get("primaryEmail") or "").strip().lower()
                        if "@" not in em:
                            continue
                        udom = em.split("@", 1)[1]
                        if filter_domains and udom not in filter_domains:
                            continue
                        is_adm = bool(uitem.get("isAdmin") or uitem.get("isDelegatedAdmin"))
                        full_name = str((uitem.get("name") or {}).get("fullName") or "").strip()
                        users_out.append({
                            "email": em,
                            "domain": udom,
                            "name": full_name,
                            "is_admin": is_adm,
                            "role": "Admin" if is_adm else "User",
                            "suspended": bool(uitem.get("suspended")),
                            "status": "Suspended" if uitem.get("suspended") else "Active",
                            "org_unit": uitem.get("orgUnitPath") or "/",
                            "last_login_time": str(uitem.get("lastLoginTime") or "")[:19].replace("T", " "),
                            "creation_time": str(uitem.get("creationTime") or "")[:10],
                        })
                        domain_counts[udom] = domain_counts.get(udom, 0) + 1
                    page_tok = str(uj.get("nextPageToken") or "").strip()
                    if not page_tok:
                        break

            # Include domains with 0 users too so user sees full domain list
            all_dom_names = {d["domain"] for d in account_domains} | set(domain_counts.keys())
            domains_summary = sorted(
                [
                    {
                        "domain": dn,
                        "user_count": domain_counts.get(dn, 0),
                        "verified": next((d["verified"] for d in account_domains if d["domain"] == dn), True),
                        "is_primary": next((d["is_primary"] for d in account_domains if d["domain"] == dn), False),
                    }
                    for dn in all_dom_names
                    if not filter_domains or dn in filter_domains
                ],
                key=lambda x: (-x["user_count"], x["domain"]),
            )
            users_out.sort(key=lambda u: (u["domain"], u["email"]))
            return {
                "ok": True,
                "server_build": "gws-v3",
                "total_users": len(users_out),
                "total_domains": len(domains_summary),
                "domains": domains_summary,
                "users": users_out,
                "refreshed_token": gws_token if gws_token != str(data.get("gws_token") or data.get("token") or "").strip() else "",
            }

        res_payload = await asyncio.to_thread(_fetch_sync)
        return res_payload
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:220]}"}, status_code=200)


@app.post("/api/gws/delete-users")
async def gws_delete_users(request: Request):
    user, err = check_tab_permission(request, required_tab="gws", require_write=True)
    if err:
        return JSONResponse({"ok": False, "error": err}, status_code=403)
    try:
        data = await request.json()
        if not isinstance(data, dict):
            return JSONResponse({"ok": False, "error": "Invalid JSON object."}, status_code=400)
        raw_cust_id = str(data.get("customer_id") or "my_customer").strip() or "my_customer"
        customer_id = "my_customer" if raw_cust_id.isdigit() else raw_cust_id
        gws_token, tok_err = _gws_resolve_access_token(
            access_token=str(data.get("gws_token") or data.get("token") or ""),
            refresh_token=str(data.get("gws_refresh_token") or data.get("refresh_token") or ""),
            client_id=str(data.get("gws_client_id") or data.get("client_id") or ""),
            client_secret=str(data.get("gws_client_secret") or data.get("client_secret") or ""),
        )
        if not gws_token:
            return JSONResponse({"ok": False, "error": tok_err or "Missing Google Workspace OAuth2 token."}, status_code=400)

        emails_raw = data.get("emails") if isinstance(data.get("emails"), list) else []
        target_domains = {
            str(d or "").strip().lower().rstrip(".")
            for d in (data.get("domains") or [])
            if str(d or "").strip() and "." in str(d)
        }
        skip_admins = str(data.get("skip_admins", "true")).lower() == "true"

        clean_emails: list[str] = []
        seen_em: set[str] = set()
        for raw_em in emails_raw:
            em = str(raw_em or "").strip().lower()
            if "@" not in em or em in seen_em:
                continue
            if target_domains and em.split("@", 1)[1] not in target_domains:
                continue
            seen_em.add(em)
            clean_emails.append(em)

        if not clean_emails and not target_domains:
            return JSONResponse({"ok": False, "error": "Select at least one user or domain to delete."}, status_code=400)

        log_activity(user, "gws_delete_users", "users", str(len(clean_emails) or len(target_domains)), f"skip_admins={skip_admins}")

        def _delete_sync() -> dict:
            headers = {"Authorization": f"Bearer {gws_token}", "Content-Type": "application/json"}
            gws_sess = build_resilient_session(headers)

            # Lookup admin emails first so protected admins are never deleted accidentally when skip_admins=True
            admin_emails: set[str] = set()
            if skip_admins:
                try:
                    ar = gws_sess.get(
                        "https://admin.googleapis.com/admin/directory/v1/users",
                        params={"customer": customer_id, "query": "isAdmin=true", "maxResults": 500},
                        timeout=TIMEOUT,
                    )
                    aj = _gws_safe_json(ar)
                    if ar.status_code == 200:
                        for adm in (aj.get("users") or []):
                            ae = str(adm.get("primaryEmail") or "").strip().lower()
                            if ae:
                                admin_emails.add(ae)
                except Exception:
                    pass

            # If caller passed only domains (without explicit email list), fetch users for those domains
            if not clean_emails and target_domains:
                for dom in sorted(target_domains):
                    page_tok = ""
                    for _ in range(15):
                        qp = {"customer": customer_id, "domain": dom, "maxResults": 500}
                        if page_tok:
                            qp["pageToken"] = page_tok
                        lr = gws_sess.get("https://admin.googleapis.com/admin/directory/v1/users", params=qp, timeout=TIMEOUT)
                        lj = _gws_safe_json(lr)
                        if lr.status_code != 200:
                            break
                        for uitem in (lj.get("users") or []):
                            pe = str(uitem.get("primaryEmail") or "").strip().lower()
                            if pe and pe not in seen_em:
                                seen_em.add(pe)
                                clean_emails.append(pe)
                            if bool(uitem.get("isAdmin") or uitem.get("isDelegatedAdmin")) and pe:
                                admin_emails.add(pe)
                        page_tok = str(lj.get("nextPageToken") or "").strip()
                        if not page_tok:
                            break

            if not clean_emails:
                return {"ok": False, "error": "No matching users found to delete."}

            results_out: list[dict] = []
            per_domain_stats: dict[str, dict] = {}
            deleted_count = 0
            skipped_count = 0
            failed_count = 0

            for em in clean_emails:
                dom = em.split("@", 1)[1] if "@" in em else "-"
                st = per_domain_stats.setdefault(dom, {"domain": dom, "deleted": 0, "skipped": 0, "failed": 0})
                if skip_admins and em in admin_emails:
                    skipped_count += 1
                    st["skipped"] += 1
                    results_out.append({
                        "domain": dom,
                        "email": em,
                        "ok": True,
                        "state": "skipped",
                        "status": "Skipped (Admin Protected)",
                        "error": "",
                    })
                    continue

                try:
                    time.sleep(0.15)
                    dr = gws_sess.delete(
                        f"https://admin.googleapis.com/admin/directory/v1/users/{urllib.parse.quote(em)}",
                        timeout=TIMEOUT,
                    )
                    dj = _gws_safe_json(dr)
                    if dr.status_code in (200, 204):
                        deleted_count += 1
                        st["deleted"] += 1
                        results_out.append({
                            "domain": dom,
                            "email": em,
                            "ok": True,
                            "state": "deleted",
                            "status": "Deleted",
                            "error": "",
                        })
                    elif dr.status_code == 404:
                        skipped_count += 1
                        st["skipped"] += 1
                        results_out.append({
                            "domain": dom,
                            "email": em,
                            "ok": True,
                            "state": "not_found",
                            "status": "Already Not Found",
                            "error": "",
                        })
                    else:
                        failed_count += 1
                        st["failed"] += 1
                        d_err = (dj.get("error") or {}).get("message") or f"HTTP {dr.status_code}"
                        results_out.append({
                            "domain": dom,
                            "email": em,
                            "ok": False,
                            "state": "failed",
                            "status": f"Failed: {d_err[:120]}",
                            "error": d_err[:220],
                        })
                except Exception as exc:
                    failed_count += 1
                    st["failed"] += 1
                    results_out.append({
                        "domain": dom,
                        "email": em,
                        "ok": False,
                        "state": "failed",
                        "status": f"Error: {str(exc)[:100]}",
                        "error": str(exc)[:220],
                    })

            return {
                "ok": True,
                "server_build": "gws-v3",
                "total": len(results_out),
                "deleted_count": deleted_count,
                "skipped_count": skipped_count,
                "failed_count": failed_count,
                "domain_summary": sorted(per_domain_stats.values(), key=lambda x: x["domain"]),
                "results": results_out,
            }

        return await asyncio.to_thread(_delete_sync)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:220]}"}, status_code=200)

# =============================================================================
# TAB 19: BULK DOMAIN BLOCKLIST (DNSBL / URIBL) CHECKER + DOMAIN AGE (RDAP/WHOIS)
# =============================================================================
import socket as _bl_socket
import random
import struct

# Domain-based (URI) blocklists: queried as <domain>.<zone>
BL_DOMAIN_LISTS = [
    {
        "id": "spamhaus_dbl", "name": "Spamhaus DBL", "zone": "dbl.spamhaus.org",
        "delist": "https://check.spamhaus.org/",
        "codes": {
            "127.0.1.2": "Spam domain", "127.0.1.4": "Phishing domain", "127.0.1.5": "Malware domain",
            "127.0.1.6": "Botnet C&C domain", "127.0.1.102": "Abused legit domain (spam)",
            "127.0.1.103": "Abused legit redirector", "127.0.1.104": "Abused legit domain (phishing)",
            "127.0.1.105": "Abused legit domain (malware)", "127.0.1.106": "Abused legit domain (botnet C&C)",
        },
        "refused": {
            "127.255.255.252": "Typo in DNSBL name",
            "127.255.255.254": "Query refused: public/open DNS resolver used",
            "127.255.255.255": "Query refused: too many queries",
        },
    },
    {
        "id": "surbl", "name": "SURBL multi", "zone": "multi.surbl.org",
        "delist": "https://www.surbl.org/surbl-analysis",
        "bits": {8: "Phishing", 16: "Malware", 64: "Abuse / spam", 128: "Cracked / compromised site"},
        "refused": {"127.0.0.1": "Query blocked by SURBL (resolver blocked or excessive queries)"},
    },
    {
        "id": "uribl", "name": "URIBL multi", "zone": "multi.uribl.com",
        "delist": "https://admin.uribl.com/",
        "bits": {2: "URIBL Black (spam)", 4: "URIBL Grey (bulk/grey mail)", 8: "URIBL Red (new spam domain)"},
        "refused": {"127.0.0.1": "Query refused by URIBL (public resolver or excessive queries)"},
    },
]

# IP-based blocklists: queried as <reversed-ip>.<zone> for the domain's web (A) and mail (MX) IPs
BL_IP_LISTS = [
    {
        "id": "spamhaus_zen", "name": "Spamhaus ZEN", "zone": "zen.spamhaus.org",
        "delist": "https://check.spamhaus.org/",
        "codes": {
            "127.0.0.2": "SBL: spam source", "127.0.0.3": "SBL CSS: snowshoe spam",
            "127.0.0.4": "XBL: exploited / botnet IP", "127.0.0.5": "XBL: exploited / botnet IP",
            "127.0.0.6": "XBL: exploited / botnet IP", "127.0.0.7": "XBL: exploited / botnet IP",
            "127.0.0.9": "SBL DROP: hijacked network",
            "127.0.0.10": "PBL: ISP dynamic/end-user IP", "127.0.0.11": "PBL: dynamic/end-user IP",
        },
        # PBL is a policy list ("this IP should not send mail directly"), not a spam listing.
        # Normal for web/CDN servers, so on its own it is reported as info, not as LISTED.
        "policy": {"127.0.0.10", "127.0.0.11"},
        "refused": {
            "127.255.255.252": "Typo in DNSBL name",
            "127.255.255.254": "Query refused: public/open DNS resolver used",
            "127.255.255.255": "Query refused: too many queries",
        },
    },
    {"id": "spamcop", "name": "SpamCop", "zone": "bl.spamcop.net", "delist": "https://www.spamcop.net/bl.shtml",
     "codes": {"127.0.0.2": "Reported spam source"}},
    {"id": "barracuda", "name": "Barracuda BRBL", "zone": "b.barracudacentral.org",
     "delist": "https://www.barracudacentral.org/rbl/removal-request", "codes": {"127.0.0.2": "Poor sending reputation"}},
    {"id": "psbl", "name": "PSBL (Surriel)", "zone": "psbl.surriel.com", "delist": "https://psbl.org/",
     "codes": {"127.0.0.2": "Spam trap hits"}},
    {"id": "uceprotect1", "name": "UCEPROTECT L1", "zone": "dnsbl-1.uceprotect.net",
     "delist": "https://www.uceprotect.net/en/rblcheck.php", "codes": {"127.0.0.2": "Spam trap hits (single IP)"}},
    {"id": "uceprotect2", "name": "UCEPROTECT L2", "zone": "dnsbl-2.uceprotect.net", "level": "network",
     "delist": "https://www.uceprotect.net/en/rblcheck.php",
     "codes": {"127.0.0.2": "IP range (allocation) listed: too many spamming IPs nearby"}},
    {"id": "uceprotect3", "name": "UCEPROTECT L3", "zone": "dnsbl-3.uceprotect.net", "level": "network",
     "delist": "https://www.uceprotect.net/en/rblcheck.php",
     "codes": {"127.0.0.2": "Whole provider network (ASN) listed, not this IP alone; only the provider can fix it"}},
    {"id": "mailspike", "name": "Mailspike BL", "zone": "bl.mailspike.net", "delist": "https://mailspike.org/",
     "codes": {"127.0.0.2": "Poor sending reputation"}},
]

# Extra IP blocklists, used by the Tab 19 "IP Blocklist Check" only (each one was checked to answer
# 127.0.0.2 = listed and 127.0.0.1 = not listed). Lookup errors here go to Notes and never turn a
# result "Unknown" on their own; only a real listing counts.
_MXT = "https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a{ip}&run=toolpage"
BL_IP_LISTS_EXTRA = [
    {"id": "dronebl", "name": "DroneBL", "zone": "dnsbl.dronebl.org", "delist": "https://dronebl.org/lookup"},
    {"id": "s5h", "name": "S5H All", "zone": "all.s5h.net", "delist": "https://www.usenix.org.uk/content/rbl.html"},
    {"id": "spfbl", "name": "SPFBL", "zone": "dnsbl.spfbl.net", "delist": "https://spfbl.net/en/delist/"},
    {"id": "gbudb", "name": "GBUdb Truncate", "zone": "truncate.gbudb.net", "delist": "https://www.gbudb.com/truncate/"},
    {"id": "0spam_bl", "name": "0spam BL", "zone": "bl.0spam.org", "delist": "https://0spam.org/"},
    {"id": "0spam_rbl", "name": "0spam RBL", "zone": "rbl.0spam.org", "delist": "https://0spam.org/"},
    {"id": "anonmails", "name": "Anonmails DNSBL", "zone": "spam.dnsbl.anonmails.de", "delist": "https://anonmails.de/dnsbl.php"},
    {"id": "blocklist_de", "name": "Blocklist.de", "zone": "bl.blocklist.de", "delist": "https://www.blocklist.de/en/delist.html"},
    {"id": "justspam", "name": "JustSpam", "zone": "dnsbl.justspam.org", "delist": "http://www.justspam.org/"},
    {"id": "backscatterer", "name": "Backscatterer", "zone": "ips.backscatterer.org", "delist": "https://www.backscatterer.org/"},
    {"id": "nordspam", "name": "NordSpam", "zone": "bl.nordspam.com", "delist": "https://www.nordspam.com/"},
    {"id": "interserver", "name": "InterServer RBL", "zone": "rbl.interserver.net", "delist": "https://rbl.interserver.net/"},
    {"id": "spamrats_spam", "name": "SpamRATS Spam", "zone": "spam.spamrats.com", "delist": "https://www.spamrats.com/removal.php"},
    {"id": "spamrats_dyna", "name": "SpamRATS Dyna", "zone": "dyna.spamrats.com", "delist": "https://www.spamrats.com/removal.php",
     "codes": {"127.0.0.36": "Looks like a dynamic / home IP with no proper reverse DNS"}},
    {"id": "spamrats_noptr", "name": "SpamRATS NoPtr", "zone": "noptr.spamrats.com", "delist": "https://www.spamrats.com/removal.php",
     "codes": {"127.0.0.37": "No reverse DNS (PTR) record"}},
    {"id": "suomispam", "name": "SuomiSpam", "zone": "bl.suomispam.net", "delist": "https://suomispam.net/"},
    {"id": "mxrbl", "name": "MXRBL", "zone": "bl.mxrbl.com", "delist": "https://mxrbl.com/"},
    {"id": "ttk", "name": "TTK Singular", "zone": "singular.ttk.pte.hu", "delist": "https://www.ttk.pte.hu/"},
    {"id": "zapbl", "name": "ZapBL", "zone": "dnsbl.zapbl.net", "delist": "https://zapbl.net/"},
    {"id": "kempt", "name": "Kempt.net", "zone": "dnsbl.kempt.net", "delist": "http://www.kempt.net/"},
    {"id": "sem_black", "name": "SEM Black", "zone": "bl.spameatingmonkey.net", "delist": "https://spameatingmonkey.com/"},
    {"id": "sem_backscatter", "name": "SEM Backscatter", "zone": "backscatter.spameatingmonkey.net", "delist": "https://spameatingmonkey.com/"},
    {"id": "brukalai_black", "name": "Brukalai Black", "zone": "black.dnsbl.brukalai.lt", "delist": "https://dnsbl.brukalai.lt/"},
    {"id": "brukalai_light", "name": "Brukalai Light", "zone": "light.dnsbl.brukalai.lt", "delist": "https://dnsbl.brukalai.lt/"},
    {"id": "schulte", "name": "Schulte RBL", "zone": "rbl.schulte.org", "delist": "https://rbl.schulte.org/"},
    {"id": "jippg", "name": "JIPPG Mail-Abuse", "zone": "mail-abuse.blacklist.jippg.org", "delist": "http://blacklist.jippg.org/"},
    {"id": "fabel", "name": "Fabel Spamsources", "zone": "spamsources.fabel.dk", "delist": "https://www.spamsources.fabel.dk/"},
    {"id": "abuse_ro", "name": "Abuse.ro RBL", "zone": "rbl.abuse.ro", "delist": "https://abuse.ro/"},
    {"id": "scientificspam", "name": "Scientific Spam", "zone": "bl.scientificspam.net", "delist": "https://scientificspam.net/"},
    {"id": "hostkarma_black", "name": "Hostkarma Black", "zone": "black.junkemailfilter.com", "delist": "https://ipadmin.junkemailfilter.com/remove.php"},
    {"id": "blockedservers", "name": "BlockedServers RBL", "zone": "rbl.blockedservers.com", "delist": "https://www.blockedservers.com/"},
    {"id": "blockedservers_spam", "name": "BlockedServers Spam", "zone": "spam.rbl.blockedservers.com", "delist": "https://www.blockedservers.com/"},
    {"id": "blockedservers_netscan", "name": "BlockedServers NetScan", "zone": "netscan.rbl.blockedservers.com", "delist": "https://www.blockedservers.com/"},
    {"id": "mailspike_z", "name": "Mailspike Z", "zone": "z.mailspike.net", "delist": "https://mailspike.org/",
     "codes": {"127.0.0.2": "Zero / worst reputation"}},
    {"id": "nosolicitado", "name": "NoSolicitado", "zone": "bl.nosolicitado.org", "delist": "https://www.nosolicitado.org/"},
    {"id": "nosolicitado_worst", "name": "NoSolicitado Worst", "zone": "bl.worst.nosolicitado.org", "delist": "https://www.nosolicitado.org/"},
    {"id": "metunet", "name": "MetuNet RBL", "zone": "rbl.metunet.com", "delist": "http://rbl.metunet.com/"},
    {"id": "redhawk", "name": "RedHawk", "zone": "access.redhawk.org", "delist": "http://www.redhawk.org/"},
    {"id": "spamlookup", "name": "SpamLookup BSB", "zone": "bsb.spamlookup.net", "delist": "http://www.spamlookup.net/"},
    {"id": "rbldns_ru", "name": "RBLDNS.ru", "zone": "rbl.rbldns.ru", "delist": "http://rbldns.ru/"},
    {"id": "0spam_nbl", "name": "0spam Network (NBL)", "zone": "nbl.0spam.org", "delist": "https://0spam.org/",
     "codes": {"127.0.0.1": "Network listed (range around this IP)", "127.0.0.2": "Network listed (range around this IP)"}},
    {"id": "pedantic", "name": "Pedantic Spam", "zone": "spam.pedantic.org", "delist": "http://pedantic.org/"},
    {"id": "ircbl", "name": "IRCBL", "zone": "rbl.ircbl.org", "delist": "http://www.ircbl.org/"},
    {"id": "cbl", "name": "CBL (Abuseat)", "zone": "cbl.abuseat.org", "delist": "https://check.spamhaus.org/",
     "codes": {"127.0.0.2": "Infected / botnet sending (CBL)"}},
    {"id": "dan_tor", "name": "DAN Tor", "zone": "tor.dan.me.uk", "delist": "https://www.dan.me.uk/dnsbl",
     "codes": {"127.0.0.100": "Tor network node"}},
    {"id": "dan_torexit", "name": "DAN Tor Exit", "zone": "torexit.dan.me.uk", "delist": "https://www.dan.me.uk/dnsbl",
     "codes": {"127.0.0.100": "Tor exit node"}},
    {"id": "abuse_ro_pbl", "name": "Abuse.ro PBL", "zone": "pbl.abuse.ro", "delist": "https://abuse.ro/",
     "codes": {"127.0.0.9": "Policy list: dynamic / end-user IP range"}},
    {"id": "servicesnet", "name": "ServicesNet (Korea)", "zone": "korea.services.net", "delist": "http://korea.services.net/",
     "codes": {"127.0.0.2": "IP is in Korean address space (country list, not a spam report)"}},
]
_BL_LEVELS = {
    "0spam_nbl": "network",
    "spamrats_dyna": "policy", "spamrats_noptr": "policy", "abuse_ro_pbl": "policy",
    "servicesnet": "policy", "dan_tor": "policy", "dan_torexit": "policy",
}
for _l in BL_IP_LISTS_EXTRA:
    if _l["id"] in _BL_LEVELS:
        _l["level"] = _BL_LEVELS[_l["id"]]
for _l in BL_IP_LISTS_EXTRA:
    _l.setdefault("codes", {})
    _l["extra"] = True

_BL_NOT_FOUND_ERRNOS = {
    getattr(_bl_socket, "EAI_NONAME", -2), getattr(_bl_socket, "EAI_NODATA", -5),
    11001, 11004,  # Windows WSAHOST_NOT_FOUND / WSANO_DATA
}

_RDAP_BOOTSTRAP: dict = {"loaded_at": 0.0, "map": {}}
_RDAP_LOCK = threading.Lock()
# Max simultaneous RDAP requests per registry server, so big runs don't trip registry rate limits.
_RDAP_PER_HOST = 10
_RDAP_HOST_SEMS: dict = {}


def _bl_dns_a_system(name: str) -> tuple[str, list[str]]:
    """Resolve A records with the system resolver. Returns (state, ips); state is found|nxdomain|error."""
    try:
        _, _, ips = _bl_socket.gethostbyname_ex(name)
        return "found", ips
    except _bl_socket.gaierror as exc:
        if exc.errno in _BL_NOT_FOUND_ERRNOS:
            return "nxdomain", []
        return "error", [str(exc)[:80]]
    except Exception as exc:
        return "error", [str(exc)[:80]]


def _dns_udp_a(name: str, server_ip: str, timeout: float = 3.0) -> tuple[str, list[str]]:
    """Minimal non-recursive DNS A query straight to one (authoritative) server over UDP."""
    qid = random.randint(0, 65535)
    hdr = struct.pack(">HHHHHH", qid, 0x0000, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split(".") if p) + b"\x00"
    sock = _bl_socket.socket(_bl_socket.AF_INET, _bl_socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(hdr + qname + struct.pack(">HH", 1, 1), (server_ip, 53))
        data, _ = sock.recvfrom(4096)
    finally:
        sock.close()
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if rid != qid:
        return "error", ["DNS id mismatch"]
    rcode = flags & 0xF
    if rcode == 3:
        return "nxdomain", []
    if rcode != 0:
        return "error", [f"DNS rcode {rcode}"]

    def _skip(off: int) -> int:
        while True:
            ln = data[off]
            if ln == 0:
                return off + 1
            if ln & 0xC0 == 0xC0:
                return off + 2
            off += 1 + ln

    off = 12
    for _ in range(qd):
        off = _skip(off) + 4
    ips = []
    for _ in range(an):
        off = _skip(off)
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in data[off:off + 4]))
        off += rdlen
    return ("found" if ips else "nxdomain"), ips


# Spamhaus (ZEN, DBL and CBL, which Spamhaus now runs) refuses lookups that arrive through shared / cloud
# DNS resolvers (answer 127.255.255.254). Spamhaus asks users to run their own resolver instead; asking
# Spamhaus' authoritative nameservers directly from this server is exactly that, so the lists get checked.
# URIBL does the same (answer 127.0.0.1), so it gets the same treatment with its own nameservers.
_SPAMHAUS_NS = ("a.gns.spamhaus.org", "b.gns.spamhaus.org", "c.gns.spamhaus.org",
                "d.gns.spamhaus.org", "e.gns.spamhaus.org")
_URIBL_NS = ("aa.uribl.com", "bb.uribl.com", "cc.uribl.com", "dd.uribl.com",
             "ee.uribl.com", "ff.uribl.com", "gg.uribl.com", "hh.uribl.com")
# zone -> (nameserver group, answers that mean "refused")
_DIRECT_DNSBL_ZONES = {
    "zen.spamhaus.org": ("spamhaus", ()),
    "dbl.spamhaus.org": ("spamhaus", ()),
    "cbl.abuseat.org": ("spamhaus", ()),
    "multi.uribl.com": ("uribl", ("127.0.0.1",)),
}
_DIRECT_NS_HOSTS = {"spamhaus": _SPAMHAUS_NS, "uribl": _URIBL_NS}
_DIRECT_NS_CACHE: dict = {}
_DIRECT_NS_LOCK = threading.Lock()


def _direct_ns_ips(group: str) -> list[str]:
    with _DIRECT_NS_LOCK:
        hit = _DIRECT_NS_CACHE.get(group)
        if hit and hit[1] and time.time() - hit[0] < 3600:
            return list(hit[1])
        ips = []
        for h in _DIRECT_NS_HOSTS.get(group, ()):
            try:
                ips.append(_bl_socket.gethostbyname(h))
            except Exception:
                pass
        if ips:
            _DIRECT_NS_CACHE[group] = (time.time(), ips)
        return ips


def _dnsbl_refused(ips: list[str], extra_refused: tuple) -> bool:
    return bool(ips) and all(a.startswith("127.255.255.") or a in extra_refused for a in ips)


def _dnsbl_direct_a(name: str, group: str, extra_refused: tuple) -> Optional[tuple[str, list[str]]]:
    """Ask the list's own nameservers directly; None if none of them gave a usable answer."""
    servers = _direct_ns_ips(group)
    random.shuffle(servers)
    last = None
    for srv in servers[:3]:
        try:
            state, ips = _dns_udp_a(name, srv)
        except Exception:
            continue
        if state == "found" and _dnsbl_refused(ips, extra_refused):
            last = (state, ips)  # refused here too: try another server, then give up
            continue
        if state in ("found", "nxdomain"):
            return state, ips
    return last


def _bl_dns_a(name: str) -> tuple[str, list[str]]:
    """Resolve a DNSBL A lookup. Returns (state, ips); state is found|nxdomain|error."""
    state, ips = _bl_dns_a_system(name)
    low = name.lower().rstrip(".")
    for zone, (group, extra_refused) in _DIRECT_DNSBL_ZONES.items():
        if low.endswith("." + zone):
            if state == "error" or (state == "found" and _dnsbl_refused(ips, extra_refused)):
                direct = _dnsbl_direct_a(low, group, extra_refused)
                if direct is not None:
                    return direct
            break
    return state, ips


# Optional free Spamhaus DQS key (https://www.spamhaus.com/free-trial/sign-up-for-a-free-data-query-service-account/).
# Spamhaus refuses public / cloud DNS resolvers (e.g. on Render); with a key, ZEN and DBL are queried through
# <key>.zen.dq.spamhaus.net / <key>.dbl.dq.spamhaus.net instead and work from anywhere.
SPAMHAUS_DQS_KEY = re.sub(r"[^a-z0-9]", "", (os.environ.get("SPAMHAUS_DQS_KEY") or "").strip().lower())
_DQS_ZONES = {"zen.spamhaus.org": "zen.dq.spamhaus.net", "dbl.spamhaus.org": "dbl.dq.spamhaus.net"}


def _bl_zone(lst: dict) -> str:
    z = lst["zone"]
    if SPAMHAUS_DQS_KEY and z in _DQS_ZONES:
        return f"{SPAMHAUS_DQS_KEY}.{_DQS_ZONES[z]}"
    return z


def _bl_settle(answered: int, failed_names: list, total: int) -> tuple[str, list]:
    """No listing found: 'clean' if most checks answered (naming the lists that did not), else 'unknown'."""
    names = sorted(set(failed_names))
    if total and answered >= max(1, total / 2):
        return "clean", names
    return "unknown", names


def _bl_interpret(lst: dict, answers: list[str]) -> tuple[str, str, str]:
    """Return (state, code, meaning) where state is listed|network|policy|refused|invalid.
    network = the list flags a whole range / provider network (UCEPROTECT L2/L3 ...), not this IP itself.
    policy  = informational list (Spamhaus PBL, Tor, dynamic IPs, country lists ...), not a spam report."""
    for ip in answers:
        if ip in (lst.get("refused") or {}):
            return "refused", ip, lst["refused"][ip]
    for ip in answers:
        # 127.255.255.x is the de-facto "query refused / rate limited" answer (Spamhaus, CBL and others):
        # never a listing.
        if ip.startswith("127.255.255."):
            return "refused", ip, "Query refused by the list (public/shared DNS resolver or too many queries)"
    for ip in answers:
        if not ip.startswith("127."):
            return "invalid", ip, "Non-127.x answer: your DNS resolver rewrites NXDOMAIN, result unreliable"
    policy_codes = lst.get("policy") or set()
    if answers and all(ip in policy_codes for ip in answers):
        return "policy", ", ".join(answers), ", ".join(lst["codes"].get(ip, ip) for ip in answers)
    meanings = []
    for ip in answers:
        if ip in (lst.get("codes") or {}):
            meanings.append(lst["codes"][ip])
        elif lst.get("bits"):
            try:
                last = int(ip.rsplit(".", 1)[1])
            except ValueError:
                last = 0
            meanings.extend(label for bit, label in lst["bits"].items() if last & bit)
        else:
            meanings.append(f"Listed ({ip})")
    meaning = ", ".join(dict.fromkeys(m for m in meanings if m)) or "Listed"
    if lst.get("level") == "network":
        return "network", ", ".join(answers), meaning
    if lst.get("level") == "policy":
        return "policy", ", ".join(answers), meaning
    return "listed", ", ".join(answers), meaning


def _bl_make_http() -> requests.Session:
    sess = requests.Session()
    adapter = HTTPAdapter(pool_connections=32, pool_maxsize=128, max_retries=0)
    sess.mount("https://", adapter)
    sess.mount("http://", adapter)
    return sess


# Keep-alive HTTP pool shared by DNS-over-HTTPS and RDAP lookups (avoids a new TLS handshake per request).
_BL_HTTP = _bl_make_http()


class _BlRunCtx:
    """Per-run shared state: one DNS thread pool + a de-duplicating lookup cache.

    Domains on the same hosting / mail provider share IPs and MX hosts, so each unique
    DNS question is asked only once per run, however many domains need it.
    """

    def __init__(self, dns_workers: int = 64):
        self.pool = ThreadPoolExecutor(max_workers=dns_workers, thread_name_prefix="bl-dns")
        self._futs: dict = {}
        self._lock = threading.Lock()

    def lookup(self, key: tuple, fn, *args):
        with self._lock:
            fut = self._futs.get(key)
            if fut is None:
                fut = self.pool.submit(fn, *args)
                self._futs[key] = fut
        return fut

    def close(self):
        self.pool.shutdown(wait=False, cancel_futures=True)


def _bl_doh(name: str, rtype: str) -> list[dict]:
    """Normal (non-DNSBL) lookups via Cloudflare DNS-over-HTTPS JSON."""
    r = _BL_HTTP.get(
        "https://cloudflare-dns.com/dns-query",
        params={"name": name, "type": rtype},
        headers={"accept": "application/dns-json"},
        timeout=8,
    )
    j = r.json() if r.ok else {}
    return [a for a in (j.get("Answer") or []) if isinstance(a, dict)]


def _bl_mx_hosts(domain: str) -> list[str]:
    hosts = []
    for a in _bl_doh(domain, "MX"):
        if a.get("type") == 15:
            parts = str(a.get("data", "")).split()
            if len(parts) == 2:
                hosts.append((int(parts[0]) if parts[0].isdigit() else 99, parts[1].rstrip(".").lower()))
    return [h for _, h in sorted(hosts)[:2]]


def _bl_ipv4s(name: str) -> list[str]:
    """Public IPv4 addresses of `name`. Private / reserved IPs (10.x, 192.168.x, 127.x ...) are skipped:
    public blocklists never list them, so checking them would only waste lookups."""
    import ipaddress
    state, ips = _bl_dns_a(name)
    if state != "found":
        return []
    out = []
    for ip in ips:
        try:
            if ipaddress.IPv4Address(ip).is_global:
                out.append(ip)
        except ValueError:
            continue
    return out


def _bl_collect_ips(domain: str, ctx: _BlRunCtx) -> list[dict]:
    """Web IPs (A of the domain) + mail IPs (A of the first 2 MX hosts). IPv4 only, max 6.

    The A and MX lookups run in parallel, MX host lookups run in parallel and are cached for the whole run.
    """
    a_fut = ctx.lookup(("A", domain), _bl_ipv4s, domain)
    mx_fut = ctx.lookup(("MX", domain), _bl_mx_hosts, domain)
    out: list[dict] = []
    seen: set[str] = set()

    def _add(ip: str, role: str):
        if ip not in seen and len(out) < 6:
            seen.add(ip)
            out.append({"ip": ip, "role": role})

    try:
        for ip in a_fut.result(timeout=20)[:3]:
            _add(ip, "Website (A)")
    except Exception:
        pass
    try:
        mx_hosts = mx_fut.result(timeout=20)
        host_futs = [(h, ctx.lookup(("A", h), _bl_ipv4s, h)) for h in mx_hosts]
        for host, fut in host_futs:
            try:
                for ip in fut.result(timeout=20)[:2]:
                    _add(ip, f"Mail server ({host})")
            except Exception:
                pass
    except Exception:
        pass
    return out


# ---- Tab 19: email authentication records (SPF, DMARC, DKIM, MX) via DNS-over-HTTPS ----
# DKIM keys live at <selector>._domainkey.<domain>; selectors can't be listed, so the common ones are tried.
_EA_DKIM_SELECTORS = ("google", "selector1", "selector2", "default", "k1", "s1", "s2", "dkim", "mail", "smtp", "zoho", "mandrill")


def _ea_txt(name: str) -> list[str]:
    out = []
    for a in _bl_doh(name, "TXT"):
        if a.get("type") == 16:
            # DoH returns TXT data quoted, long records split into several quoted strings.
            out.append("".join(re.findall(r'"((?:[^"\\]|\\.)*)"', str(a.get("data", "")))) or str(a.get("data", "")).strip('"'))
    return out


def _ea_mx_all(domain: str) -> list[str]:
    hosts = []
    for a in _bl_doh(domain, "MX"):
        if a.get("type") == 15:
            parts = str(a.get("data", "")).split()
            if len(parts) == 2:
                hosts.append((int(parts[0]) if parts[0].isdigit() else 99, parts[1].rstrip(".").lower() or "."))
    return [h for _, h in sorted(hosts)]


def _email_auth(domain: str, ctx: "_BlRunCtx") -> dict:
    f_txt = ctx.lookup(("ea-txt", domain), _ea_txt, domain)
    f_dmarc = ctx.lookup(("ea-txt", f"_dmarc.{domain}"), _ea_txt, f"_dmarc.{domain}")
    f_mx = ctx.lookup(("ea-mx", domain), _ea_mx_all, domain)
    f_dkim = {sel: ctx.lookup(("ea-txt", f"{sel}._domainkey.{domain}"), _ea_txt, f"{sel}._domainkey.{domain}")
              for sel in _EA_DKIM_SELECTORS}
    out: dict = {"checked": True, "errors": []}

    # SPF
    try:
        spf = [t for t in f_txt.result(timeout=20) if t.lower().startswith("v=spf1")]
        if not spf:
            out["spf"] = {"status": "missing", "record": ""}
        elif len(spf) > 1:
            out["spf"] = {"status": "multiple", "record": " || ".join(spf)}
        else:
            rec = spf[0]
            allq = (re.search(r"\s([+~?-]?)all\b", " " + rec.lower()) or [None, None])[1]
            weak = allq in ("+", "") and re.search(r"\sall\b|\+all\b", rec.lower())
            out["spf"] = {"status": "weak" if weak else "ok", "record": rec,
                          "all": {"-": "-all (strict)", "~": "~all (soft)", "?": "?all (neutral)"}.get(allq or "x", "+all (allows anyone)" if weak else "no all")}
    except Exception as exc:
        out["spf"] = {"status": "error", "record": ""}
        out["errors"].append(f"SPF: {str(exc)[:80]}")

    # DMARC
    try:
        dm = [t for t in f_dmarc.result(timeout=20) if t.lower().startswith("v=dmarc1")]
        if not dm:
            out["dmarc"] = {"status": "missing", "policy": "", "record": ""}
        else:
            rec = dm[0]
            pol = (re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", rec, re.I) or [None, ""])[1].lower()
            out["dmarc"] = {"status": "ok" if pol in ("quarantine", "reject") else "weak" if pol == "none" else "invalid",
                            "policy": pol or "missing p=", "record": rec}
    except Exception as exc:
        out["dmarc"] = {"status": "error", "policy": "", "record": ""}
        out["errors"].append(f"DMARC: {str(exc)[:80]}")

    # MX
    try:
        mx = f_mx.result(timeout=20)
        if not mx:
            out["mx"] = {"status": "missing", "hosts": []}
        elif mx == ["."] or mx == [""]:
            out["mx"] = {"status": "null", "hosts": []}
        else:
            out["mx"] = {"status": "ok", "hosts": mx[:5]}
    except Exception as exc:
        out["mx"] = {"status": "error", "hosts": []}
        out["errors"].append(f"MX: {str(exc)[:80]}")

    # DKIM (common selectors only)
    found = []
    for sel, fut in f_dkim.items():
        try:
            # A real key has a long base64 p= value; "p=" with nothing after it means the key is revoked.
            if any(re.search(r"(?:^|;)\s*p=[A-Za-z0-9+/]{40,}", t.replace(" ", "")) for t in fut.result(timeout=20)):
                found.append(sel)
        except Exception:
            pass
    out["dkim"] = {"status": "ok" if found else "not_found", "selectors": found}

    good = sum([out["spf"]["status"] == "ok", out["dmarc"]["status"] == "ok", out["mx"]["status"] == "ok", bool(found)])
    issues = []
    if out["spf"]["status"] != "ok":
        issues.append({"missing": "No SPF", "multiple": "Multiple SPF records", "weak": "SPF allows anyone (+all)"}.get(out["spf"]["status"], "SPF lookup error"))
    if out["dmarc"]["status"] != "ok":
        issues.append({"missing": "No DMARC", "weak": "DMARC p=none (monitor only)", "invalid": "DMARC has no valid p="}.get(out["dmarc"]["status"], "DMARC lookup error"))
    if out["mx"]["status"] != "ok":
        issues.append({"missing": "No MX", "null": "Null MX (domain does not receive mail)"}.get(out["mx"]["status"], "MX lookup error"))
    if not found:
        issues.append("DKIM not found on common selectors")
    out["score"] = good
    out["grade"] = "good" if good == 4 else "partial" if good >= 2 else "poor"
    out["issues"] = issues
    return out


def _bl_check_domain(domain: str, check_ips: bool, ctx: _BlRunCtx) -> dict:
    tasks: list[tuple[dict, str, str, str]] = []  # (list, query_name, target, target_role)
    for lst in BL_DOMAIN_LISTS:
        tasks.append((lst, f"{domain}.{_bl_zone(lst)}", domain, "Domain"))
    ips = _bl_collect_ips(domain, ctx) if check_ips else []
    for ip_item in ips:
        rev = ".".join(reversed(ip_item["ip"].split(".")))
        for lst in BL_IP_LISTS:
            tasks.append((lst, f"{rev}.{_bl_zone(lst)}", ip_item["ip"], ip_item["role"]))

    futs = [(t, ctx.lookup(("BL", t[1]), _bl_dns_a, t[1])) for t in tasks]
    listings, refused, errors, policy = [], [], [], []
    answered, failed_names = 0, []
    for (lst, _qname, target, role), fut in futs:
        try:
            state, answers = fut.result(timeout=20)
        except Exception as exc:
            state, answers = "error", [str(exc)[:60] or "timeout"]
        if state == "nxdomain":
            answered += 1
            continue
        if state == "error":
            errors.append({"list": lst["name"], "target": target, "error": (answers or ["lookup failed"])[0]})
            failed_names.append(lst["name"])
            continue
        res_state, code, meaning = _bl_interpret(lst, answers)
        item = {
            "list": lst["name"], "zone": lst["zone"], "target": target, "role": role,
            "code": code, "meaning": meaning, "delist": lst.get("delist", ""),
        }
        if res_state in ("refused", "invalid"):
            failed_names.append(lst["name"])
        else:
            answered += 1
        if res_state == "listed":
            listings.append(item)
        elif res_state in ("policy", "network"):
            # Network-wide (UCEPROTECT L2/L3) and policy listings are shown as notes; they do not make the domain "Listed".
            item["kind"] = res_state
            policy.append(item)
        elif res_state == "refused":
            refused.append(item)
        else:
            errors.append({"list": lst["name"], "target": target, "error": meaning})

    listings.sort(key=lambda x: (x["role"] != "Domain", x["list"], x["target"]))
    settled, not_checked = _bl_settle(answered, failed_names, len(tasks))
    status = "listed" if listings else settled
    return {
        "checked": True,
        "status": status,
        "not_checked": not_checked,
        "listed_count": len(listings),
        "listings": listings,
        "refused": refused,
        "policy": policy,
        "errors": errors[:10],
        "ips": ips,
        "lists_checked": len(tasks),
    }


def _rdap_base_for(domain: str) -> str:
    with _RDAP_LOCK:
        if not _RDAP_BOOTSTRAP["map"] or time.time() - _RDAP_BOOTSTRAP["loaded_at"] > 86400:
            try:
                j = _BL_HTTP.get("https://data.iana.org/rdap/dns.json", timeout=15).json()
                mp = {}
                for svc in j.get("services") or []:
                    if len(svc) >= 2 and svc[1]:
                        for tld in svc[0]:
                            mp[str(tld).lower()] = str(svc[1][0])
                if mp:
                    _RDAP_BOOTSTRAP["map"] = mp
                    _RDAP_BOOTSTRAP["loaded_at"] = time.time()
            except Exception:
                pass
        mp = _RDAP_BOOTSTRAP["map"]
    labels = domain.split(".")
    for i in range(1, len(labels)):
        base = mp.get(".".join(labels[i:]))
        if base:
            return base
    return ""


def _age_parse_date(raw: str) -> Optional[datetime]:
    s = str(raw or "").strip()
    if not s:
        return None
    s = re.sub(r"\s*\((?:UTC|GMT)[^)]*\)\s*$", "", s)
    s = s.replace("Z", "+00:00") if s.endswith("Z") else s
    try:
        dt = datetime.fromisoformat(s.replace(" ", "T", 1) if re.match(r"^\d{4}-\d{2}-\d{2} \d", s) else s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d", "%Y.%m.%d", "%Y/%m/%d", "%d-%b-%Y", "%d.%m.%Y", "%d/%m/%Y", "%Y%m%d",
                "%d-%B-%Y", "%b %d %Y", "%a %b %d %H:%M:%S %Z %Y", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(s.split(" UTC")[0].strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _age_text(created: datetime, now: datetime) -> str:
    y = now.year - created.year
    mth = now.month - created.month
    d = now.day - created.day
    if d < 0:
        mth -= 1
        prev_month_last = (now.replace(day=1) - timedelta(days=1)).day
        d += prev_month_last
    if mth < 0:
        y -= 1
        mth += 12
    parts = []
    if y:
        parts.append(f"{y} yr{'s' if y != 1 else ''}")
    if mth:
        parts.append(f"{mth} mo")
    if d or not parts:
        parts.append(f"{d} day{'s' if d != 1 else ''}")
    return " ".join(parts)


def _whois_query(server: str, query: str) -> str:
    with _bl_socket.create_connection((server, 43), timeout=10) as s:
        s.sendall((query + "\r\n").encode())
        chunks = []
        while True:
            buf = s.recv(4096)
            if not buf:
                break
            chunks.append(buf)
            if sum(len(c) for c in chunks) > 200_000:
                break
    return b"".join(chunks).decode("utf-8", errors="replace")


# Verisign's thin WHOIS answers .com/.net far faster than its RDAP service (about 70 lookups/s vs about 5/s),
# so these TLDs try WHOIS first and fall back to RDAP.
_FAST_WHOIS_TLDS = {"com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com"}
_WHOIS_SERVER_CACHE: dict = {}


def _whois_server_for(tld: str) -> str:
    tld = tld.lower()
    if tld in _FAST_WHOIS_TLDS:
        return _FAST_WHOIS_TLDS[tld]
    with _RDAP_LOCK:
        if tld in _WHOIS_SERVER_CACHE:
            return _WHOIS_SERVER_CACHE[tld]
    iana = _whois_query("whois.iana.org", tld)
    m = re.search(r"(?im)^\s*(?:whois|refer):\s*(\S+)", iana)
    server = m.group(1).strip() if m else ""
    with _RDAP_LOCK:
        _WHOIS_SERVER_CACHE[tld] = server
    return server


def _age_via_whois(domain: str) -> dict:
    tld = domain.rsplit(".", 1)[-1]
    server = _whois_server_for(tld)
    if not server:
        return {"status": "error", "error": "No WHOIS server for this TLD"}
    # Verisign needs the "domain " prefix, otherwise it also matches name-server records.
    txt = _whois_query(server, ("domain " + domain) if server == "whois.verisign-grs.com" else domain)
    if re.search(r"(?i)no match|not found|no data found|no entries found|status:\s*free|is available", txt):
        return {"status": "not_found", "error": "Not registered (WHOIS: no match)"}

    def _grab(patterns: str) -> Optional[datetime]:
        mm = re.search(rf"(?im)^\s*(?:{patterns})\s*[:.]+\s*(.+?)\s*$", txt)
        return _age_parse_date(mm.group(1)) if mm else None

    def _grab_bracket(keys: str) -> Optional[datetime]:
        # JPRS (.jp) style: "[Created on]   2001/02/16" or "[登録年月日]   2001/02/16"
        mm = re.search(rf"\[(?:{keys})\]\s+(\S+)", txt)
        return _age_parse_date(mm.group(1)) if mm else None

    created = _grab(r"creation date|created on|created|registered on|registration time|registration date|domain registration date|registered|domain create date") \
        or _grab_bracket(r"Registered Date|Created on|登録年月日")
    expires = _grab(r"registry expiry date|expiry date|expiration date|expires on|expires|paid-till|renewal date|registrar registration expiration date") \
        or _grab_bracket(r"Expires on|有効期限") \
        or _age_parse_date((re.search(r"\[(?:State|状態)\]\s+\S+\s+\((\d{4}/\d{2}/\d{2})\)", txt) or [None, ""])[1])
    reg_m = re.search(r"(?im)^\s*registrar(?: name)?\s*:\s*(.+?)\s*$", txt)
    if not created:
        return {"status": "error", "error": "This registry does not publish the creation date (e.g. .de / DENIC)"}
    return {"status": "ok", "created": created, "expires": expires,
            "registrar": (reg_m.group(1) if reg_m else ""), "source": f"WHOIS ({server})"}


def _age_via_rdap(domain: str) -> dict:
    base = _rdap_base_for(domain)
    if not base:
        return {"status": "no_rdap"}
    url = base.rstrip("/") + "/domain/" + urllib.parse.quote(domain)
    host = urlparse(base).netloc
    with _RDAP_LOCK:
        sem = _RDAP_HOST_SEMS.setdefault(host, threading.BoundedSemaphore(_RDAP_PER_HOST))
    r = None
    for attempt in range(3):
        with sem:
            r = _BL_HTTP.get(url, headers={"accept": "application/rdap+json"}, timeout=15)
        if r.status_code != 429:
            break
        # Registry rate limit: back off (honour Retry-After when it is small) and try again.
        try:
            wait = min(8.0, float(r.headers.get("Retry-After") or 0)) or (1.5 * (attempt + 1))
        except ValueError:
            wait = 1.5 * (attempt + 1)
        time.sleep(wait)
    if r.status_code == 404:
        return {"status": "not_found", "error": "Not registered (RDAP 404)"}
    if r.status_code == 429:
        return {"status": "error", "error": "RDAP rate limited (HTTP 429), retry later"}
    if not r.ok:
        return {"status": "error", "error": f"RDAP HTTP {r.status_code}"}
    j = r.json()
    ev = {str(e.get("eventAction", "")).lower(): e.get("eventDate") for e in (j.get("events") or []) if isinstance(e, dict)}
    created = _age_parse_date(ev.get("registration") or "")
    expires = _age_parse_date(ev.get("expiration") or "")
    registrar = ""
    for ent in j.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            for row in ((ent.get("vcardArray") or [None, []])[1] or []):
                if isinstance(row, list) and len(row) >= 4 and row[0] == "fn":
                    registrar = str(row[3])
            break
    if not created:
        return {"status": "no_created", "expires": expires, "registrar": registrar}
    return {"status": "ok", "created": created, "expires": expires, "registrar": registrar,
            "source": "RDAP (" + urlparse(base).netloc + ")"}


def _domain_age(domain: str) -> dict:
    now = datetime.now(timezone.utc)
    res: dict = {}
    fast_done = False
    if domain.rsplit(".", 1)[-1] in _FAST_WHOIS_TLDS:
        try:
            w = _age_via_whois(domain)
            if w.get("status") in ("ok", "not_found"):
                res, fast_done = w, True
        except Exception:
            pass
    if not fast_done:
        try:
            res = _age_via_rdap(domain)
        except Exception as exc:
            res = {"status": "error", "error": f"RDAP: {str(exc)[:80]}"}
    if not fast_done and res.get("status") in ("no_rdap", "no_created", "error"):
        try:
            w = _age_via_whois(domain)
            if w.get("status") in ("ok", "not_found") or res.get("status") == "no_rdap":
                if w.get("status") == "ok" and not w.get("registrar") and res.get("registrar"):
                    w["registrar"] = res["registrar"]
                res = w
        except Exception as exc:
            if res.get("status") == "no_rdap":
                res = {"status": "error", "error": f"WHOIS: {str(exc)[:80]}"}
    if res.get("status") != "ok":
        return {"checked": True, "status": "not_found" if res.get("status") == "not_found" else "error",
                "error": res.get("error") or "Creation date not published by this registry"}
    created, expires = res["created"], res.get("expires")
    return {
        "checked": True,
        "status": "ok",
        "created": created.date().isoformat(),
        "age_days": max(0, (now - created).days),
        "age_text": _age_text(created, now),
        "expires": expires.date().isoformat() if expires else "",
        "expires_in_days": (expires - now).days if expires else None,
        "registrar": res.get("registrar", ""),
        "source": res.get("source", ""),
    }


@app.post("/api/bulk-blocklist-age")
async def bulk_blocklist_age(request: Request):
    try:
        data = await request.json()
    except Exception:
        data = dict(await request.form())
    if not isinstance(data, dict):
        return JSONResponse({"ok": False, "error": "Invalid request."}, status_code=400)

    mode = str(data.get("mode") or "both").lower()
    do_bl = mode in ("both", "blocklist")
    do_age = mode in ("both", "age")
    check_ips = str(data.get("check_ips", "true")).lower() != "false"
    do_email = str(data.get("check_email", "false")).lower() == "true"
    stream = str(data.get("stream", "false")).lower() == "true"
    try:
        concurrency = max(1, min(int(data.get("concurrency") or 20), 50))
    except (TypeError, ValueError):
        concurrency = 20

    seen, domains = set(), []
    for line in str(data.get("domains_text") or "").replace(",", "\n").replace(";", "\n").splitlines():
        root, _ = extract_root_and_sub(line)
        if root and "." in root and re.fullmatch(r"[a-z0-9.-]+", root) and root not in seen:
            seen.add(root)
            domains.append(root)
    if not domains:
        return JSONResponse({"ok": False, "error": "No valid domains provided."}, status_code=400)
    if len(domains) > 5000:
        return JSONResponse({"ok": False, "error": "Max 5000 domains per run."}, status_code=400)

    lists_meta = {
        "domain": [{"name": l["name"], "zone": l["zone"]} for l in BL_DOMAIN_LISTS],
        "ip": [{"name": l["name"], "zone": l["zone"]} for l in BL_IP_LISTS],
    }

    def _summary(results: list[dict]) -> dict:
        warn = ""
        if any(r.get("bl", {}).get("refused") for r in results):
            names = sorted({x["list"] for r in results for x in (r.get("bl", {}).get("refused") or [])})
            warn = (
                f"{', '.join(names)} refused the query (this PC/server uses a shared or public DNS resolver). "
                "Results come from the other lists; affected domains show 'not checked: ...' under their status. "
                + ("A free Spamhaus DQS key (SPAMHAUS_DQS_KEY setting) fixes Spamhaus."
                   if not SPAMHAUS_DQS_KEY and any("Spamhaus" in n for n in names) else "")
            )
        return {
            "ok": True,
            "mode": mode,
            "total": len(results),
            "listed": sum(1 for r in results if r.get("bl", {}).get("status") == "listed"),
            "clean": sum(1 for r in results if r.get("bl", {}).get("status") == "clean"),
            "unknown": sum(1 for r in results if r.get("bl", {}).get("status") == "unknown"),
            "age_found": sum(1 for r in results if r.get("age", {}).get("status") == "ok"),
            "email_issues": sum(1 for r in results if r.get("email") and r["email"].get("grade") != "good"),
            "resolver_warning": warn,
            "lists": lists_meta,
        }

    def _age_safe(dom: str) -> dict:
        try:
            return _domain_age(dom)
        except Exception as exc:
            return {"checked": True, "status": "error", "error": str(exc)[:120]}

    def _iter_rows():
        """Yields (idx, row) as each domain finishes. Blocklist and age for a domain run in parallel."""
        ctx = _BlRunCtx(dns_workers=min(96, max(32, concurrency * 4)))
        age_pool = ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="bl-age") if do_age else None
        dom_pool = ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="bl-dom")

        def _one(idx: int, dom: str) -> tuple[int, dict]:
            row: dict = {"domain": dom, "idx": idx}
            age_fut = age_pool.submit(_age_safe, dom) if age_pool else None
            if do_bl:
                try:
                    row["bl"] = _bl_check_domain(dom, check_ips, ctx)
                except Exception as exc:
                    row["bl"] = {"checked": True, "status": "unknown", "listings": [], "refused": [], "lists_checked": 0,
                                 "errors": [{"list": "-", "target": dom, "error": str(exc)[:120]}], "ips": [], "listed_count": 0}
            if do_email:
                try:
                    row["email"] = _email_auth(dom, ctx)
                except Exception as exc:
                    row["email"] = {"checked": True, "grade": "error", "issues": [f"Lookup failed: {str(exc)[:80]}"], "errors": [str(exc)[:120]]}
            if age_fut:
                try:
                    row["age"] = age_fut.result(timeout=90)
                except Exception as exc:
                    row["age"] = {"checked": True, "status": "error", "error": f"Timed out: {str(exc)[:80]}"}
            return idx, row

        try:
            futs = [dom_pool.submit(_one, i, d) for i, d in enumerate(domains)]
            for fut in as_completed(futs):
                yield fut.result()
        finally:
            dom_pool.shutdown(wait=False, cancel_futures=True)
            if age_pool:
                age_pool.shutdown(wait=False, cancel_futures=True)
            ctx.close()

    if stream:
        def _ndjson():
            started = time.time()
            yield json.dumps({"type": "start", "total": len(domains), "mode": mode, "lists": lists_meta}) + "\n"
            results: list[dict] = []
            for _idx, row in _iter_rows():
                results.append(row)
                yield json.dumps({"type": "row", "done": len(results), "total": len(domains), "row": row}) + "\n"
            summ = _summary(results)
            summ.update({"type": "done", "elapsed_sec": round(time.time() - started, 1)})
            yield json.dumps(summ) + "\n"

        return StreamingResponse(_ndjson(), media_type="application/x-ndjson",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    def _run_all() -> list[dict]:
        rows = sorted(_iter_rows(), key=lambda t: t[0])
        return [r for _, r in rows]

    results = await asyncio.to_thread(_run_all)
    out = _summary(results)
    out["results"] = results
    return out


# =============================================================================
# Tab 19: direct IP blocklist check (paste IPs / CIDR ranges, no domain needed)
# =============================================================================
_BL_IP_MAX = 2048


def _bl_parse_ips(text: str) -> tuple[list[str], list[str]]:
    """Single IPv4s and CIDR ranges (/22 or smaller) -> unique public IPv4 list, plus skipped entries."""
    import ipaddress
    ips, seen, skipped = [], set(), []
    # Pick IPs / CIDRs out of any pasted text (spreadsheet rows, logs, MXToolbox output...); other words are ignored.
    for tok in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![\d.]*\d)", str(text or "")):
        try:
            if "/" in tok:
                net = ipaddress.IPv4Network(tok, strict=False)
                if net.num_addresses > 1024:
                    skipped.append(f"{tok} (range too big, max /22)")
                    continue
                cand = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
            else:
                cand = [str(ipaddress.IPv4Address(tok))]
        except ValueError:
            skipped.append(f"{tok} (not an IPv4 address)")
            continue
        for ip in cand:
            if ip in seen:
                continue
            if not ipaddress.IPv4Address(ip).is_global:
                skipped.append(f"{ip} (private/reserved, never listed)")
                seen.add(ip)
                continue
            seen.add(ip)
            ips.append(ip)
    return ips, skipped


def _bl_ptr(ip: str) -> str:
    try:
        return _bl_socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def _bl_fcrdns(ip: str, ptr: str) -> str:
    """Forward-confirmed reverse DNS: does the PTR hostname resolve back to this IP? ok|mismatch|no_ptr|error."""
    if not ptr:
        return "no_ptr"
    state, ips = _bl_dns_a(ptr)
    if state == "found":
        return "ok" if ip in ips else "mismatch"
    return "mismatch" if state == "nxdomain" else "error"


_ASN_NAMES: dict = {}


def _bl_asn(ip: str) -> dict:
    """Who owns the IP: ASN, network name, prefix and country (Team Cymru IP-to-ASN over DNS)."""
    rev = ".".join(reversed(ip.split(".")))
    out = {"asn": "", "name": "", "prefix": "", "country": ""}
    try:
        recs = [a.get("data", "") for a in _bl_doh(f"{rev}.origin.asn.cymru.com", "TXT") if a.get("type") == 16]
        if not recs:
            return out
        parts = [p.strip() for p in recs[0].strip('"').split("|")]
        asn = parts[0].split()[0] if parts and parts[0] else ""
        out.update(asn=asn, prefix=parts[1] if len(parts) > 1 else "", country=parts[2] if len(parts) > 2 else "")
        if asn:
            if asn not in _ASN_NAMES:
                nr = [a.get("data", "") for a in _bl_doh(f"AS{asn}.asn.cymru.com", "TXT") if a.get("type") == 16]
                np = [p.strip() for p in nr[0].strip('"').split("|")] if nr else []
                _ASN_NAMES[asn] = np[4] if len(np) > 4 else ""
            out["name"] = _ASN_NAMES[asn]
    except Exception:
        pass
    return out


SENDERSCORE_REPORT_URL = "https://senderscore.org/assess/get-your-score/report/?lookup={ip}&authenticated=true"


# senderscore.org rate-limits automated lookups (HTTP 403). Scores are therefore fetched by ONE background
# worker, one IP at a time with a pause between requests; after a 403 it waits (longer each time) and then
# carries on. Results are saved to disk so each IP is fetched at most once a day.
_SS_SEM = threading.Semaphore(1)
_SS_STATE = {"blocked_until": 0.0, "gap": 10.0, "block_sec": 15 * 60, "last_fetch": 0.0}
_SS_GAP_MIN, _SS_GAP_MAX = 10.0, 60.0
_SS_BLOCK_MIN, _SS_BLOCK_MAX = 15 * 60, 60 * 60
_SS_CACHE: dict = {}                       # ip -> (fetched_at, result)
_SS_CACHE_TTL = 24 * 3600
_SS_CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "senderscore_cache.json")
_SS_QUEUE: list = []                       # IPs waiting for a score, in order
_SS_ERRORS: dict = {}                      # ip -> last failed result (non rate-limit errors)
_SS_LOCK = threading.Lock()
_SS_WORKER = {"thread": None}
_SS_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
}


def _ss_load_cache() -> None:
    try:
        with open(_SS_CACHE_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f)
        now = time.time()
        for ip, item in (raw or {}).items():
            if isinstance(item, list) and len(item) == 2 and now - float(item[0]) < _SS_CACHE_TTL:
                _SS_CACHE[ip] = (float(item[0]), item[1])
    except Exception:
        pass


def _ss_save_cache() -> None:
    try:
        with _SS_LOCK:
            snap = {ip: [t, r] for ip, (t, r) in _SS_CACHE.items()}
        tmp = _SS_CACHE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(snap, f)
        os.replace(tmp, _SS_CACHE_FILE)
    except Exception:
        pass


_ss_load_cache()


def _ss_cached(ip: str):
    hit = _SS_CACHE.get(ip)
    if hit and time.time() - hit[0] < _SS_CACHE_TTL:
        r = dict(hit[1])
        r["checked_at"] = int(hit[0])
        return r
    return None


def _ss_worker_loop() -> None:
    while True:
        with _SS_LOCK:
            if not _SS_QUEUE:
                _SS_WORKER["thread"] = None
                return
            ip = _SS_QUEUE[0]
        wait = max(_SS_STATE["blocked_until"] - time.time(),
                   _SS_STATE["last_fetch"] + _SS_STATE["gap"] - time.time())
        if wait > 0:
            time.sleep(min(wait, 5))
            continue
        res = _senderscore_web(ip)
        _SS_STATE["last_fetch"] = time.time()
        if res["status"] == "blocked":
            # Respect the block: wait, then try the same IP again. Slow down for good measure.
            _SS_STATE["gap"] = min(_SS_GAP_MAX, _SS_STATE["gap"] * 2)
            _SS_STATE["block_sec"] = min(_SS_BLOCK_MAX, _SS_STATE["block_sec"] * 2)
            continue
        _SS_STATE["block_sec"] = max(_SS_BLOCK_MIN, _SS_STATE["block_sec"] * 0.75)
        with _SS_LOCK:
            if _SS_QUEUE and _SS_QUEUE[0] == ip:
                _SS_QUEUE.pop(0)
            if res["status"] in ("ok", "none"):
                _SS_CACHE[ip] = (time.time(), dict(res))
                _SS_ERRORS.pop(ip, None)
            else:
                _SS_ERRORS[ip] = res
        if res["status"] in ("ok", "none"):
            _ss_save_cache()


def _ss_enqueue(ips: list) -> None:
    with _SS_LOCK:
        for ip in ips:
            if ip not in _SS_QUEUE and _ss_cached(ip) is None:
                _SS_ERRORS.pop(ip, None)
                _SS_QUEUE.append(ip)
        if _SS_QUEUE and _SS_WORKER["thread"] is None:
            t = threading.Thread(target=_ss_worker_loop, name="senderscore-worker", daemon=True)
            _SS_WORKER["thread"] = t
            t.start()


def _ss_status(ip: str) -> dict:
    """Current Sender Score state for one IP: cached score, queued (with position) or last error."""
    hit = _ss_cached(ip)
    if hit:
        return hit
    url = SENDERSCORE_REPORT_URL.format(ip=ip)
    base = {"score": None, "report_url": url, "rating": "", "volume_tier": "", "trend_30d": [], "change_30d": None}
    with _SS_LOCK:
        pos = _SS_QUEUE.index(ip) + 1 if ip in _SS_QUEUE else 0
        err = _SS_ERRORS.get(ip)
    if pos:
        eta = int(max(0, _SS_STATE["blocked_until"] - time.time()) + pos * (_SS_STATE["gap"] + 2))
        paused = time.time() < _SS_STATE["blocked_until"]
        return {**base, "status": "queued", "position": pos, "eta_sec": eta, "paused": paused,
                "note": ("senderscore.org asked us to slow down; resuming automatically" if paused
                         else f"Queued #{pos}, fetching one IP every ~{int(_SS_STATE['gap'])}s")}
    if err:
        return dict(err)
    return {**base, "status": "error", "note": "Not fetched yet"}


def _senderscore(ip: str) -> dict:
    """Validity Sender Score (0-100) for the IP table: the saved score if we have one, else queue it.
    Never blocks the blocklist check."""
    hit = _ss_cached(ip)
    if hit:
        return hit
    _ss_enqueue([ip])
    return _ss_status(ip)


def _senderscore_web(ip: str) -> dict:
    url = SENDERSCORE_REPORT_URL.format(ip=ip)
    out = {"score": None, "status": "error", "note": "", "report_url": url, "rating": "", "volume_tier": "",
           "trend_30d": [], "change_30d": None, "source": "senderscore.org"}
    if time.time() < _SS_STATE["blocked_until"]:
        out.update(status="blocked", note="senderscore.org is rate-limiting automatic lookups")
        return out
    try:
        with _SS_SEM:
            r = _BL_HTTP.get(url, headers=_SS_HEADERS, timeout=20)
            if r.status_code in (403, 429):
                _SS_STATE["blocked_until"] = time.time() + _SS_STATE["block_sec"]
        if r.status_code in (403, 429):
            out.update(status="blocked", note="senderscore.org is rate-limiting automatic lookups")
            return out
        if r.status_code != 200:
            out["note"] = f"senderscore.org HTTP {r.status_code}"
            return out
        html = r.text
    except Exception as exc:
        out["note"] = f"senderscore.org unreachable: {str(exc)[:80]}"
        return out
    m = re.search(r"ssData\.senderscore\s*=\s*(\d+)", html)
    if not m:
        out["note"] = "Score not found on the report page"
        return out
    score = int(m.group(1))
    s = lambda k: (re.search(r"ssData\.%s\s*=\s*'([^']*)'" % k, html) or [None, ""])[1]
    out["rating"] = s("rating")
    out["volume_tier"] = s("volume_tier")
    try:
        tm = re.search(r"ssData\.ss_trend\s*=\s*(\[.*?\]);", html, re.S)
        trend = [int(p["value"]) for p in json.loads(tm.group(1))] if tm else []
    except Exception:
        trend = []
    out["trend_30d"] = trend
    if len(trend) >= 2:
        out["change_30d"] = trend[-1] - trend[0]
    if score == 0 and out["volume_tier"].upper() == "INSUFFICIENT":
        out.update(status="none", note="No score: not enough mail volume from this IP to be scored")
        return out
    out.update(score=score, status="ok")
    return out


def _senderscore_dns(ip: str) -> dict:
    """DNS zone: <rev-ip>.score.senderscore.com -> 127.0.4.<score>. 127.255.255.x means refused."""
    rev = ".".join(reversed(ip.split(".")))
    out = {"score": None, "status": "error", "note": "", "report_url": SENDERSCORE_REPORT_URL.format(ip=ip),
           "rating": "", "volume_tier": "", "trend_30d": [], "change_30d": None, "source": "dns"}
    state, answers = _bl_dns_a(f"{rev}.score.senderscore.com")
    if state == "nxdomain":
        out.update(status="none", note="No score (IP sends too little mail to be scored)")
        return out
    if state != "found":
        out["note"] = f"Lookup failed: {(answers or ['error'])[0]}"
        return out
    for a in answers:
        if a.startswith("127.255.255."):
            out.update(status="refused", note="Sender Score refused the DNS query (resolver not allowed); open the report link")
            return out
        if a.startswith("127.0.4."):
            try:
                out.update(score=int(a.rsplit(".", 1)[1]), status="ok", note="")
                return out
            except ValueError:
                pass
    out["note"] = f"Unexpected answer: {', '.join(answers)[:60]}"
    return out


def _bl_check_ip(ip: str, ctx: _BlRunCtx) -> dict:
    rev = ".".join(reversed(ip.split(".")))
    ptr_fut = ctx.lookup(("PTR", ip), _bl_ptr, ip)
    ss_fut = ctx.lookup(("SS", ip), _senderscore, ip)
    asn_fut = ctx.lookup(("ASN", ip), _bl_asn, ip)
    all_lists = BL_IP_LISTS + BL_IP_LISTS_EXTRA
    futs = [(lst, ctx.lookup(("BL", f"{rev}.{_bl_zone(lst)}"), _bl_dns_a, f"{rev}.{_bl_zone(lst)}")) for lst in all_lists]
    listings, network, refused, errors, policy, clean_on, extra_errors = [], [], [], [], [], [], []
    answered, failed_names = 0, []
    for lst, fut in futs:
        try:
            state, answers = fut.result(timeout=20)
        except Exception as exc:
            state, answers = "error", [str(exc)[:60] or "timeout"]
        if state == "nxdomain":
            clean_on.append(lst["name"])
            answered += 1
            continue
        if state == "error" or (lst.get("extra") and state == "found" and any(not a.startswith("127.") for a in answers)):
            err = {"list": lst["name"], "error": (answers or ["lookup failed"])[0]}
            (extra_errors if lst.get("extra") else errors).append(err)
            failed_names.append(lst["name"])
            continue
        res_state, code, meaning = _bl_interpret(lst, answers)
        item = {"list": lst["name"], "zone": lst["zone"], "code": code, "meaning": meaning, "delist": lst.get("delist", "")}
        if res_state in ("refused", "invalid"):
            failed_names.append(lst["name"])
        else:
            answered += 1
        if res_state == "listed":
            listings.append(item)
        elif res_state == "network":
            network.append(item)
        elif res_state == "policy":
            policy.append(item)
        elif res_state == "refused":
            (extra_errors if lst.get("extra") else refused).append(
                {"list": lst["name"], "error": meaning} if lst.get("extra") else item)
        else:
            (extra_errors if lst.get("extra") else errors).append({"list": lst["name"], "error": meaning})
    listings.sort(key=lambda x: x.get("list", ""))
    network.sort(key=lambda x: x.get("list", ""))
    try:
        ptr = ptr_fut.result(timeout=15)
    except Exception:
        ptr = ""
    try:
        fcrdns = _bl_fcrdns(ip, ptr)
    except Exception:
        fcrdns = "error"
    try:
        asn = asn_fut.result(timeout=15)
    except Exception:
        asn = {"asn": "", "name": "", "prefix": "", "country": ""}
    try:
        sscore = ss_fut.result(timeout=150)
    except Exception as exc:
        sscore = {"score": None, "status": "error", "note": f"Lookup failed: {str(exc)[:60] or 'timeout'}",
                  "report_url": SENDERSCORE_REPORT_URL.format(ip=ip), "rating": "", "volume_tier": "",
                  "trend_30d": [], "change_30d": None}
    settled, not_checked = _bl_settle(answered, failed_names, len(all_lists))
    if listings:
        status = "listed"          # this IP itself is listed
    elif network:
        status = "network"         # only its range / provider network is listed (UCEPROTECT L2/L3, 0spam NBL)
    else:
        status = settled
    return {
        "ip": ip, "ptr": ptr, "fcrdns": fcrdns, "asn": asn, "status": status,
        "listed_count": len(listings), "network_count": len(network), "senderscore": sscore,
        "listings": listings, "network": network, "policy": policy, "refused": refused,
        "errors": errors + extra_errors, "not_checked": not_checked,
        "clean_on": clean_on, "lists_checked": len(all_lists),
        "mxtoolbox_url": _MXT.format(ip=ip),
    }


@app.post("/api/bulk-ip-blocklist")
async def bulk_ip_blocklist(request: Request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    if not isinstance(data, dict):
        return JSONResponse({"ok": False, "error": "Invalid request."}, status_code=400)
    ips, skipped = _bl_parse_ips(data.get("ips_text") or "")
    if not ips:
        return JSONResponse({"ok": False, "error": "No valid public IPv4 addresses provided.", "skipped": skipped[:200]}, status_code=400)
    if len(ips) > _BL_IP_MAX:
        return JSONResponse({"ok": False, "error": f"Max {_BL_IP_MAX} IPs per run ({len(ips)} given)."}, status_code=400)
    try:
        concurrency = max(1, min(int(data.get("concurrency") or 20), 50))
    except (TypeError, ValueError):
        concurrency = 20

    def _run() -> list[dict]:
        ctx = _BlRunCtx(dns_workers=min(96, max(32, concurrency * 4)))
        pool = ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="bl-ip")
        try:
            return list(pool.map(lambda ip: _bl_check_ip(ip, ctx), ips))
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            ctx.close()

    results = await asyncio.to_thread(_run)
    warn = ""
    if any(r["refused"] for r in results):
        names = sorted({x["list"] for r in results for x in r["refused"]})
        warn = (f"{', '.join(names)} refused the query (this server uses a shared / public DNS resolver). "
                "Results come from the other lists; those IPs show 'not checked: ...' under their status."
                + ("" if SPAMHAUS_DQS_KEY or not any("Spamhaus" in n for n in names) else
                   " Add a free Spamhaus DQS key as the SPAMHAUS_DQS_KEY setting to check Spamhaus too."))
    return {
        "ok": True,
        "total": len(results),
        "listed": sum(1 for r in results if r["status"] == "listed"),
        "clean": sum(1 for r in results if r["status"] == "clean"),
        "unknown": sum(1 for r in results if r["status"] == "unknown"),
        "network": sum(1 for r in results if r["status"] == "network"),
        "spamhaus_dqs": bool(SPAMHAUS_DQS_KEY),
        "skipped": skipped[:200],
        "resolver_warning": warn,
        "lists": [{"name": l["name"], "zone": l["zone"]} for l in BL_IP_LISTS + BL_IP_LISTS_EXTRA],
        "results": results,
    }


@app.post("/api/senderscore/status")
async def senderscore_status(request: Request):
    """Polled by Tab 19: current Sender Score for each IP (saved score, queue position, or error).
    Pass requeue=true to retry IPs whose last lookup failed."""
    try:
        data = await request.json()
    except Exception:
        data = {}
    ips, _ = _bl_parse_ips("\n".join(str(x) for x in (data.get("ips") or [])[:_BL_IP_MAX]))
    # IPs the server has never seen (e.g. after a restart/redeploy wiped the queue) are queued again automatically;
    # IPs whose last lookup failed are retried only when asked (requeue=true).
    retry_failed = str(data.get("requeue", "")).lower() == "true"
    with _SS_LOCK:
        todo = [ip for ip in ips if retry_failed or ip not in _SS_ERRORS]
    _ss_enqueue(todo)
    now = time.time()
    with _SS_LOCK:
        queue_len = len(_SS_QUEUE)
    return {
        "ok": True,
        "results": {ip: _ss_status(ip) for ip in ips},
        "queue_len": queue_len,
        "paused_for_sec": int(max(0, _SS_STATE["blocked_until"] - now)),
        "gap_sec": int(_SS_STATE["gap"]),
    }


# =============================================================================
# Tab 19: read each domain's homepage (title, description, headings, text) so the
# browser can work out the industry vertical when the domain name has no keyword.
# =============================================================================
import urllib3 as _vs_urllib3
from html.parser import HTMLParser as _VsHTMLParser

_vs_urllib3.disable_warnings(_vs_urllib3.exceptions.InsecureRequestWarning)
_VS_HTTP = _bl_make_http()
_VS_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
    "Accept-Language": "en-US,en;q=0.8",
}
_VS_MAX_BYTES = 400_000
_VS_BLOCKED_RE = re.compile(
    r"^(access denied|bot or not\??|just a moment\.*|attention required!?.*|error: the request could not be satisfied|"
    r"403 forbidden|forbidden|request rejected|are you a robot\??|security check.*|pardon our interruption|"
    r"verify you are human|captcha|ddos-guard|blocked)$",
    re.I,
)
_VS_PARKED_RE = re.compile(
    r"(this domain (name )?(is|may be) for sale|buy this domain|domain (is )?parked|parked (free|domain)|"
    r"make an offer on this domain|domain for sale|is available for purchase|sedoparking|parkingcrew|"
    r"bodis\.com|dan\.com|afternic|hugedomains|related searches|this webpage was generated by the domain owner)",
    re.I,
)


class _VsPageParser(_VsHTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.heads, self.text, self.meta = [], [], [], {}
        self._skip = 0
        self._in = None
        self._len = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript", "svg", "template"):
            self._skip += 1
        elif tag in ("title", "h1", "h2"):
            self._in = tag
        elif tag == "meta":
            a = {k.lower(): (v or "") for k, v in attrs}
            key = (a.get("name") or a.get("property") or "").lower()
            if key in ("description", "keywords", "og:title", "og:description", "og:site_name") and a.get("content"):
                self.meta[key] = a["content"][:500]

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "svg", "template"):
            self._skip = max(0, self._skip - 1)
        elif tag == self._in:
            self._in = None

    def handle_data(self, data):
        if self._skip:
            return
        t = " ".join(data.split())
        if not t:
            return
        if self._in == "title":
            self.title.append(t)
        elif self._in in ("h1", "h2") and len(self.heads) < 12:
            self.heads.append(t[:150])
        if self._len < 5000:
            self.text.append(t)
            self._len += len(t) + 1


def _vs_fetch_site(domain: str) -> dict:
    out = {"domain": domain, "ok": False}
    last_err = ""
    for url in (f"https://{domain}/", f"https://www.{domain}/", f"http://{domain}/"):
        for verify in (True, False):
            try:
                resp = _VS_HTTP.get(url, headers=_VS_HEADERS, timeout=(5, 8), allow_redirects=True,
                                    stream=True, verify=verify)
                try:
                    ctype = (resp.headers.get("content-type") or "").lower()
                    if "html" not in ctype and "text" not in ctype and ctype:
                        last_err = f"Not a web page ({ctype.split(';')[0]})"
                        break
                    raw = b""
                    for chunk in resp.iter_content(32768):
                        raw += chunk
                        if len(raw) >= _VS_MAX_BYTES:
                            break
                finally:
                    resp.close()
                enc = resp.encoding if resp.encoding and resp.encoding.lower() != "iso-8859-1" else "utf-8"
                page = raw.decode(enc, errors="replace")
                p = _VsPageParser()
                try:
                    p.feed(page)
                except Exception:
                    pass
                body = " ".join(p.text)
                title = " ".join(p.title).strip()
                if resp.status_code in (401, 403, 429, 503) and len(body) < 2500 or _VS_BLOCKED_RE.match(title):
                    out.update({"status": resp.status_code, "title": title[:300], "blocked": True,
                                "error": f"Website blocks automated reading (HTTP {resp.status_code}{', ' + title[:60] if title else ''})"})
                    return out
                out.update({
                    "ok": True,
                    "status": resp.status_code,
                    "final_url": resp.url,
                    "title": " ".join(p.title)[:300],
                    "description": p.meta.get("description") or p.meta.get("og:description") or "",
                    "keywords": p.meta.get("keywords", ""),
                    "site_name": p.meta.get("og:site_name") or p.meta.get("og:title") or "",
                    "headings": p.heads,
                    "text": body[:5000],
                    "parked": bool(_VS_PARKED_RE.search(" ".join(p.title) + " " + body[:3000] + " " + resp.url)),
                })
                return out
            except requests.exceptions.SSLError as exc:
                last_err = f"SSL error: {str(exc)[:120]}"
                continue  # retry the same URL without certificate checks (read-only)
            except requests.exceptions.RequestException as exc:
                name = type(exc).__name__
                last_err = {"ConnectTimeout": "Timed out", "ReadTimeout": "Timed out",
                            "ConnectionError": "Site not reachable"}.get(name, f"{name}: {str(exc)[:120]}")
                break
    out["error"] = last_err or "Site not reachable"
    return out


@app.post("/api/domain-site-text")
async def domain_site_text(request: Request):
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid request."}, status_code=400)
    raw = data.get("domains") if isinstance(data, dict) else None
    if not isinstance(raw, list):
        return JSONResponse({"ok": False, "error": "Send {\"domains\": [...]}"}, status_code=400)
    seen, domains = set(), []
    for item in raw:
        root, _ = extract_root_and_sub(str(item or ""))
        if root and "." in root and re.fullmatch(r"[a-z0-9.-]+", root) and root not in seen:
            seen.add(root)
            domains.append(root)
    if not domains:
        return JSONResponse({"ok": False, "error": "No valid domains."}, status_code=400)
    if len(domains) > 200:
        return JSONResponse({"ok": False, "error": "Max 200 domains per request."}, status_code=400)

    def _run() -> list[dict]:
        with ThreadPoolExecutor(max_workers=min(24, len(domains)), thread_name_prefix="vs-site") as pool:
            return list(pool.map(_vs_fetch_site, domains))

    return {"ok": True, "results": await asyncio.to_thread(_run)}
