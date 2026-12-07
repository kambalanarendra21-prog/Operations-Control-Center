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
from urllib.parse import urlencode, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

import boto3
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from fastapi import FastAPI, Request, Form, UploadFile, File
from fastapi.responses import HTMLResponse, StreamingResponse, JSONResponse
from fastapi.templating import Jinja2Templates

app = FastAPI(title="Operations Control Center")
templates = Jinja2Templates(directory="templates")


@app.middleware("http")
async def json_to_form_bridge(request: Request, call_next):
    ctype = (request.headers.get("content-type") or "").lower()
    json_native_paths = {"/api/bulk-auto-renew", "/api/s3-deploy", "/api/bulk-site-check"}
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
    "renew", "sitecheck", "sesreports",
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
            last_status TEXT NOT NULL DEFAULT 'Pending'
        )
    """)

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


def create_session(api_token: str) -> requests.Session:
    return build_resilient_session({
        "Authorization": f"Bearer {api_token.strip()}",
        "Content-Type": "application/json",
    })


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


def get_zone_cached(session: requests.Session, domain: str, cache: dict) -> Tuple[Optional[str], str]:
    clean = domain.strip().rstrip(".").lower()
    if clean in cache:
        return cache[clean]

    try:
        r = session.get(
            "https://api.cloudflare.com/client/v4/zones",
            params={"name": clean, "per_page": 50},
            timeout=TIMEOUT,
        ).json()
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
                return True, f"No {rtype_up} found on {name}"
            deleted = 0
            for rec in existing:
                if content and content.strip() and _normalize_txt_content(rec.get("content", "")) != _normalize_txt_content(content):
                    continue
                dr = session.delete(f"{url}/{rec['id']}", timeout=TIMEOUT).json()
                if dr.get("success"):
                    deleted += 1
            return True, f"Deleted {deleted} {rtype_up} ({name})"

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
            "expires_in": expires_in,
            "email": data.get("email", ""),
            "scope": data.get("scope", ""),
        }
    except Exception as e:
        return {"ok": False, "error": str(e)[:80]}


@app.post("/api/accounts")
async def list_cf_accounts(request: Request, api_token: str = Form(""), cf_key_id: str = Form("")):
    user, _ = check_tab_permission(request)
    sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    token = (sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    if not token:
        return {"success": False, "error": "Missing Cloudflare API Token"}
    try:
        s = create_session(token)
        r = s.get("https://api.cloudflare.com/client/v4/accounts", params={"per_page": 50}, timeout=TIMEOUT).json()
        if not r.get("success"):
            err_msg = (r.get("errors") or [{}])[0].get("message", "Failed to load accounts")
            return {"success": False, "error": err_msg}
        accounts = [{"id": a["id"], "name": a["name"]} for a in r.get("result", [])]
        return {"success": True, "accounts": accounts}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ==========================================
# TAB 1: BULK DNS (UNLIMITED + DELETE SPECIFIED RECORDS)
# ==========================================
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
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="dns", require_write=(dry_run != "true"))
    sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    cf_token = (sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    if not cf_token:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare API Token'})}\n\n"
        return sse_response(err_stream())

    domains = [d.strip().lower() for d in domains_text.splitlines() if d.strip()]
    is_proxied = proxied == "true"
    is_dry_run = dry_run == "true"
    prio_val = int(priority) if priority.strip().isdigit() else None
    delay_sec = max(0, min(int(request_delay_ms or 0), 5000)) / 1000.0
    try:
        spec_rules = [r for r in json.loads(specified_delete_json or "[]") if (r.get("type") or "").strip()]
    except Exception:
        spec_rules = []

    if action == "delete_specified" and not spec_rules:
        async def err_spec():
            yield f"data: {json.dumps({'error': 'Add at least one DNS record specification to delete.'})}\n\n"
        return sse_response(err_spec())

    session = create_session(cf_token)
    cache = {}
    log_activity(user, "bulk_dns_run", "domains", str(len(domains)), f"action={action}, type={rtype}, name={name}")

    def work(idx: int, total: int, dom: str) -> dict:
        root, _ = extract_root_and_sub(dom)
        try:
            zone_id, acc = get_zone_cached(session, root, cache)
            if not zone_id:
                return {"index": idx, "total": total, "domain": dom, "account": "-", "target": f"{rtype} ({name})", "result": "CF Zone Not Found", "extra": "-", "ok": False}

            if action == "delete_specified":
                target_label = ", ".join(f"{r.get('type','').upper()} {r.get('name') or '@'}" for r in spec_rules)
                if is_dry_run:
                    return {
                        "index": idx, "total": total, "domain": dom, "account": acc,
                        "target": target_label,
                        "result": f"[DRY-RUN] Would delete {len(spec_rules)} specified rule(s) on {root}",
                        "extra": "Preview Only", "ok": True,
                    }

                results_msgs = []
                all_ok = True
                for rule in spec_rules:
                    r_t = (rule.get("type") or "TXT").strip().upper()
                    r_n = (rule.get("name") or "@").strip().replace("{domain}", root)
                    r_c = (rule.get("content") or "").strip().replace("{domain}", root)
                    ok_r, msg_r = manage_dns_record(session, zone_id, root, "delete", r_t, r_n, r_c)
                    results_msgs.append(msg_r)
                    all_ok = all_ok and ok_r

                if delay_sec > 0:
                    time.sleep(delay_sec)
                return {
                    "index": idx, "total": total, "domain": dom, "account": acc,
                    "target": target_label,
                    "result": " | ".join(results_msgs),
                    "extra": f"{len(spec_rules)} rule(s)",
                    "ok": all_ok,
                }

            if is_dry_run:
                return {
                    "index": idx, "total": total, "domain": dom, "account": acc,
                    "target": f"{rtype} ({name}) → {content or 'ALL'}",
                    "result": f"[DRY-RUN] Would {action} {rtype} on {root}",
                    "extra": f"SSL: {ssl_mode or 'unchanged'}", "ok": True,
                }

            ok, msg = manage_dns_record(session, zone_id, root, action, rtype, name, content, is_proxied, prio_val, ttl)
            extra = "-"
            if ok and ssl_mode:
                sr = session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/ssl", json={"value": ssl_mode}, timeout=TIMEOUT).json()
                extra = f"SSL: {ssl_mode}" if sr.get("success") else "SSL Failed"

            if delay_sec > 0:
                time.sleep(delay_sec)

            return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"{rtype} ({name})", "result": msg, "extra": extra, "ok": ok}
        except Exception as exc:
            return {"index": idx, "total": total, "domain": dom, "account": "-", "target": f"{rtype} ({name})", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

    return sse_response(run_parallel_stream(request, domains, work, concurrency=6))


# ==========================================
# TAB 2: CSV MULTI-RECORD UPLOAD (UNLIMITED + SMART SPF MERGE)
# ==========================================
@app.post("/api/bulk-csv")
async def bulk_csv(
    request: Request,
    csv_file: UploadFile = File(...),
    api_token: str = Form(""),
    cf_key_id: str = Form(""),
):
    user, _ = check_tab_permission(request, required_tab="csv", require_write=True)
    sec, _ = resolve_saved_key_secret(user, "cf", cf_key_id, {"token": api_token})
    cf_token = (sec.get("token") or api_token or "").strip() or DEFAULT_TOKEN
    if not cf_token:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare API Token'})}\n\n"
        return sse_response(err_stream())

    raw = (await csv_file.read()).decode("utf-8-sig")
    rows = [r for r in csv.DictReader(io.StringIO(raw)) if (r.get("domain") or "").strip()]
    session = create_session(cf_token)
    cache = {}
    log_activity(user, "bulk_csv_run", "csv_rows", str(len(rows)), csv_file.filename or "upload.csv")

    def work(idx: int, total: int, row: dict) -> dict:
        dom = (row.get("domain") or "").strip().lower()
        root, _ = extract_root_and_sub(dom)
        try:
            zone_id, acc = get_zone_cached(session, root, cache)
            if not zone_id:
                return {"index": idx, "total": total, "domain": dom, "account": "-", "target": "CSV Row", "result": "CF Zone Not Found", "extra": "-", "ok": False}

            act = (row.get("action") or "replace").strip().lower()
            rt = (row.get("type") or "A").strip().upper()
            nm = (row.get("name") or "@").strip()
            cnt = (row.get("content") or "").strip()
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

            if is_spf_row:
                ok, msg = smart_merge_spf_record(session, zone_id, root, nm, cnt, ttl_v)
                display_type = "TXT (SPF)"
            else:
                ok, msg = manage_dns_record(session, zone_id, root, act, rt, nm, cnt, prx, prio, ttl_v)
                display_type = rt

            extra = _apply_optional_csv_ssl(session, zone_id, ssl_v) if ok else "-"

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

    def work(idx: int, total: int, dom: str) -> dict:
        root, _ = extract_root_and_sub(dom)
        try:
            zone_id, acc = get_zone_cached(session, root, cache)
            if not zone_id:
                return {"index": idx, "total": total, "domain": dom, "account": "-", "target": "SSL/Cache", "result": "CF Zone Not Found", "extra": "-", "ok": False}

            updates = []
            ok_all = True
            if ssl_mode:
                r = session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/ssl", json={"value": ssl_mode}, timeout=TIMEOUT).json()
                updates.append(f"SSL={ssl_mode}" if r.get("success") else "SSL Err")
                ok_all = ok_all and r.get("success", False)
            if always_https:
                r = session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/always_use_https", json={"value": always_https}, timeout=TIMEOUT).json()
                updates.append(f"HTTPS={always_https}" if r.get("success") else "HTTPS Err")
            if auto_https_rewrites:
                r = session.patch(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/settings/automatic_https_rewrites", json={"value": auto_https_rewrites}, timeout=TIMEOUT).json()
                updates.append(f"Rewrites={auto_https_rewrites}" if r.get("success") else "Rewrites Err")
            if purge_cache == "true":
                r = session.post(f"https://api.cloudflare.com/client/v4/zones/{zone_id}/purge_cache", json={"purge_everything": True}, timeout=TIMEOUT).json()
                updates.append("Cache Purged" if r.get("success") else "Purge Err")

            return {"index": idx, "total": total, "domain": dom, "account": acc, "target": "Zone SSL/Cache", "result": ", ".join(updates) or "No Changes Selected", "extra": "-", "ok": ok_all}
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
                return {"index": idx, "total": total, "domain": root, "account": "-", "target": "Redirect", "result": "CF Zone Not Found", "extra": "-", "ok": False}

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
                return {"index": idx, "total": total, "domain": root, "account": "-", "target": "DNS Audit", "result": "CF Zone Not Found", "extra": "-", "ok": False}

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
    if not cf_token or not d_key or not account_id:
        async def err_stream():
            yield f"data: {json.dumps({'error': 'Missing Cloudflare Token, Target Account, or Dynadot API Key'})}\n\n"
        return sse_response(err_stream())

    domains = [d.strip().lower() for d in domains_text.splitlines() if d.strip()]
    custom_recs = json.loads(custom_records_json or "[]")
    session = create_session(cf_token)
    log_activity(user, "dynadot_sync_run", "domains", str(len(domains)), f"acc={account_id}")

    def work(idx: int, total: int, dom: str) -> dict:
        root, _ = extract_root_and_sub(dom)
        try:
            zr = session.get("https://api.cloudflare.com/client/v4/zones", params={"name": root}, timeout=TIMEOUT).json()
            if zr.get("success") and zr.get("result"):
                zones = zr["result"]
                active_zones = [z for z in zones if z.get("status") == "active"]
                z = active_zones[0] if active_zones else zones[0]
            else:
                cr = session.post(
                    "https://api.cloudflare.com/client/v4/zones",
                    json={"name": root, "account": {"id": account_id}, "jump_start": False, "type": "full"},
                    timeout=TIMEOUT,
                ).json()
                if not cr.get("success"):
                    err_msg = (cr.get("errors") or [{}])[0].get("message", "Zone Create Failed")
                    return {"index": idx, "total": total, "domain": root, "account": "-", "target": "CF Zone", "result": err_msg, "extra": "-", "ok": False}
                z = cr["result"]

            zone_id = z["id"]
            acc = z.get("account", {}).get("name", "-")
            ns_list = z.get("name_servers", [])

            if import_dynadot_dns == "true":
                dr = SHARED_HTTP.get(
                    "https://api.dynadot.com/api3.json",
                    params={"key": d_key, "command": "get_dns", "domain": root},
                    timeout=TIMEOUT,
                ).json()
                main_recs = dr.get("GetDnsResponse", {}).get("GetDns", {}).get("MainDomains", [])
                for m in main_recs:
                    if str(m.get("RecordType", "")).upper() == "A" and m.get("Value"):
                        manage_dns_record(session, zone_id, root, "add_if_missing", "A", "@", m["Value"], proxied=True)

            ns_params = {"key": d_key, "command": "set_ns", "domain": root}
            for i, ns in enumerate(ns_list):
                ns_params[f"ns{i}"] = ns
            ns_resp = SHARED_HTTP.get("https://api.dynadot.com/api3.json", params=ns_params, timeout=TIMEOUT).json()
            ns_ok = ns_resp.get("SetNsResponse", {}).get("Status") == "success"

            if dyna_renew in ("auto", "donot"):
                SHARED_HTTP.get(
                    "https://api.dynadot.com/api3.json",
                    params={"key": d_key, "command": "set_renew_option", "domain": root, "renew_option": dyna_renew},
                    timeout=TIMEOUT,
                )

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

            return {
                "index": idx, "total": total, "domain": root, "account": acc,
                "target": ", ".join(ns_list),
                "result": "Dynadot NS Synced → Cloudflare" if ns_ok else f"Dynadot NS Warning: {ns_resp}",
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
                return {"index": idx, "total": total, "domain": dom, "account": "-", "target": f"TXT ({sub})", "result": "CF Zone Not Found", "extra": "-", "ok": False}

            if pm_mode == "manual_txt":
                if not manual_txt_token.strip():
                    return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": "Missing Manual Google TXT Token", "extra": "-", "ok": False}
                ok, msg = manage_dns_record(session, zone_id, root, "add_if_missing", "TXT", sub, manual_txt_token.strip(), proxied=False)
                return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": msg, "extra": "-", "ok": ok}

            if not g_token:
                return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": "Missing Google OAuth Access Token", "extra": "-", "ok": False}

            g_headers = {"Authorization": f"Bearer {g_token}", "Content-Type": "application/json"}
            client = build_resilient_session(g_headers)

            v2_create_resp = client.post(
                "https://gmailpostmastertools.googleapis.com/v2/domains",
                params={"domainId": dom},
                json={},
                timeout=TIMEOUT,
            )
            if v2_create_resp.status_code == 400:
                v2_create_resp = client.post(
                    "https://gmailpostmastertools.googleapis.com/v2/domains",
                    json={"domainName": dom},
                    timeout=TIMEOUT,
                )

            v2_create = v2_create_resp.json() if v2_create_resp.text else {}
            v2_ok = (v2_create_resp.status_code in (200, 201, 409)) or ("name" in v2_create)
            v2_err_reason = v2_create.get("error", {}).get("message") or f"Postmaster HTTP {v2_create_resp.status_code}"

            txt_tok = v2_create.get("verificationToken") or ""
            current_state = str(v2_create.get("verificationState") or v2_create.get("permission") or "").upper()

            if v2_ok and not txt_tok:
                dom_info_resp = client.get(f"https://gmailpostmastertools.googleapis.com/v2/domains/{dom}", timeout=TIMEOUT)
                if dom_info_resp.text:
                    dom_info = dom_info_resp.json()
                    txt_tok = dom_info.get("verificationToken") or ""
                    current_state = str(dom_info.get("verificationState") or dom_info.get("permission") or current_state).upper()

            if not txt_tok:
                tr_resp = client.post(
                    "https://www.googleapis.com/siteVerification/v1/token",
                    json={"verificationMethod": "DNS_TXT", "site": {"type": "INET_DOMAIN", "identifier": dom}},
                    timeout=TIMEOUT,
                )
                tr = tr_resp.json() if tr_resp.text else {}
                txt_tok = tr.get("token", "")
                if not txt_tok and not v2_ok:
                    sv_err = tr.get("error", {}).get("message")
                    if sv_err:
                        v2_err_reason = f"{v2_err_reason} | SiteVer: {sv_err}"

            if not txt_tok:
                return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": v2_err_reason, "extra": "-", "ok": False}

            dns_ok, dns_msg = manage_dns_record(session, zone_id, root, "add_if_missing", "TXT", sub, txt_tok, proxied=False)
            if sub != "@":
                manage_dns_record(session, zone_id, root, "add_if_missing", "TXT", "@", txt_tok, proxied=False)

            if not dns_ok:
                return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": f"DNS TXT Failed: {dns_msg}", "extra": "-", "ok": False}

            if wait_sec > 0:
                time.sleep(wait_sec)

            v_ok = current_state in ("VERIFIED", "OWNER", "TENANT")
            v2_verified = v_ok
            err_msg = "Verification Pending"

            if v2_ok and not v2_verified:
                v2_ver_resp = client.post(f"https://gmailpostmastertools.googleapis.com/v2/domains/{dom}:verify", json={}, timeout=TIMEOUT)
                v2_ver = v2_ver_resp.json() if v2_ver_resp.text else {}
                if v2_ver_resp.status_code in (200, 204) and "error" not in v2_ver:
                    v2_verified = True
                    v_ok = True
                else:
                    err_msg = v2_ver.get("error", {}).get("message") or f"v2 Verify HTTP {v2_ver_resp.status_code}"

            vr_resp = client.post(
                "https://www.googleapis.com/siteVerification/v1/webResource?verificationMethod=DNS_TXT",
                json={"site": {"type": "INET_DOMAIN", "identifier": dom}},
                timeout=TIMEOUT,
            )
            vr = vr_resp.json() if vr_resp.text else {}
            if "id" in vr:
                v_ok = True
            elif not v_ok:
                err_msg = vr.get("error", {}).get("message") or err_msg

            if v2_ok and v2_verified:
                ui_tag, extra_tag = "Verified & Added to Postmaster UI", "Postmaster UI + DNS Verified"
            elif v2_ok and v_ok:
                ui_tag, extra_tag = "Added to UI (SiteVerified — Click Verify in UI if Unverified)", "SiteVerified (Check UI)"
            elif v2_ok:
                ui_tag, extra_tag = f"Added to UI ({err_msg})", "Pending UI Verify"
            else:
                ui_tag, extra_tag = f"SiteVerified ({v2_err_reason[:45]})", "DNS Verified"

            return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": ui_tag if v_ok else err_msg, "extra": extra_tag, "ok": v_ok}
        except Exception as exc:
            return {"index": idx, "total": total, "domain": dom, "account": acc, "target": f"TXT ({sub})", "result": str(exc) or type(exc).__name__, "extra": "-", "ok": False}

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
                return {"index": idx, "total": total, "domain": root_domain, "account": "-", "target": "TXT (@)", "result": "CF Zone Not Found", "extra": "-", "ok": False}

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


def ensure_single_dmarc(cf_session, zone_id: str, root_domain: str, dmarc_rel: str, dmarc_val: str):
    clean_root = root_domain.strip().rstrip(".").lower()
    clean_rel = dmarc_rel.strip().rstrip(".").lower()
    fqdn = clean_rel if clean_rel.endswith(f".{clean_root}") else f"{clean_rel}.{clean_root}"
    url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"

    try:
        r = cf_session.get(url, params={"type": "TXT", "name": fqdn, "per_page": 100}, timeout=TIMEOUT).json()
        for rec in (r.get("result", []) if r.get("success") else []):
            raw_c = _normalize_txt_content(rec.get("content", ""))
            if rec.get("name", "").strip().rstrip(".").lower() == fqdn and raw_c.lower().startswith("v=dmarc1"):
                return True, "DMARC Exists"

        cr = cf_session.post(url, json={"type": "TXT", "name": fqdn, "content": format_cf_txt(dmarc_val), "ttl": 1, "proxied": False}, timeout=TIMEOUT).json()
        if cr.get("success"):
            return True, "DMARC Created"
        return False, (cr.get("errors") or [{}])[0].get("message", "DMARC create failed")
    except Exception as e:
        return False, str(e)[:60]


def cleanup_ses_dns_records(cf_session: requests.Session, zone_id: str, root_domain: str, host: str, mail_from_sub: str = "mail") -> str:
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

            if rec_type == "CNAME" and rec_name.endswith(dkim_suffix) and "amazonses.com" in rec_content.lower():
                dr = cf_session.delete(f"{url}/{rec_id}", timeout=TIMEOUT).json()
                if dr.get("success"):
                    deleted_items.append("DKIM CNAME")

            elif mf_fqdn and rec_name == mf_fqdn and "amazonses.com" in rec_content.lower():
                dr = cf_session.delete(f"{url}/{rec_id}", timeout=TIMEOUT).json()
                if dr.get("success"):
                    deleted_items.append(f"MAIL FROM {rec_type}")

            elif rec_type == "TXT" and rec_name == dmarc_fqdn and rec_content.lower().startswith("v=dmarc1"):
                dr = cf_session.delete(f"{url}/{rec_id}", timeout=TIMEOUT).json()
                if dr.get("success"):
                    deleted_items.append("DMARC")

            elif rec_type == "TXT" and rec_name == clean_host and rec_content.lower().startswith("v=spf1"):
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

    return f"CF Cleaned ({len(deleted_items)} changes)" if deleted_items else "No SES CF Records Found"


@app.post("/api/bulk-ses-verify")
async def bulk_ses_verify(
    request: Request,
    domains_text: str = Form(""),
    ses_mode: str = Form("enroll_and_verify"),
    delete_cf_ses_dns: str = Form(""),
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

    need_cf = (ses_mode == "enroll_and_verify") or (ses_mode == "delete_domains" and delete_cf_ses_dns == "true")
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
    prod_label = "Production" if acc_info.get("ProductionAccessEnabled") else "Sandbox"
    cf_session = create_session(cf_token) if cf_token else None
    cache = {}
    log_activity(user, "bulk_ses_run", "domains", str(len(domains)), f"mode={ses_mode}, region={region}")

    def work(idx: int, total: int, host: str) -> dict:
        root_domain, _ = extract_root_and_sub(host)
        try:
            if ses_mode == "delete_domains":
                ses_msg = "Deleted from AWS SES"
                ses_ok = True
                try:
                    ses.delete_email_identity(EmailIdentity=host)
                except ses.exceptions.NotFoundException:
                    ses_msg = "Not in SES (Already Removed)"
                except Exception as del_err:
                    ses_msg = f"SES Delete Err: {str(del_err)[:65]}"
                    ses_ok = False

                cf_note = "CF DNS Untouched"
                acc_label = f"AWS SES ({prod_label})"
                if delete_cf_ses_dns == "true" and cf_session:
                    zone_id, cf_acc = get_zone_cached(cf_session, root_domain, cache)
                    if zone_id:
                        acc_label = cf_acc
                        cf_note = cleanup_ses_dns_records(cf_session, zone_id, root_domain, host, mail_from_sub)
                    else:
                        cf_note = "CF Zone Not Found"

                return {
                    "index": idx, "total": total, "domain": host, "account": acc_label,
                    "target": f"SES Delete ({region})",
                    "result": f"{ses_msg} | {cf_note}",
                    "extra": "DNS Cleaned" if delete_cf_ses_dns == "true" else "SES Only",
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
                return {"index": idx, "total": total, "domain": host, "account": "-", "target": f"SES ({region})", "result": "CF Zone Not Found", "extra": "-", "ok": False}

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
                dmarc_val = f"v=DMARC1; p={dmarc_policy}; rua={rua_clean};" if rua_clean else f"v=DMARC1; p={dmarc_policy};"
                ok_dmarc, dmarc_note = ensure_single_dmarc(cf_session, zone_id, root_domain, dmarc_rel, dmarc_val)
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
        for line in raw_text.replace(",", "\n").splitlines():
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
        cf_tokens = [t.strip() for t in data.get("cf_tokens", []) if t and t.strip()]
        dynadot_key = (data.get("dynadot_key") or "").strip() or DEFAULT_DYNADOT_KEY
        namecheap_user = (data.get("namecheap_user") or "").strip()
        namecheap_key = (data.get("namecheap_key") or "").strip()
        namecheap_ip = (data.get("namecheap_ip") or "").strip()
        godaddy_key = (data.get("godaddy_key") or "").strip()
        godaddy_secret = (data.get("godaddy_secret") or "").strip()

        if not cf_tokens and DEFAULT_TOKEN:
            cf_tokens = [DEFAULT_TOKEN]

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
                                    (hdrs, acct["id"], acct.get("name") or acct["id"][:8])
                                )
                    except Exception:
                        pass
                else:
                    cf_token_errors.append(f"HTTP {st}")

        async def _resolve_zone_account(domain: str):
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
                        return hdrs, acct_obj["id"], acct_obj.get("name") or acct_obj["id"][:8]
            return None

        async def _check_or_update_cf_domain(domain: str, hdrs: dict, acct_id: str, acct_name: str):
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
            return "blocked", {
                "domain": domain,
                "ok": False,
                "account": acct_name,
                "account_id": acct_id,
                "cf_dash_url": cf_dash_url,
                "auto_renew": None,
                "expires_at": "-",
                "detail": f"[Cloudflare Registrar] {cf_msg} — Toggle in CF Dashboard",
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
                        zone_match = await _resolve_zone_account(domain)
                        if zone_match:
                            hdrs, acct_id, acct_name = zone_match
                            matched_acct_name = acct_name
                            matched_acct_id = acct_id
                            matched_dash_url = f"https://dash.cloudflare.com/{acct_id}/domains/registrations"
                            status_tag, res_obj = await _check_or_update_cf_domain(domain, hdrs, acct_id, acct_name)
                            if status_tag == "done":
                                return res_obj
                            if status_tag == "blocked":
                                if registrar == "cloudflare":
                                    return res_obj
                                cf_blocked_result = res_obj
                            else:
                                notes.append(res_obj)
                        elif cf_accounts_cache:
                            checked = 0
                            for hdrs, acct_id, acct_name in cf_accounts_cache:
                                checked += 1
                                status_tag, res_obj = await _check_or_update_cf_domain(domain, hdrs, acct_id, acct_name)
                                if status_tag == "done":
                                    return res_obj
                                if status_tag == "blocked":
                                    if registrar == "cloudflare":
                                        return res_obj
                                    cf_blocked_result = res_obj
                                    break
                            if not cf_blocked_result:
                                notes.append(f"Not registered across {checked} CF account(s)")
                        else:
                            notes.append(f"CF auth failed ({', '.join(cf_token_errors) or 'check CF token'})")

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
        try:
            iam = boto3.client(
                "iam",
                region_name=reg,
                aws_access_key_id=ak,
                aws_secret_access_key=sk,
            )
            aliases = (iam.list_account_aliases() or {}).get("AccountAliases") or []
            if aliases and str(aliases[0]).strip():
                return str(aliases[0]).strip()
        except Exception:
            pass
        try:
            sts = boto3.client(
                "sts",
                region_name=reg,
                aws_access_key_id=ak,
                aws_secret_access_key=sk,
            )
            ident = sts.get_caller_identity()
            acct_id = str(ident.get("Account") or "").strip()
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
    saved = 0
    updated = 0
    conn = sqlite3.connect(DB_PATH)
    for r in rows:
        if not isinstance(r, dict):
            continue
        norm_row = {str(k).strip().lower(): ("" if v is None else str(v)) for k, v in r.items() if k is not None}
        msg_id = norm_row.get("messageid", "").strip()
        dest = norm_row.get("destination", "").strip()
        send_ts = norm_row.get("sendtimestamp", "").strip()
        if not msg_id and not dest:
            continue
        ev_date = send_ts[:10] if len(send_ts) >= 10 else datetime.now(timezone.utc).strftime("%Y-%m-%d")
        dkey = hashlib.sha256(f"{account_id}|{region}|{msg_id}|{dest}|{send_ts}".encode("utf-8")).hexdigest()
        existed = conn.execute("SELECT 1 FROM ses_vdm_insights WHERE dedup_key = ?", (dkey,)).fetchone()
        col_vals = [norm_row.get(col, "") for col in SES_VDM_INSIGHTS_CSV_COLUMNS]
        conn.execute(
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
            [dkey, account_id, account_label, region, ev_date, *col_vals],
        )
        if existed:
            updated += 1
        else:
            saved += 1
    conn.commit()
    conn.close()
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
    if account_id_filter:
        sql += " AND (account_id = ? OR account_id = '')"
        params.append(account_id_filter.strip())
    if email_filter:
        ef = f"%{email_filter.strip().lower()}%"
        sql += " AND (lower(destination) LIKE ? OR lower(fromaddress) LIKE ?)"
        params.extend([ef, ef])
    if message_id_filter:
        mf = f"%{message_id_filter.strip().lower()}%"
        sql += " AND lower(messageid) LIKE ?"
        params.append(mf)
    sql += " ORDER BY sendtimestamp DESC, id DESC"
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
    max_wait_secs: int = 45,
) -> Tuple[list[dict], list[str]]:
    """Call SESv2 CreateExportJob (MessageInsightsDataSource) to pull live 21-column CSV."""
    import time as _time

    warnings = []
    now_utc = datetime.now(timezone.utc) - timedelta(seconds=5)
    q_end = min(end_dt, now_utc)
    if start_dt >= q_end:
        return [], warnings

    s3_url = ""
    try:
        create_res = ses_v2.create_export_job(
            ExportDataSource={
                "MessageInsightsDataSource": {
                    "StartDate": start_dt,
                    "EndDate": q_end,
                    "MaxResults": 10000,
                }
            },
            ExportDestination={"DataFormat": "CSV"},
        )
        job_id = create_res.get("JobId") or ""
        if job_id:
            deadline = _time.monotonic() + max_wait_secs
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
                _time.sleep(1.5)
            else:
                warnings.append(f"VDM Export Job {job_id} timed out after {max_wait_secs}s; check completed export jobs.")
    except Exception as exc:
        err_str = str(exc)
        warnings.append(f"SESv2 CreateExportJob: {err_str[:140]}")
        # Fallback: inspect recent completed MESSAGE_INSIGHTS jobs if rate-limited
        try:
            jobs = (ses_v2.list_export_jobs(ExportSourceType="MESSAGE_INSIGHTS", JobStatus="COMPLETED", PageSize=5) or {}).get("ExportJobs") or []
            if jobs:
                latest_id = jobs[0].get("JobId") or ""
                if latest_id:
                    job_info = ses_v2.get_export_job(JobId=latest_id)
                    s3_url = str((job_info.get("ExportDestination") or {}).get("S3Url") or "").strip()
        except Exception:
            pass

    if not s3_url:
        return [], warnings

    try:
        dl = requests.get(s3_url, timeout=30)
        if dl.status_code != 200:
            warnings.append(f"VDM Export Download HTTP {dl.status_code}")
            return [], warnings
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
        return norm_rows, warnings
    except Exception as exc:
        warnings.append(f"VDM Export CSV Parse: {str(exc)[:120]}")
        return [], warnings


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


def _parse_date_range_utc(from_date: str, to_date: str) -> Tuple[datetime, datetime]:
    today = datetime.now(timezone.utc).date()
    try:
        sd = datetime.strptime((from_date or "")[:10], "%Y-%m-%d").date()
    except Exception:
        sd = today
    try:
        ed = datetime.strptime((to_date or "")[:10], "%Y-%m-%d").date()
    except Exception:
        ed = sd
    if sd > ed:
        sd, ed = ed, sd
    start_dt = datetime(sd.year, sd.month, sd.day, 0, 0, 0, tzinfo=timezone.utc)
    end_dt = datetime(ed.year, ed.month, ed.day, 23, 59, 59, tzinfo=timezone.utc)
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


def _save_ses_aws_metrics_to_db(metric_rows: list[dict]) -> int:
    if not metric_rows:
        return 0
    saved = 0
    conn = sqlite3.connect(DB_PATH)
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
             bounce_rate, complaint_rate)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(dedup_key) DO UPDATE SET
                account_label = excluded.account_label,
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
            ),
        )
        saved += 1
    conn.commit()
    conn.close()
    return saved


def _query_ses_aws_metrics(
    start_date: str = "",
    end_date: str = "",
    region_filter: str = "all",
    account_id_filter: str = "",
) -> list[dict]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    sql = "SELECT * FROM ses_aws_metrics WHERE 1=1"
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
    if account_id_filter:
        sql += " AND account_id = ?"
        params.append(account_id_filter.strip())
    sql += " ORDER BY timestamp ASC, id ASC"
    rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
    conn.close()
    return rows


def _fetch_aws_ses_account_features(acc_obj: dict, from_date: str, to_date: str, sync_s3: bool = False) -> dict:
    ak = (acc_obj.get("access_key") or "").strip()
    sk = (acc_obj.get("secret_key") or "").strip()
    reg = _normalize_aws_region(acc_obj.get("region") or "us-east-1")
    label = (acc_obj.get("label") or "SES Account").strip()
    s3_bucket = (acc_obj.get("s3_bucket") or "").strip()
    s3_prefix = (acc_obj.get("s3_prefix") or "").strip().lstrip("/")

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

    start_dt, end_dt = _parse_date_range_utc(from_date, to_date)
    warnings = []
    aws_account_id = (acc_obj.get("ses_original_account") or "").strip()

    try:
        sts = boto3.client("sts", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
        aws_account_id = str(sts.get_caller_identity().get("Account") or aws_account_id).strip()
    except Exception as exc:
        warnings.append(f"STS GetCallerIdentity: {str(exc)[:100]}")

    account_alias = (acc_obj.get("ses_original_account") or acc_obj.get("original_account_name") or "").strip()
    if not account_alias:
        try:
            iam = boto3.client("iam", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
            aliases = (iam.list_account_aliases() or {}).get("AccountAliases") or []
            if aliases and str(aliases[0]).strip():
                account_alias = str(aliases[0]).strip()
        except Exception:
            pass

    try:
        ses_v2 = boto3.client("sesv2", region_name=reg, aws_access_key_id=ak, aws_secret_access_key=sk)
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

    # 1. Account Status & Quota
    quota = {
        "account_mode": "Unknown",
        "sending_enabled": None,
        "enforcement_status": "",
        "max_24h_send": 0,
        "sent_last_24h": 0,
        "max_send_rate": 0,
    }
    try:
        acc_info = ses_v2.get_account()
        sq = acc_info.get("SendQuota") or {}
        quota["account_mode"] = "Production" if acc_info.get("ProductionAccessEnabled") else "Sandbox"
        quota["sending_enabled"] = bool(acc_info.get("SendingEnabled"))
        quota["enforcement_status"] = str(acc_info.get("EnforcementStatus") or "")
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

    def _ensure_bucket(ts_str: str, source_name: str) -> dict:
        key = f"{source_name}|{ts_str}"
        if key not in bucket_by_ts:
            bucket_by_ts[key] = {
                "account_id": aws_account_id or label,
                "account_label": label,
                "region": reg,
                "metric_date": ts_str[:10],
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
                "bounce_rate": 0.0,
                "complaint_rate": 0.0,
            }
        return bucket_by_ts[key]

    # 2a. SESv2 VDM BatchGetMetricData
    vdm_has_data = False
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
        queries = [
            {
                "Id": qid,
                "Namespace": "VDM",
                "Metric": mname,
                "StartDate": start_dt,
                "EndDate": end_dt,
            }
            for qid, mname, _ in vdm_metrics
        ]
        vdm_resp = ses_v2.batch_get_metric_data(Queries=queries)
        id_to_field = {qid: fld for qid, _, fld in vdm_metrics}
        for res_item in vdm_resp.get("Results") or []:
            fld = id_to_field.get(res_item.get("Id"))
            if not fld:
                continue
            tss = res_item.get("Timestamps") or []
            vals = res_item.get("Values") or []
            for t_obj, v_num in zip(tss, vals):
                ts_iso = t_obj.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(t_obj, "astimezone") else str(t_obj)
                b = _ensure_bucket(ts_iso, "sesv2_vdm")
                b[fld] += int(round(float(v_num or 0)))
                if int(round(float(v_num or 0))) > 0:
                    vdm_has_data = True
    except Exception as exc:
        warnings.append(f"SESv2 VDM Metrics: {str(exc)[:100]}")

    # 2b. CloudWatch AWS/SES Metrics
    cw_has_data = False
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
            StartTime=start_dt,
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
                    if val_int > 0:
                        cw_has_data = True
    except Exception as exc:
        warnings.append(f"CloudWatch AWS/SES: {str(exc)[:100]}")

    # 2c. SESv1 GetSendStatistics (always available for last 14 days at 15-min intervals)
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
        if mr["sends"] > 0 and mr["complaint_rate"] == 0.0 and mr["complaints"]:
            mr["complaint_rate"] = round((mr["complaints"] / mr["sends"]) * 100.0, 4)

    _save_ses_aws_metrics_to_db(all_metric_rows)

    # Choose preferred non-overlapping source for summary totals (VDM > CloudWatch > SESv1)
    pref_src = "sesv2_vdm" if vdm_has_data else ("cloudwatch" if cw_has_data else "sesv1_stats")
    pref_rows = [r for r in all_metric_rows if r["source"] == pref_src] or all_metric_rows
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
    }

    # 3. SESv2 Account Suppression List (Bounce & Complaint recipients)
    suppression_rows = []
    supp_events_to_ingest = []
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
                if use_dates:
                    kwargs["StartDate"] = start_dt
                    kwargs["EndDate"] = end_dt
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

        supp_items = _collect_suppressions(use_dates=True)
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
                "sending_account_id": aws_account_id,
                "recipient": email_addr,
                "diagnostic_code": f"AWS SES Suppression ({reason})" + (f" FeedbackId={fb_id}" if fb_id else ""),
                "region": reg,
            })
        if supp_events_to_ingest:
            _ingest_ses_records_to_db(supp_events_to_ingest, default_region=reg, default_account_id=aws_account_id)
    except Exception as exc:
        warnings.append(f"SESv2 Suppression List: {str(exc)[:100]}")

    # 4. SESv2 Email Identities & SESv1 Fallback + Quota
    identities_rows = []
    try:
        id_resp = ses_v2.list_email_identities(PageSize=100)
        for id_item in (id_resp.get("EmailIdentities") or [])[:100]:
            iname = str(id_item.get("IdentityName") or "")
            itype = str(id_item.get("IdentityType") or "")
            is_send = bool(id_item.get("SendingEnabled"))
            vstatus = str(id_item.get("VerificationStatus") or "")
            dkim_st = ""
            mf_dom = ""
            cfg_name = ""
            try:
                det = ses_v2.get_email_identity(EmailIdentity=iname)
                dkim_st = str((det.get("DkimAttributes") or {}).get("Status") or "")
                mf_dom = str((det.get("MailFromAttributes") or {}).get("MailFromDomain") or "")
                cfg_name = str(det.get("ConfigurationSetName") or "")
                vstatus = str(det.get("VerificationStatus") or vstatus)
            except Exception:
                pass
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
            v1_ids = (ses_v1.list_identities(MaxItems=100).get("Identities") or [])[:100]
            if v1_ids:
                ver_attrs = ses_v1.get_identity_verification_attributes(Identities=v1_ids).get("VerificationAttributes") or {}
                dkim_attrs = ses_v1.get_identity_dkim_attributes(Identities=v1_ids).get("DkimAttributes") or {}
                for iname in v1_ids:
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

    config_sets = []
    try:
        cs_resp = ses_v2.list_configuration_sets(PageSize=50)
        for cs_name in (cs_resp.get("ConfigurationSets") or [])[:25]:
            dests = []
            try:
                ed = ses_v2.get_configuration_set_event_destinations(ConfigurationSetName=cs_name)
                dests = [d.get("Name") for d in (ed.get("EventDestinations") or []) if d.get("Enabled", True)]
            except Exception:
                pass
            config_sets.append({"name": cs_name, "destinations": dests})
    except Exception as exc:
        warnings.append(f"SESv2 ConfigSets: {str(exc)[:100]}")

    # 5. Live SESv2 VDM Message Insights CSV Export (Exact 21-column AWS SES dashboard export)
    vdm_rows, vdm_warns = _fetch_sesv2_message_insights_export(
        ses_v2=ses_v2,
        reg=reg,
        label=label,
        aws_account_id=aws_account_id or label,
        start_dt=start_dt,
        end_dt=end_dt,
    )
    if vdm_warns:
        warnings.extend(vdm_warns)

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
        ("transient_bounces", "Transient Bounce", "Transient", "General"),
        ("complaints", "Complaint", "", ""),
        ("rejects", "Reject", "", ""),
        ("opens", "Open", "", ""),
        ("clicks", "Click", "", ""),
    ]
    for m in metric_rows:
        ts = str(m.get("timestamp") or "")
        src = str(m.get("source") or "ses_api")
        reg = str(m.get("region") or region_fallback)
        acct_id = str(m.get("account_id") or account_id_fallback or "")
        lbl = str(m.get("account_label") or acct_id or "AWS SES")
        for fld, cat_name, bt, bst in field_map:
            if cat_name not in allowed:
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
            rows = _query_ses_events(
                start_date=from_date,
                end_date=to_date,
                categories=cat_list,
                email_filter=email_filter,
                message_id_filter=message_id_filter,
                region_filter="all",
            )
            acct_num = (aws_sync_res or {}).get("account_id") or ""
            filtered_rows = [
                r for r in rows
                if (not r.get("region") or str(r.get("region")).strip().lower() == region.lower() or not acc_obj.get("access_key"))
                and (not acct_num or not r.get("sending_account_id") or str(r.get("sending_account_id")).strip() == acct_num)
            ]
            if not email_filter and not message_id_filter:
                present_cats = {r.get("event_type") for r in filtered_rows}
                missing_cats = [c for c in cat_list if _normalize_ses_category(c) not in present_cats]
                if missing_cats:
                    m_rows = (aws_sync_res or {}).get("metrics_rows") or _query_ses_aws_metrics(
                        start_date=from_date,
                        end_date=to_date,
                        region_filter=region,
                        account_id_filter=acct_num,
                    )
                    if m_rows:
                        extra_rows = _build_metric_fallback_event_rows(
                            m_rows,
                            categories=missing_cats,
                            region_fallback=region,
                            account_id_fallback=acct_num or orig_acct,
                        )
                        if extra_rows:
                            filtered_rows.extend(extra_rows)
                            info_note = "Includes AWS SES synced aggregate event counts (configure S3/SNS logs for per-recipient message rows)."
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

        from_date = (data.get("from_date") or data.get("start_date") or datetime.now().strftime("%Y-%m-%d")).strip()[:10]
        to_date = (data.get("to_date") or data.get("end_date") or from_date).strip()[:10]
        sync_s3 = bool(data.get("sync_s3", True))

        synced = []
        for acc in accounts:
            if not isinstance(acc, dict):
                continue
            res = await asyncio.to_thread(
                _fetch_aws_ses_account_features,
                acc,
                from_date,
                to_date,
                sync_s3,
            )
            synced.append({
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
            })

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


@app.post("/api/ses-reports/query")
async def ses_reports_query(request: Request):
    try:
        try:
            data = await request.json()
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}

        start_date = (data.get("start_date") or "").strip()
        end_date = (data.get("end_date") or start_date).strip()
        categories = data.get("categories") if isinstance(data.get("categories"), list) else SES_ALL_CATEGORIES
        email_filter = (data.get("email") or "").strip()
        message_id_filter = (data.get("message_id") or "").strip()
        region_filter = (data.get("region") or "all").strip()

        rows = _query_ses_events(
            start_date=start_date,
            end_date=end_date,
            categories=categories,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
        )

        summary_rows = _query_ses_events(
            start_date=start_date,
            end_date=end_date,
            categories=SES_ALL_CATEGORIES,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
        )
        ev_sent = sum(1 for r in summary_rows if r.get("event_type") == "Send")
        ev_delivered = sum(1 for r in summary_rows if r.get("event_type") == "Delivery")
        ev_bounced = sum(1 for r in summary_rows if r.get("event_type") in ("Bounce", "Transient Bounce"))
        ev_complaints = sum(1 for r in summary_rows if r.get("event_type") == "Complaint")
        ev_rejected = sum(1 for r in summary_rows if r.get("event_type") == "Reject")
        ev_opens = sum(1 for r in summary_rows if r.get("event_type") == "Open")
        ev_clicks = sum(1 for r in summary_rows if r.get("event_type") == "Click")

        vdm_rows = _query_vdm_insights(
            start_date=start_date,
            end_date=end_date,
            categories=categories,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
        )
        vdm_summary_rows = _query_vdm_insights(
            start_date=start_date,
            end_date=end_date,
            categories=SES_ALL_CATEGORIES,
            email_filter=email_filter,
            message_id_filter=message_id_filter,
            region_filter=region_filter,
        )
        vdm_sent = len(vdm_summary_rows)
        vdm_delivered = sum(1 for r in vdm_summary_rows if str(r.get("delivered") or "").lower() == "true" or str(r.get("last_delivery_event") or "").upper() == "DELIVERY")
        vdm_bounced = sum(1 for r in vdm_summary_rows if str(r.get("bounced") or "").lower() == "true" or "BOUNCE" in str(r.get("last_delivery_event") or "").upper())
        vdm_complaints = sum(1 for r in vdm_summary_rows if str(r.get("complained") or "").lower() == "true" or str(r.get("last_delivery_event") or "").upper() == "COMPLAINT")
        vdm_opens = sum(1 for r in vdm_summary_rows if str(r.get("opened") or "").lower() == "true" or str(r.get("last_engagement_event") or "").upper() == "OPEN")
        vdm_clicks = sum(1 for r in vdm_summary_rows if str(r.get("clicked") or "").lower() == "true" or str(r.get("last_engagement_event") or "").upper() == "CLICK")
        vdm_rejected = sum(1 for r in vdm_summary_rows if str(r.get("last_delivery_event") or "").upper() == "REJECT")

        aws_metrics = _query_ses_aws_metrics(
            start_date=start_date,
            end_date=end_date,
            region_filter=region_filter,
        )
        # Group AWS metrics by preferred source per (account_id, region)
        by_acc_src: dict[tuple[str, str, str], list[dict]] = {}
        for m in aws_metrics:
            by_acc_src.setdefault((m["account_id"], m["region"], m["source"]), []).append(m)
        seen_ar: dict[tuple[str, str], str] = {}
        for acct_id, reg_v, src in by_acc_src:
            cur_p = seen_ar.get((acct_id, reg_v))
            rank = {"sesv2_vdm": 3, "cloudwatch": 2, "sesv1_stats": 1}
            if cur_p is None or rank.get(src, 0) > rank.get(cur_p, 0):
                # Prefer a source that actually has non-zero data if possible
                has_nz = any(
                    (x["sends"] + x["deliveries"] + x["bounces"] + x["complaints"] + x["rejects"] + x["opens"] + x["clicks"]) > 0
                    for x in by_acc_src[(acct_id, reg_v, src)]
                )
                if cur_p is None or has_nz:
                    seen_ar[(acct_id, reg_v)] = src

        m_sent = m_delivered = m_bounced = m_complaints = m_rejected = m_opens = m_clicks = 0
        for (acct_id, reg_v), src in seen_ar.items():
            for x in by_acc_src.get((acct_id, reg_v, src), []):
                m_sent += int(x.get("sends") or 0)
                m_delivered += int(x.get("deliveries") or 0)
                m_bounced += int(x.get("bounces") or 0) + int(x.get("transient_bounces") or 0)
                m_complaints += int(x.get("complaints") or 0)
                m_rejected += int(x.get("rejects") or 0)
                m_opens += int(x.get("opens") or 0)
                m_clicks += int(x.get("clicks") or 0)

        sent_cnt = max(ev_sent, vdm_sent, m_sent) if not (email_filter or message_id_filter) else max(ev_sent, vdm_sent)
        delivered_cnt = max(ev_delivered, vdm_delivered, m_delivered) if not (email_filter or message_id_filter) else max(ev_delivered, vdm_delivered)
        bounced_cnt = max(ev_bounced, vdm_bounced, m_bounced) if not (email_filter or message_id_filter) else max(ev_bounced, vdm_bounced)
        complaints_cnt = max(ev_complaints, vdm_complaints, m_complaints) if not (email_filter or message_id_filter) else max(ev_complaints, vdm_complaints)
        rejected_cnt = max(ev_rejected, vdm_rejected, m_rejected) if not (email_filter or message_id_filter) else max(ev_rejected, vdm_rejected)
        opens_cnt = max(ev_opens, vdm_opens, m_opens) if not (email_filter or message_id_filter) else max(ev_opens, vdm_opens)
        clicks_cnt = max(ev_clicks, vdm_clicks, m_clicks) if not (email_filter or message_id_filter) else max(ev_clicks, vdm_clicks)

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
                "complaints": complaints_cnt,
                "rejected": rejected_cnt,
                "opens": opens_cnt,
                "clicks": clicks_cnt,
                "matching_rows": max(len(rows), len(vdm_rows)),
                "vdm_rows": len(vdm_rows),
                "aws_metric_points": len(aws_metrics),
            },
            "rows": rows[:200],
            "history": history,
            "schedule": schedule,
        })
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"Failed to query SES reports: {exc}"}, status_code=500)


@app.post("/api/ses-reports/download-csv")
async def ses_reports_download_csv(request: Request):
    try:
        data = await request.json()
        start_date = (data.get("start_date") or data.get("from_date") or datetime.now().strftime("%Y-%m-%d")).strip()[:10]
        end_date = (data.get("end_date") or data.get("to_date") or start_date).strip()[:10]
        categories = data.get("categories") if isinstance(data.get("categories"), list) else SES_ALL_CATEGORIES
        email_filter = (data.get("email") or "").strip()
        message_id_filter = (data.get("message_id") or "").strip()
        region_filter = (data.get("region") or "all").strip()
        report_scope = (data.get("report_scope") or "events").strip().lower()
        accounts = data.get("accounts") if isinstance(data.get("accounts"), list) else []

        if accounts and any((a.get("access_key") and a.get("secret_key")) for a in accounts if isinstance(a, dict)):
            for acc in accounts:
                if isinstance(acc, dict) and acc.get("access_key") and acc.get("secret_key"):
                    await asyncio.to_thread(_fetch_aws_ses_account_features, acc, start_date, end_date, bool(acc.get("s3_bucket")))

        date_tag = _format_ses_report_date_token()
        first_acc = next((a for a in accounts if isinstance(a, dict)), {}) if accounts else {}
        dl_label = (first_acc.get("label") or "").strip()
        dl_orig = _resolve_ses_original_account_name(first_acc) if first_acc else ""
        if report_scope in ("vdm_insights", "all_bundle"):
            v_rows = _query_vdm_insights(
                start_date=start_date,
                end_date=end_date,
                categories=categories,
                email_filter=email_filter,
                message_id_filter=message_id_filter,
                region_filter=region_filter,
            )
            csv_text = _build_vdm_insights_csv(v_rows)
            filename = _build_ses_report_filename(dl_label, dl_orig, date_tag, "csv") if dl_label else f"SES_Report_{date_tag}.csv"
            rec_count = len(v_rows)
        elif report_scope == "send_stats":
            m_rows = _query_ses_aws_metrics(start_date=start_date, end_date=end_date, region_filter=region_filter)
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
            csv_text = _build_csv_from_columns(csv_rows, SES_STATS_CSV_COLUMNS)
            filename = f"aws_ses_send_statistics_{date_tag}.csv"
            rec_count = len(csv_rows)
        elif report_scope == "suppression":
            s_rows = _query_ses_events(
                start_date=start_date,
                end_date=end_date,
                categories=["Bounce", "Complaint"],
                email_filter=email_filter,
                message_id_filter=message_id_filter,
                region_filter=region_filter,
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
            csv_text = _build_csv_from_columns(csv_rows, SES_SUPPRESSION_CSV_COLUMNS)
            filename = f"aws_ses_suppression_list_{date_tag}.csv"
            rec_count = len(csv_rows)
        elif report_scope == "identities":
            all_id_rows = []
            for acc in accounts:
                if isinstance(acc, dict) and acc.get("access_key") and acc.get("secret_key"):
                    sync_d = await asyncio.to_thread(_fetch_aws_ses_account_features, acc, start_date, end_date, False)
                    all_id_rows.extend(sync_d.get("identities_rows") or [])
            csv_text = _build_csv_from_columns(all_id_rows, SES_IDENTITIES_CSV_COLUMNS)
            filename = f"aws_ses_identities_quota_{date_tag}.csv"
            rec_count = len(all_id_rows)
        else:
            rows = _query_ses_events(
                start_date=start_date,
                end_date=end_date,
                categories=categories,
                email_filter=email_filter,
                message_id_filter=message_id_filter,
                region_filter=region_filter,
            )
            if not email_filter and not message_id_filter:
                present_cats = {r.get("event_type") for r in rows}
                missing_cats = [c for c in categories if _normalize_ses_category(c) not in present_cats]
                if missing_cats:
                    m_rows = _query_ses_aws_metrics(
                        start_date=start_date,
                        end_date=end_date,
                        region_filter=region_filter,
                    )
                    if m_rows:
                        rows.extend(_build_metric_fallback_event_rows(m_rows, categories=missing_cats))
            csv_text = _build_exact_ses_csv(rows)
            filename = f"aws_ses_report_{date_tag}.csv"
            rec_count = len(rows)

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
        dashboard_account_name = (
            data.get("dashboard_account_name")
            or DEFAULT_ADMIN_USER.get("display_name")
            or "Super_Admin"
        ).strip()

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
            res = _execute_single_account_report(
                acc_obj={
                    "label": item.get("ses_account_label") or "SES Account",
                    "ses_original_account": item.get("ses_original_account") or "",
                    "region": item.get("region") or "us-east-1",
                },
                from_date=item.get("from_date") or datetime.now().strftime("%Y-%m-%d"),
                to_date=item.get("to_date") or datetime.now().strftime("%Y-%m-%d"),
                categories=cats,
                dashboard_account_name=dashboard_account_name,
                allow_duplicate=True,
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
                    recipient_emails = ?, auto_email = ?, paused = ?, last_run_at = ?, last_status = ?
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
                 auto_email, paused, last_run_at, last_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                ),
            )
            saved_id = cur.lastrowid
        conn.commit()
        conn.close()

        gen_list = []
        email_note = ""
        if run_now and not paused:
            for acc in (accounts or [{}]):
                res = _execute_single_account_report(
                    acc_obj=acc if isinstance(acc, dict) else {},
                    from_date=from_date,
                    to_date=to_date,
                    categories=categories,
                    dashboard_account_name=dashboard_account_name,
                    allow_duplicate=True,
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
        from_date = (sched.get("from_date") or today_str)[:10]
        to_date = (sched.get("to_date") or today_str)[:10]
        dash_acct = sched.get("dashboard_account_name") or "Super_Admin"
        freq = sched.get("frequency") or "Daily"
        auto_email = int(sched.get("auto_email") or 0) == 1
        recipient_emails = str(sched.get("recipient_emails") or "").strip()

        try:
            accounts = json.loads(sched.get("accounts_json") or "[]")
        except Exception:
            accounts = []
        if not accounts:
            accounts = [{"label": "Default SES Account", "region": "us-east-1"}]

        try:
            categories = json.loads(sched.get("categories_json") or "[]")
        except Exception:
            categories = list(SES_ALL_CATEGORIES)
        if not categories:
            categories = list(SES_ALL_CATEGORIES)

        gen_list = []
        for acc in accounts:
            res = _execute_single_account_report(
                acc_obj=acc if isinstance(acc, dict) else {},
                from_date=from_date,
                to_date=to_date,
                categories=categories,
                dashboard_account_name=dash_acct,
                allow_duplicate=True,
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


def _analyze_domain_profile(
    domain: str,
    industry: str,
    custom_industry: str,
    website_type: str,
    custom_prompt: str,
    ref_corpus: str = "",
) -> dict:
    ind_mode = _normalize_industry_key(industry)
    dom_low = domain.lower()
    corpus_low = (ref_corpus or "")[:6000].lower()

    keyword_map = {
        "technology_saas": ("saas", "technology_saas", ("tech", "cloud", "ai", "data", "soft", "cyber", "saas", "labs", "app", "dev", "api", "quant")),
        "finance": ("business", "finance", ("fin", "lend", "loan", "mortgage", "equity", "invest", "capital", "wealth", "fund", "credit", "bank", "pay")),
        "ecommerce_retail": ("ecommerce", "ecommerce_retail", ("shop", "store", "mart", "buy", "cart", "goods", "supply", "outlet")),
        "fashion_lifestyle": ("ecommerce", "fashion_lifestyle", ("wear", "style", "apparel", "boutique", "studio", "craft", "atelier")),
        "food_restaurant": ("restaurant", "food_restaurant", ("food", "cafe", "kitchen", "grill", "bistro", "dining", "roast", "bake", "eat")),
        "travel_hospitality": ("business", "travel_hospitality", ("hotel", "stay", "resort", "travel", "trip", "tour", "voyage", "lodge")),
        "healthcare": ("business", "healthcare", ("health", "med", "care", "clinic", "vital", "wellness", "dental")),
        "real_estate": ("business", "real_estate", ("realty", "estate", "homes", "property", "land", "housing")),
        "legal_services": ("business", "legal_services", ("law", "legal", "notary", "attorney", "counsel", "advocate")),
        "marketing_agency": ("business", "marketing_agency", ("agency", "media", "brand", "creative", "digital", "growth", "ad")),
        "personal_portfolio": ("portfolio", "personal_portfolio", ("portfolio", "cv", "resume", "work", "design")),
        "education": ("business", "education", ("edu", "school", "college", "academy", "course", "learn", "campus")),
        "nonprofit": ("general", "nonprofit", ("nonprofit", "charity", "foundation", "impact", "relief")),
    }

    bucket = "business"
    resolved_industry = ind_mode
    matched_hits = 0

    if ind_mode == "custom_industry" and (custom_industry or "").strip():
        resolved_industry = custom_industry.strip()
        matched_hits = 2
    elif ind_mode in ("auto_domain", "auto_content"):
        source_text = corpus_low if (ind_mode == "auto_content" and corpus_low) else dom_low
        best_ind = "business_corporate"
        best_score = 0
        for ind_k, (b_key, _, kws) in keyword_map.items():
            sc = sum(source_text.count(k) for k in kws)
            if sc > best_score:
                best_score = sc
                best_ind = ind_k
                bucket = b_key
        resolved_industry = best_ind
        matched_hits = best_score
    else:
        resolved_industry = ind_mode
        for b_key, ind_k, _ in keyword_map.values():
            if ind_k == ind_mode:
                bucket = b_key
                break
        matched_hits = 2

    if resolved_industry in ("technology_saas",):
        bucket = "saas"
    elif resolved_industry in ("ecommerce_retail", "fashion_lifestyle"):
        bucket = "ecommerce"
    elif resolved_industry in ("food_restaurant",):
        bucket = "restaurant"
    elif resolved_industry in ("personal_portfolio",):
        bucket = "portfolio"

    needs_confirmation = (ind_mode in ("auto_domain", "auto_content") and matched_hits == 0 and not (custom_prompt or "").strip())

    recommended_type = website_type if (website_type and website_type != "auto") else {
        "saas": "saas",
        "ecommerce": "ecommerce",
        "portfolio": "portfolio",
        "restaurant": "restaurant",
        "business": "corporate",
        "general": "static_business",
    }.get(bucket, "corporate")

    fam_list = DESIGN_FAMILIES_BY_BUCKET.get(bucket, DESIGN_FAMILIES_BY_BUCKET["general"])
    fam_digest = hashlib.sha256(f"{domain}:{resolved_industry}:{recommended_type}".encode("utf-8")).hexdigest()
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
        "bucket": bucket,
        "purpose": purpose_map.get(bucket, purpose_map["general"]),
        "audience": audience_map.get(bucket, audience_map["general"]),
        "recommended_type": recommended_type,
        "design_family": design_family,
        "fingerprint": fingerprint,
        "needs_confirmation": needs_confirmation,
    }


def _parse_prompt_directives(prompt_text: str) -> dict:
    p = (prompt_text or "").strip()
    low = p.lower()
    directives = {
        "raw": p,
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

    cleaned_clauses = re.split(r"[,;|\n]+|\b(?:with|including|featuring|focused on)\b", p, flags=re.I)
    topics = []
    noise_re = re.compile(
        r"^(?:a |an |the |create |build |make |generate |website |site |page |with |for |using |clean |modern |light |palette |color |theme )+",
        re.I,
    )
    for ch in cleaned_clauses:
        t = noise_re.sub("", ch).strip(" .:-")
        if 4 <= len(t) <= 52 and t.lower() not in [x.lower() for x in topics]:
            topics.append(t[0].upper() + t[1:])
        if len(topics) >= 5:
            break
    directives["topics"] = topics

    first_sent = re.split(r"[.!?\n]+", p)[0].strip()
    if 8 <= len(first_sent) <= 110:
        directives["headline"] = first_sent[0].upper() + first_sent[1:]
    directives["lead"] = p[:280].strip()
    return directives


def _generate_gemini_full_html(
    domain: str,
    brand: str,
    website_type: str,
    industry: str,
    custom_prompt: str,
    reference_url: str,
    gemini_api_key: str = "",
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
    import ssl
    import urllib.parse
    import urllib.request

    api_key = (gemini_api_key or os.environ.get("GEMINI_API_KEY") or "").strip()
    if not api_key:
        return None

    primary_model = (os.environ.get("GEMINI_MODEL") or "gemini-3.5-flash-lite").strip()
    models_to_try = (
        [primary_model]
        if primary_model == "gemini-3.8-flash"
        else [primary_model, "gemini-3.8-flash"]
    )

    type_label = WEBSITE_TYPE_CATALOG.get(website_type, (website_type, []))[0]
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
        opt_features.append("an FAQ accordion section")
    if include_social_links:
        opt_features.append("quick navigation links in the footer")

    optional_modules_rule = (
        f"9. Include ONLY these selected optional modules: {'; '.join(opt_features)}."
        if opt_features
        else "9. Do NOT add newsletter signup boxes, cookie banners, FAQ sections, or policy modals unless explicitly requested in the user prompt."
    )

    photos_rule = (
        "8. Include only 1 or 2 clean, domain-relevant visual illustrations using embedded inline <svg> graphics if appropriate for the industry and context (do NOT overload with many images and do NOT use external image URLs that may fail to load)."
        if include_photos
        else "8. Do NOT include photos, image blocks, or embedded <svg> illustrations unless explicitly requested in the user prompt."
    )

    prompt_block = (
        f"You are an expert web architect and frontend engineer. Generate a COMPLETE, production-ready, "
        f"single-file HTML5 document (with embedded <style> and <script>) for the domain '{domain}' (brand name: '{brand}').\n\n"
        f"TARGET SPECIFICATIONS:\n"
        f"- Website Type: {type_label}\n"
        f"- Industry / Niche: {industry}\n"
        f"- Reference Design Inspiration URL: {reference_url or 'None'}\n"
        f"- User Custom Prompt Requirements (MUST FOLLOW STRICTLY): {custom_prompt or 'Create a clean, modern, unique website tailored to this domain and industry.'}\n\n"
        f"STRICT RULES:\n"
        f"1. Output ONLY raw valid HTML starting with <!DOCTYPE html> and ending with </html>. Do NOT wrap in markdown code fences.\n"
        f"2. Follow every design, color, layout, animation, section, and content instruction from the User Custom Prompt above.\n"
        f"3. Make the design, layout structure, color palette, typography, and copy genuinely unique to '{domain}'—do NOT use generic boilerplate.\n"
        f"4. Use '{brand}' as the brand name and '{resolved_email}' for contact email.\n"
        f"5. {address_rule} Do NOT fabricate fake statistics or fake customer testimonials.\n"
        f"6. Include responsive mobile/tablet/desktop CSS, working internal navigation links, semantic SEO <title> and <meta name=\"description\">, and an interactive contact/inquiry form.\n"
        f"7. {footer_rule}\n"
        f"{photos_rule}\n"
        f"{optional_modules_rule}"
    )

    payload = {
        "contents": [{"role": "user", "parts": [{"text": prompt_block}]}],
        "generationConfig": {
            "temperature": 0.85,
            "maxOutputTokens": 8192,
        },
    }

    ctx = ssl.create_default_context()
    for model_name in models_to_try:
        endpoint = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{urllib.parse.quote(model_name, safe='')}:generateContent"
        )
        try:
            req = urllib.request.Request(
                endpoint,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "x-goog-api-key": api_key,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=45, context=ctx) as resp:
                raw = json.loads(resp.read().decode("utf-8", errors="replace"))
            candidates = raw.get("candidates") or []
            parts = ((candidates[0].get("content") or {}).get("parts")) if candidates else []
            html_out = "".join(p.get("text", "") for p in parts if isinstance(p, dict)).strip()
            html_out = re.sub(r"^```(?:html)?\s*|\s*```$", "", html_out, flags=re.I | re.S).strip()
            if "<html" in html_out.lower() and "</html>" in html_out.lower():
                if "<!doctype html>" not in html_out.lower():
                    html_out = "<!DOCTYPE html>\n" + html_out
                return html_out
        except Exception:
            continue

    return None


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
    env_model = (os.environ.get("GEMINI_MODEL") or "").strip()
    models_to_try = []
    for m in (env_model, "gemini-3.5-flash-lite", "gemini-3.8-flash"):
        if m and m not in models_to_try:
            models_to_try.append(m)

    ctx = ssl.create_default_context()
    last_err = "Could not reach Gemini API."

    for model_name in models_to_try:
        endpoint = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{urllib.parse.quote(model_name, safe='')}:generateContent"
        )
        payload = {
            "contents": [{"role": "user", "parts": [{"text": "Reply with OK"}]}],
            "generationConfig": {"maxOutputTokens": 16},
        }
        try:
            req = urllib.request.Request(
                endpoint,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "x-goog-api-key": api_key,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
                body = json.loads(resp.read().decode("utf-8", errors="replace"))
            if resp.status == 200 and body.get("candidates"):
                return {
                    "ok": True,
                    "connected": True,
                    "model": model_name,
                    "reason": f"Connected to Gemini API using key {key_prefix}.",
                }
            last_err = f"{model_name}: unexpected empty response"
        except urllib.error.HTTPError as e:
            try:
                err_body = json.loads(e.read().decode("utf-8", errors="replace"))
                msg = ((err_body.get("error") or {}).get("message")) or f"HTTP {e.code}"
            except Exception:
                msg = f"HTTP {e.code}"
            last_err = f"{model_name} ({key_prefix}): {msg}"
        except Exception as exc:
            last_err = f"{model_name} ({key_prefix}): {exc}"

    return {
        "ok": False,
        "connected": False,
        "reason": f"Not connected — {last_err}",
    }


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
    _ref_cache = {}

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

    def _scrape_reference_site(url: str) -> dict:
        if not url:
            return {}
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
                    "Accept": "text/html,application/xhtml+xml",
                },
            )
            with urllib.request.urlopen(req, timeout=12, context=_ssl_ctx) as resp:
                raw_html = resp.read(350_000).decode("utf-8", errors="replace")
        except Exception:
            return {}

        cleaned = re.sub(r"<(script|style|noscript)[^>]*>.*?</\1>", " ", raw_html, flags=re.I | re.S)
        text_only = _html.unescape(re.sub(r"<[^>]+>", " ", cleaned)).lower()
        return {"url": url, "corpus": text_only}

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
    .brand-title {{
      font-family: Georgia, 'Times New Roman', serif;
      font-size: 1.55rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      line-height: 1.1;
    }}
    .brand-tag {{
      font-size: 0.62rem;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      color: #64748b;
      margin-top: 3px;
    }}
    .nav-links {{ display: flex; align-items: center; gap: 24px; flex-wrap: wrap; }}
    .nav-links a {{
      text-decoration: none;
      color: #334155;
      font-size: 0.9rem;
      font-weight: 500;
    }}
    .nav-links a:hover {{ color: {nav_accent}; }}
    .nav-right {{ display: flex; align-items: center; gap: 14px; }}
    .btn-sub {{
      background: {nav_accent};
      color: #ffffff;
      text-decoration: none;
      padding: 9px 20px;
      border-radius: 9999px;
      font-size: 0.78rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
    }}
    .main-wrap {{
      flex: 1;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 40px 20px;
    }}
    .unsub-card {{
      width: 100%;
      max-width: 540px;
      background: #ffffff;
      border: 1px solid #e5e7eb;
      border-radius: 20px;
      padding: 44px 36px;
      text-align: center;
      box-shadow: 0 18px 42px -18px rgba(15, 23, 42, 0.12);
    }}
    .eyebrow {{
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      color: #475569;
      margin-bottom: 12px;
    }}
    h1 {{
      font-family: Georgia, 'Times New Roman', serif;
      font-size: 2.15rem;
      font-weight: 700;
      color: #0f172a;
      line-height: 1.2;
      margin-bottom: 14px;
    }}
    .lead {{
      font-size: 0.96rem;
      color: #475569;
      line-height: 1.6;
      max-width: 420px;
      margin: 0 auto 28px auto;
    }}
    .field-label {{
      display: block;
      text-align: left;
      max-width: 390px;
      margin: 0 auto 8px auto;
      font-size: 0.85rem;
      font-weight: 700;
      color: #0f172a;
    }}
    .email-pill {{
      width: 100%;
      max-width: 390px;
      display: block;
      margin: 0 auto 8px auto;
      padding: 13px 18px;
      border-radius: 9999px;
      border: 2px solid #93c5fd;
      background: #ffffff;
      font-size: 0.95rem;
      color: #0f172a;
      outline: none;
    }}
    .email-pill:focus {{ border-color: {nav_accent}; }}
    .hint {{
      font-size: 0.78rem;
      color: #64748b;
      margin-bottom: 22px;
    }}
    .btn-confirm {{
      display: block;
      width: 100%;
      max-width: 390px;
      margin: 0 auto 16px auto;
      padding: 14px 24px;
      border-radius: 9999px;
      border: none;
      background: {nav_accent};
      color: #ffffff;
      font-size: 0.94rem;
      font-weight: 700;
      cursor: pointer;
    }}
    .btn-confirm:hover {{ opacity: 0.94; }}
    .keep-link {{
      display: inline-block;
      font-size: 0.9rem;
      font-weight: 600;
      color: #0f172a;
      text-decoration: underline;
      text-underline-offset: 4px;
    }}
    #unsubMsg {{
      margin-top: 14px;
      font-size: 0.88rem;
      font-weight: 700;
      color: #047857;
    }}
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
      <a href="index.html#services">News</a>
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
    ) -> tuple[str, str, str]:
        safe_brand = _html.escape(brand)
        safe_domain = _html.escape(domain)
        safe_email = _html.escape(resolved_email)

        newsletter_html = ""
        if include_newsletter:
            newsletter_html = f"""
  <section id="newsletter" style="padding:48px 0;">
    <div class="container">
      <div style="background:#0b1120;color:#ffffff;border-radius:18px;padding:56px 28px;text-align:center;box-shadow:0 20px 44px -16px rgba(11,17,32,0.35);">
        <h2 style="font-family:Georgia, 'Times New Roman', serif;font-size:2.15rem;font-weight:700;color:#ffffff;margin-bottom:14px;letter-spacing:-0.01em;">The {safe_brand} Brief</h2>
        <p style="max-width:560px;margin:0 auto 28px auto;font-size:1.02rem;line-height:1.6;color:#cbd5e1;">
          One practical briefing each week: the core insights, key updates, and clear guidance from {safe_brand}.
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
    ) -> dict:
        brand = _humanize_brand(domain)
        clean_type = (website_type or "auto").strip().lower()
        all_types = [k for k in WEBSITE_TYPE_CATALOG.keys() if k != "auto"]

        dom_digest = hashlib.sha256(f"{domain}::{clean_type}::{(custom_prompt or '').strip()}".encode("utf-8")).hexdigest()
        s1 = int(dom_digest[0:8], 16)
        s2 = int(dom_digest[8:16], 16)
        s3 = int(dom_digest[16:24], 16)
        s4 = int(dom_digest[24:32], 16)
        s5 = int(dom_digest[32:40], 16)
        s6 = int(dom_digest[40:48], 16)
        s7 = int(dom_digest[48:56], 16)

        resolved_type_key = (
            clean_type
            if clean_type in WEBSITE_TYPE_CATALOG and clean_type != "auto"
            else all_types[(s1 + batch_idx) % len(all_types)]
        )

        ref_data = {}
        if reference_url:
            if reference_url not in _ref_cache:
                _ref_cache[reference_url] = _scrape_reference_site(reference_url)
            ref_data = _ref_cache[reference_url]

        profile = _analyze_domain_profile(
            domain=domain,
            industry=industry,
            custom_industry=custom_industry,
            website_type=resolved_type_key,
            custom_prompt=custom_prompt,
            ref_corpus=ref_data.get("corpus", ""),
        )
        if isinstance(analysis_out, dict):
            analysis_out.clear()
            analysis_out.update(profile)

        prompt_dir = _parse_prompt_directives(custom_prompt)
        template_id = prompt_dir["template_override"] if prompt_dir["template_override"] is not None else (s3 % 4)

        palettes = [
            {"hero_bg": "linear-gradient(135deg, #eff6ff 0%, #dbeafe 100%)", "accent": "#2563eb", "accent_soft": "#eff6ff", "border": "#bfdbfe", "ink": "#1e3a8a", "foot_bg": "#f1f5f9"},
            {"hero_bg": "linear-gradient(135deg, #ecfdf5 0%, #d1fae5 100%)", "accent": "#059669", "accent_soft": "#ecfdf5", "border": "#a7f3d0", "ink": "#065f46", "foot_bg": "#f0fdf4"},
            {"hero_bg": "linear-gradient(135deg, #f0fdfa 0%, #ccfbf1 100%)", "accent": "#0d9488", "accent_soft": "#f0fdfa", "border": "#99f6e4", "ink": "#115e59", "foot_bg": "#f0fdfa"},
            {"hero_bg": "linear-gradient(135deg, #fffbeb 0%, #fef3c7 100%)", "accent": "#d97706", "accent_soft": "#fffbeb", "border": "#fde68a", "ink": "#78350f", "foot_bg": "#fafaf9"},
            {"hero_bg": "linear-gradient(135deg, #eef2ff 0%, #e0e7ff 100%)", "accent": "#4f46e5", "accent_soft": "#eef2ff", "border": "#c7d2fe", "ink": "#312e81", "foot_bg": "#f8fafc"},
            {"hero_bg": "linear-gradient(135deg, #f0f9ff 0%, #e0f2fe 100%)", "accent": "#0284c7", "accent_soft": "#f0f9ff", "border": "#bae6fd", "ink": "#075985", "foot_bg": "#f8fafc"},
            {"hero_bg": "linear-gradient(135deg, #fff7ed 0%, #ffedd5 100%)", "accent": "#ea580c", "accent_soft": "#fff7ed", "border": "#fed7aa", "ink": "#7c2d12", "foot_bg": "#fafaf9"},
            {"hero_bg": "linear-gradient(135deg, #fdf4ff 0%, #fae8ff 100%)", "accent": "#c026d3", "accent_soft": "#fdf4ff", "border": "#f5d0fe", "ink": "#701a75", "foot_bg": "#faf5ff"},
            {"hero_bg": "linear-gradient(135deg, #f7fee7 0%, #ecfccb 100%)", "accent": "#65a30d", "accent_soft": "#f7fee7", "border": "#d9f99d", "ink": "#365314", "foot_bg": "#f7fee7"},
            {"hero_bg": "linear-gradient(135deg, #fef2f2 0%, #fee2e2 100%)", "accent": "#dc2626", "accent_soft": "#fef2f2", "border": "#fecaca", "ink": "#7f1d1d", "foot_bg": "#fef2f2"},
            {"hero_bg": "linear-gradient(135deg, #f0fdf4 0%, #dcfce7 100%)", "accent": "#16a34a", "accent_soft": "#f0fdf4", "border": "#bbf7d0", "ink": "#14532d", "foot_bg": "#f0fdf4"},
            {"hero_bg": "linear-gradient(135deg, #faf5ff 0%, #f3e8ff 100%)", "accent": "#9333ea", "accent_soft": "#faf5ff", "border": "#e9d5ff", "ink": "#581c87", "foot_bg": "#faf5ff"},
            {"hero_bg": "linear-gradient(135deg, #fff1f2 0%, #ffe4e6 100%)", "accent": "#e11d48", "accent_soft": "#fff1f2", "border": "#fecdd3", "ink": "#881337", "foot_bg": "#fff1f2"},
            {"hero_bg": "linear-gradient(135deg, #f8fafc 0%, #e2e8f0 100%)", "accent": "#334155", "accent_soft": "#f1f5f9", "border": "#cbd5e1", "ink": "#0f172a", "foot_bg": "#f1f5f9"},
            {"hero_bg": "linear-gradient(135deg, #f0f9ff 0%, #e0e7ff 100%)", "accent": "#1d4ed8", "accent_soft": "#eff6ff", "border": "#c7d2fe", "ink": "#1e3a8a", "foot_bg": "#f8fafc"},
            {"hero_bg": "linear-gradient(135deg, #ecfeff 0%, #cffafe 100%)", "accent": "#0891b2", "accent_soft": "#ecfeff", "border": "#a5f3fc", "ink": "#164e63", "foot_bg": "#ecfeff"},
        ]
        pal = dict(palettes[s1 % len(palettes)])
        if prompt_dir["color_key"]:
            acc, soft, brd, ink, hbg = prompt_dir["color_key"]
            pal.update({"accent": acc, "accent_soft": soft, "border": brd, "ink": ink, "hero_bg": hbg})

        font_profiles = [
            ("Plus Jakarta Sans", "Plus+Jakarta+Sans:wght@400;500;600;700;800", "16px", "10px"),
            ("Inter", "Inter:wght@400;500;600;700;800", "10px", "8px"),
            ("DM Sans", "DM+Sans:wght@400;500;700", "20px", "12px"),
            ("Manrope", "Manrope:wght@400;500;600;700;800", "14px", "8px"),
            ("Outfit", "Outfit:wght@400;500;600;700;800", "18px", "10px"),
            ("Space Grotesk", "Space+Grotesk:wght@400;500;600;700", "8px", "6px"),
        ]
        font_name, font_query, card_r, btn_r = font_profiles[s2 % len(font_profiles)]

        resolved_email = _resolve_domain_email(domain, email_from_name)
        safe_email = _html.escape(resolved_email)

        ind_label = profile["industry"].replace("_", " ").title()
        tag_candidates = [
            f"{ind_label.upper()} OVERVIEW",
            f"{brand.upper()} — {ind_label.upper()}",
            f"CUSTOM BRIEF • {ind_label.upper()}" if prompt_dir["raw"] else f"ORGANIZATIONAL PROFILE • {ind_label.upper()}",
            f"PRACTICE & SOLUTIONS • {ind_label.upper()}",
            f"GUIDED OVERVIEW FOR {brand.upper()}",
        ]
        headline_candidates = [
            prompt_dir["headline"] if prompt_dir["headline"] else f"Structured Solutions & Clear Guidance at {brand}",
            f"{brand}: {prompt_dir['headline']}" if prompt_dir["headline"] and brand.lower() not in prompt_dir["headline"].lower() else f"Practical {ind_label} Experience Built for {brand}",
            f"Modern Workflows & Clarity with {brand}",
            f"Tailored {ind_label} Resources by {brand}",
            f"Organized Operations & Insights at {brand}",
            f"Direct Access & Clear Information — {brand}",
        ]
        lead_candidates = [
            f"{brand} provides organized information, structured offerings, and direct contact channels tailored to {profile['audience'].lower()}.",
            f"Designed around clear navigation and practical details, {brand} helps visitors explore core topics and reach out via {resolved_email}.",
            f"{brand} presents key capabilities, step-by-step workflows, and helpful answers with editable sample details where business specifics are pending.",
            f"Built for clarity across screen sizes, {brand} connects visitors with relevant sections, answers, and inquiry options at {resolved_email}.",
        ]
        stats_candidates = [
            [("Clear", "Section Structure"), ("Multi-View", "Responsive Layout"), ("Direct", "Inquiry Desk"), ("Editable", "Sample Details")],
            [("Fast", "Page Delivery"), ("Organized", "Topic Sections"), ("Guided", "Next Steps"), ("Open", "Support Channel")],
            [("Clean", "Navigation Flow"), ("Modular", "Content Blocks"), ("Accessible", "Mobile View"), ("Direct", "Email Contact")],
        ]

        base_service_pool = [
            ("Core Offerings Overview", f"Structured summary of primary offerings and workflows presented by {brand} for {profile['audience'].lower()}.", ["Clear scope breakdown", "Sample details included", "Direct inquiry link"]),
            ("Guided Process & Steps", f"Step-by-step walkthrough showing how {brand} organizes initial inquiries and follow-ups.", ["Clear stage order", "Transparent expectations", "Easy next steps"]),
            ("Resource & Topic Highlights", f"Key reference points and helpful background notes curated for {brand} visitors.", ["Organized topics", "Quick-scan summaries", "Helpful context"]),
            ("Client & Visitor Support", f"Straightforward contact options and answers to common questions through {resolved_email}.", ["Direct email desk", "Structured FAQ notes", "Clear response flow"]),
            ("Tailored Program Details", f"Configurable overview section for {brand} where sample items can be customized as needed.", ["Customizable copy", "Clean layout spacing", "Consistent navigation"]),
        ]
        if prompt_dir["topics"]:
            prompt_services = [
                (
                    tp,
                    f"Custom focus area for {brand} shaped by your prompt: {tp.lower()}.",
                    [f"Tailored to {brand}", "Editable sample details", f"Contact {resolved_email}"],
                )
                for tp in prompt_dir["topics"][:4]
            ]
            while len(prompt_services) < 3:
                prompt_services.append(base_service_pool[len(prompt_services)])
            service_pool = prompt_services
        else:
            service_pool = base_service_pool

        steps_pool = [
            ("01. Explore Overview", f"Review {brand}'s core focus areas and general scope."),
            ("02. Compare Details", "Inspect key offerings, process steps, and common questions."),
            ("03. Customize Content", "Update sample text or section details to match final specifications."),
            ("04. Reach Out Directly", f"Send an inquiry or question to {resolved_email}."),
        ]
        outcomes_pool = [
            ("Structured Information Flow", f"Sample overview for {brand} organizing key offerings, process stages, and FAQs in one clear layout.", "Sample Overview Note"),
            ("Editable Placeholder Content", f"Sample notes for {brand}; replace with verified organization details prior to final launch.", "Sample Content Note"),
        ]
        faq_pool = [
            (f"What is the main focus of {brand}?", f"{brand} presents {profile['purpose'].lower()} Visitors can review core topics and reach out via {resolved_email}."),
            ("Are the details shown here final or sample text?", "Some descriptive items use editable sample text until specific organization details are supplied."),
            ("How can someone get in touch?", f"Use the contact form on the page or write directly to {resolved_email}."),
            ("Does the site adapt to mobile and desktop screens?", "Yes, layout grids, typography, and spacing adjust across desktop, tablet, and mobile viewports."),
        ]

        tag_text = tag_candidates[s1 % len(tag_candidates)]
        headline = headline_candidates[s2 % len(headline_candidates)]
        raw_lead = prompt_dir["lead"] if prompt_dir["lead"] else lead_candidates[s3 % len(lead_candidates)]
        stats_pair = stats_candidates[s4 % len(stats_candidates)]
        about_p1 = (
            f"{brand} is tailored around your prompt ({raw_lead}) while serving {profile['audience'].lower()}."
            if prompt_dir["raw"]
            else f"{brand} presents {profile['purpose'].lower()} designed for {profile['audience'].lower()}."
        )
        about_p2 = f"Where specific business records are not yet provided, clearly marked sample details are used and can be updated anytime via {resolved_email}."

        chosen_services = [service_pool[(s2 + i * 2) % len(service_pool)] for i in range(3)]
        if prompt_dir["raw"] and prompt_dir["topics"]:
            headline = prompt_dir["headline"] or f"{brand} — {prompt_dir['topics'][0]}"
            raw_lead = prompt_dir["lead"]
            chosen_services = service_pool[:3]

        steps_list = [steps_pool[(s3 + i) % len(steps_pool)] for i in range(4)]
        outcomes_list = [outcomes_pool[(s4 + i) % len(outcomes_pool)] for i in range(2)]
        chosen_faqs = [faq_pool[(s5 + i) % len(faq_pool)] for i in range(3)]

        about_headings = [
            f"About {brand}",
            f"Inside {brand}",
            f"Overview of {brand}",
            f"What to Expect from {brand}",
        ]
        about_h = about_headings[s6 % len(about_headings)]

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

        if template_id == 0:
            hero_html = f"""
            <section id="home" class="hero-soft-split">
              <div class="container grid-hero">
                <div>
                  <span class="chip-tint">{_html.escape(tag_text)}</span>
                  <h1>{safe_headline}</h1>
                  <p class="hero-p-dark">{subhead}</p>
                  <div class="btn-row">
                    <a href="#contact" class="btn-solid">Get in Touch</a>
                    <a href="#services" class="btn-outline">Explore Offerings</a>
                  </div>
                </div>
                <div class="light-frame">
                  <div class="gc-head-light"><span>{safe_brand} Summary</span><span class="live-pill">Overview</span></div>
                  <svg viewBox="0 0 420 210" width="100%" xmlns="http://www.w3.org/2000/svg">
                    <rect width="420" height="210" rx="10" fill="#f8fafc"/>
                    <rect x="16" y="16" width="186" height="64" rx="8" fill="#ffffff" stroke="{pal["border"]}"/>
                    <text x="28" y="38" fill="#64748b" font-size="11" font-family="sans-serif">{_html.escape(stats_pair[0][1])}</text>
                    <text x="28" y="64" fill="{pal["ink"]}" font-size="20" font-weight="bold" font-family="sans-serif">{_html.escape(stats_pair[0][0])}</text>
                    <rect x="216" y="16" width="188" height="64" rx="8" fill="#ffffff" stroke="{pal["border"]}"/>
                    <text x="228" y="38" fill="#64748b" font-size="11" font-family="sans-serif">{_html.escape(stats_pair[1][1])}</text>
                    <text x="228" y="64" fill="{pal["accent"]}" font-size="20" font-weight="bold" font-family="sans-serif">{_html.escape(stats_pair[1][0])}</text>
                    <path d="M24,178 Q95,165 155,148 T285,118 T396,94 L396,190 L24,190 Z" fill="{pal["accent"]}" opacity="0.16"/>
                    <path d="M24,178 Q95,165 155,148 T285,118 T396,94" fill="none" stroke="{pal["accent"]}" stroke-width="3" stroke-linecap="round"/>
                    <circle cx="285" cy="118" r="4.5" fill="{pal["ink"]}"/><circle cx="396" cy="94" r="5" fill="{pal["accent"]}"/>
                  </svg>
                </div>
              </div>
            </section>"""
        elif template_id == 1:
            hero_html = f"""
            <section id="home" class="hero-editorial">
              <div class="container grid-hero-alt">
                <div class="bento-showcase">
                  <div class="bento-top">
                    <div class="b-tile light-card"><small>{_html.escape(stats_pair[0][1])}</small><strong>{_html.escape(stats_pair[0][0])}</strong></div>
                    <div class="b-tile accent"><small>{_html.escape(stats_pair[1][1])}</small><strong>{_html.escape(stats_pair[1][0])}</strong></div>
                  </div>
                  <div class="bento-bottom">
                    <div class="b-label">Key Topics — {safe_brand}</div>
                    <div class="b-pills">
                      <span>• {_html.escape(chosen_services[0][0])}</span>
                      <span>• {_html.escape(chosen_services[1][0])}</span>
                      <span>• {_html.escape(chosen_services[2][0])}</span>
                    </div>
                  </div>
                </div>
                <div>
                  <span class="chip-tint">{_html.escape(tag_text)}</span>
                  <h1>{safe_headline}</h1>
                  <p class="hero-p-dark">{subhead}</p>
                  <div class="btn-row">
                    <a href="#contact" class="btn-solid">Contact {safe_brand}</a>
                    <a href="#process" class="btn-outline">View Steps</a>
                  </div>
                </div>
              </div>
            </section>"""
        elif template_id == 2:
            hero_html = f"""
            <section id="home" class="hero-banner-light">
              <div class="container banner-inner">
                <span class="chip-tint">{_html.escape(tag_text)}</span>
                <h1>{safe_headline}</h1>
                <p class="hero-p-dark">{subhead}</p>
                <div class="btn-row center">
                  <a href="#contact" class="btn-solid">Connect With {safe_brand}</a>
                  <a href="#services" class="btn-outline">Browse Sections</a>
                </div>
              </div>
            </section>"""
        else:
            hero_html = f"""
            <section id="home" class="hero-asymmetric">
              <div class="container grid-hero">
                <div>
                  <span class="chip-tint">{_html.escape(tag_text)}</span>
                  <h1>{safe_headline}</h1>
                  <p class="hero-p-dark">{subhead}</p>
                  <div class="btn-row">
                    <a href="#contact" class="btn-solid">Send an Inquiry</a>
                    <a href="#about" class="btn-outline">About {safe_brand}</a>
                  </div>
                </div>
                <div class="exec-panel-light">
                  <div class="ep-tag-light">FEATURED TOPICS</div>
                  <h3>Highlights from {safe_brand}</h3>
                  <ul class="ep-list-light">
                    <li><strong>01.</strong> {_html.escape(chosen_services[0][0])}</li>
                    <li><strong>02.</strong> {_html.escape(chosen_services[1][0])}</li>
                    <li><strong>03.</strong> {_html.escape(chosen_services[2][0])}</li>
                  </ul>
                  <div class="ep-foot-light">Contact: {safe_email}</div>
                </div>
              </div>
            </section>"""

        stats_cards = "\n".join(
            f"""<div class="m-card"><div class="m-val">{_html.escape(val)}</div><div class="m-lbl">{_html.escape(lbl)}</div></div>"""
            for val, lbl in stats_pair
        )

        if (s3 % 2) == 0:
            services_block = f"""
            <div class="cards-3">
              {"".join(f'''<div class="feature-card">
                <div class="fc-top"><span class="fc-idx">0{i+1}</span><span class="fc-tag">{safe_brand}</span></div>
                <h3>{_html.escape(chosen_services[i][0])}</h3>
                <p>{_html.escape(chosen_services[i][1])}</p>
                <ul class="fc-bullets">{"".join(f"<li>• {_html.escape(b)}</li>" for b in chosen_services[i][2])}</ul>
                <a href="#contact" class="fc-link">Get Details →</a>
              </div>''' for i in range(3))}
            </div>"""
        else:
            services_block = f"""
            <div class="zigzag-list">
              {"".join(f'''<div class="zz-row">
                <div class="zz-content">
                  <span class="fc-idx">0{i+1}</span>
                  <h3>{_html.escape(chosen_services[i][0])}</h3>
                  <p>{_html.escape(chosen_services[i][1])}</p>
                  <a href="#contact" class="fc-link">Learn More →</a>
                </div>
                <div class="zz-box">
                  <div class="zz-box-head">Key Points</div>
                  <ul class="fc-bullets">{"".join(f"<li>• {_html.escape(b)}</li>" for b in chosen_services[i][2])}</ul>
                </div>
              </div>''' for i in range(3))}
            </div>"""

        steps_block = "\n".join(
            f"""<div class="step-card"><div class="st-head">{_html.escape(st[0])}</div><p>{_html.escape(st[1])}</p></div>"""
            for st in steps_list
        )

        outcomes_block = "\n".join(
            f"""<div class="outcome-card">
              <div class="oc-metric">{_html.escape(oc[0])}</div>
              <p>{_html.escape(oc[1])}</p>
              <div class="oc-role">— {_html.escape(oc[2])}</div>
            </div>"""
            for oc in outcomes_list
        )

        faqs_block = "\n".join(
            f"""<details class="faq-item" {"open" if i == 0 else ""}>
              <summary>{_html.escape(q)}</summary>
              <p>{_html.escape(a)}</p>
            </details>"""
            for i, (q, a) in enumerate(chosen_faqs)
        )

        sec_about = f"""
        <section id="about" class="sec">
          <div class="container">
            <div class="sec-head">
              <span class="kicker">Overview</span>
              <h2>{_html.escape(about_h)}</h2>
            </div>
            <div class="about-split">
              <p>{_html.escape(about_p1)}</p>
              <p>{_html.escape(about_p2)}</p>
            </div>
          </div>
        </section>"""

        sec_services = f"""
        <section id="services" class="sec sec-tint">
          <div class="container">
            <div class="sec-head">
              <span class="kicker">Offerings</span>
              <h2>Key Areas at {safe_brand}</h2>
            </div>
            {services_block}
          </div>
        </section>"""

        sec_process = f"""
        <section id="process" class="sec">
          <div class="container">
            <div class="sec-head">
              <span class="kicker">Workflow</span>
              <h2>How {safe_brand} Guides Visitors</h2>
            </div>
            <div class="steps-4">
              {steps_block}
            </div>
            <div class="outcomes-2">
              {outcomes_block}
            </div>
          </div>
        </section>"""

        sec_faq = f"""
        <section id="faq" class="sec sec-tint">
          <div class="container">
            <div class="sec-head">
              <span class="kicker">Questions</span>
              <h2>Frequently Asked Questions</h2>
            </div>
            <div class="faq-wrap">
              {faqs_block}
            </div>
          </div>
        </section>"""

        ordered_sections = [sec_about, sec_services, sec_process]
        if include_faq or "faq" in prompt_dir["raw"].lower():
            ordered_sections.append(sec_faq)
        if not include_faq and "faq" not in prompt_dir["raw"].lower():
            rot = s7 % len(ordered_sections)
            ordered_sections = ordered_sections[rot:] + ordered_sections[:rot]
        middle_html = "".join(ordered_sections)

        faq_nav_link = '<a href="#faq">FAQ</a>' if (include_faq or "faq" in prompt_dir["raw"].lower()) else ""

        context_images_html = _build_context_images_html(
            domain=domain,
            brand=brand,
            bucket=profile["bucket"],
            industry=profile["industry"],
            website_type=resolved_type_key,
            custom_prompt=custom_prompt,
            pal=pal,
            card_r=card_r,
            seed=s5,
            include_photos=include_photos,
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
        )

        spa_script = ""
        if resolved_type_key in ("spa", "csr"):
            spa_script = """
  <script>
    (function() {
      const sections = ["home", "about", "services", "process", "faq", "contact"];
      const showSection = (id) => {
        sections.forEach((secId) => {
          const el = document.getElementById(secId);
          if (el) el.style.display = (secId === id) ? "" : "none";
        });
        const metrics = document.querySelector(".metrics-wrap");
        if (metrics) metrics.style.display = (id === "home") ? "" : "none";
      };
      document.querySelectorAll('header nav a[href^="#"]').forEach((link) => {
        link.addEventListener("click", (e) => {
          e.preventDefault();
          const target = link.getAttribute("href").replace("#", "");
          showSection(target);
        });
      });
    })();
  </script>"""

        pwa_script = ""
        if resolved_type_key == "pwa":
            pwa_script = f"""
  <script>
    (function() {{
      const manifest = {{
        name: "{safe_brand}",
        short_name: "{safe_brand}",
        start_url: "/",
        display: "standalone",
        background_color: "#ffffff",
        theme_color: "{pal['accent']}"
      }};
      const link = document.createElement("link");
      link.rel = "manifest";
      link.href = "data:application/manifest+json," + encodeURIComponent(JSON.stringify(manifest));
      document.head.appendChild(link);
    }})();
  </script>"""

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="description" content="{safe_brand} — {subhead}" />
  <title>{safe_brand} | {safe_headline}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family={font_query}&display=swap" rel="stylesheet" />
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    html {{ scroll-behavior: smooth; }}
    body {{ font-family: '{font_name}', -apple-system, BlinkMacSystemFont, sans-serif; color: #1e293b; background: #ffffff; line-height: 1.65; }}
    .container {{ max-width: 1160px; margin: 0 auto; padding: 0 24px; }}

    header {{ background: rgba(255,255,255,0.96); backdrop-filter: blur(8px); border-bottom: 1px solid #e2e8f0; position: sticky; top: 0; z-index: 50; }}
    .nav-bar {{ display: flex; justify-content: space-between; align-items: center; height: 74px; }}
    .brand {{ display: flex; align-items: center; gap: 11px; font-size: 1.24rem; font-weight: 800; color: {pal["ink"]}; text-decoration: none; letter-spacing: -0.02em; }}
    .brand-icon {{ width: 34px; height: 34px; border-radius: {btn_r}; background: {pal["accent"]}; color: #fff; display: inline-flex; align-items: center; justify-content: center; font-weight: 800; font-size: 0.95rem; }}
    nav {{ display: flex; align-items: center; gap: 22px; }}
    nav a {{ color: #334155; text-decoration: none; font-size: 0.92rem; font-weight: 600; transition: color 0.15s; }}
    nav a:hover {{ color: {pal["accent"]}; }}
    .nav-cta {{ background: {pal["accent"]}; color: #ffffff !important; padding: 9px 18px; border-radius: {btn_r}; font-weight: 700; }}

    .hero-soft-split {{ background: {pal["hero_bg"]}; border-bottom: 1px solid {pal["border"]}; padding: 84px 0; }}
    .hero-editorial {{ background: #ffffff; border-bottom: 1px solid #e2e8f0; padding: 84px 0; }}
    .hero-banner-light {{ background: {pal["hero_bg"]}; border-bottom: 1px solid {pal["border"]}; padding: 92px 0 112px; text-align: center; }}
    .hero-asymmetric {{ background: linear-gradient(180deg, #ffffff 0%, {pal["accent_soft"]} 100%); border-bottom: 1px solid {pal["border"]}; padding: 84px 0; }}

    .grid-hero {{ display: grid; grid-template-columns: 1.15fr 0.95fr; gap: 46px; align-items: center; }}
    .grid-hero-alt {{ display: grid; grid-template-columns: 0.95fr 1.15fr; gap: 46px; align-items: center; }}
    .banner-inner {{ max-width: 820px; margin: 0 auto; }}
    @media (max-width: 900px) {{ .grid-hero, .grid-hero-alt {{ grid-template-columns: 1fr; }} nav {{ gap: 12px; font-size: 0.85rem; }} }}

    .chip-tint {{ display: inline-block; font-size: 0.74rem; font-weight: 800; letter-spacing: 0.08em; color: {pal["accent"]}; background: #ffffff; border: 1px solid {pal["border"]}; padding: 6px 14px; border-radius: 999px; margin-bottom: 18px; }}
    h1 {{ font-size: 2.6rem; font-weight: 800; line-height: 1.14; letter-spacing: -0.025em; margin-bottom: 18px; color: {pal["ink"]}; }}
    .hero-p-dark {{ font-size: 1.08rem; color: #475569; margin-bottom: 30px; }}

    .btn-row {{ display: flex; flex-wrap: wrap; gap: 14px; }}
    .btn-row.center {{ justify-content: center; }}
    .btn-solid {{ background: {pal["accent"]}; color: #ffffff; padding: 13px 26px; border-radius: {btn_r}; font-weight: 700; font-size: 0.95rem; text-decoration: none; box-shadow: 0 8px 20px -6px rgba(15,23,42,0.18); }}
    .btn-outline {{ background: #ffffff; border: 1px solid #cbd5e1; color: #0f172a; padding: 13px 24px; border-radius: {btn_r}; font-weight: 600; font-size: 0.95rem; text-decoration: none; }}

    .light-frame {{ background: #ffffff; border: 1px solid {pal["border"]}; border-radius: {card_r}; padding: 18px; box-shadow: 0 20px 40px -16px rgba(15,23,42,0.10); }}
    .gc-head-light {{ display: flex; justify-content: space-between; align-items: center; color: {pal["ink"]}; font-size: 0.8rem; font-weight: 700; margin-bottom: 12px; }}
    .live-pill {{ background: {pal["accent_soft"]}; color: {pal["accent"]}; border: 1px solid {pal["border"]}; padding: 2px 9px; border-radius: 999px; font-size: 0.72rem; }}

    .bento-showcase {{ display: flex; flex-direction: column; gap: 16px; }}
    .bento-top {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
    .b-tile {{ border-radius: {card_r}; padding: 24px; display: flex; flex-direction: column; gap: 6px; }}
    .b-tile.light-card {{ background: {pal["accent_soft"]}; color: {pal["ink"]}; border: 1px solid {pal["border"]}; }}
    .b-tile.accent {{ background: {pal["accent"]}; color: #fff; }}
    .b-tile small {{ font-size: 0.78rem; opacity: 0.88; }}
    .b-tile strong {{ font-size: 1.75rem; font-weight: 800; }}
    .bento-bottom {{ background: #ffffff; border: 1px solid {pal["border"]}; border-radius: {card_r}; padding: 24px; box-shadow: 0 12px 30px -12px rgba(15,23,42,0.08); }}
    .b-label {{ font-size: 0.8rem; font-weight: 800; color: {pal["ink"]}; margin-bottom: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
    .b-pills {{ display: flex; flex-direction: column; gap: 8px; font-size: 0.92rem; color: #334155; font-weight: 600; }}

    .exec-panel-light {{ background: #ffffff; color: #1e293b; border: 1px solid {pal["border"]}; border-top: 4px solid {pal["accent"]}; border-radius: {card_r}; padding: 34px; box-shadow: 0 20px 40px -16px rgba(15,23,42,0.09); }}
    .ep-tag-light {{ font-size: 0.72rem; font-weight: 800; letter-spacing: 0.08em; color: {pal["accent"]}; margin-bottom: 10px; }}
    .exec-panel-light h3 {{ font-size: 1.32rem; color: {pal["ink"]}; margin-bottom: 18px; }}
    .ep-list-light {{ list-style: none; display: flex; flex-direction: column; gap: 14px; font-size: 0.95rem; color: #334155; margin-bottom: 22px; }}
    .ep-list-light strong {{ color: {pal["accent"]}; margin-right: 6px; }}
    .ep-foot-light {{ border-top: 1px solid #e2e8f0; padding-top: 14px; font-size: 0.85rem; color: #475569; font-weight: 400; }}

    .metrics-wrap {{ margin-top: {"-44px" if template_id == 2 else "0"}; position: relative; z-index: 10; padding: {"0 0 24px" if template_id == 2 else "32px 0"}; background: {"transparent" if template_id == 2 else "#ffffff"}; border-bottom: {"none" if template_id == 2 else "1px solid #e2e8f0"}; }}
    .metrics-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 18px; }}
    @media (max-width: 760px) {{ .metrics-grid {{ grid-template-columns: repeat(2, 1fr); }} }}
    .m-card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: {card_r}; padding: 22px; text-align: center; box-shadow: 0 10px 25px -12px rgba(15,23,42,0.07); }}
    .m-val {{ font-size: 1.65rem; font-weight: 800; color: {pal["ink"]}; }}
    .m-lbl {{ font-size: 0.84rem; color: #64748b; font-weight: 600; margin-top: 3px; }}

    .sec {{ padding: 80px 0; }}
    .sec-tint {{ background: #f8fafc; border-top: 1px solid #e2e8f0; border-bottom: 1px solid #e2e8f0; }}
    .sec-head {{ max-width: 680px; margin-bottom: 42px; }}
    .kicker {{ display: block; font-size: 0.76rem; font-weight: 800; text-transform: uppercase; letter-spacing: 0.08em; color: {pal["accent"]}; margin-bottom: 8px; }}
    h2 {{ font-size: 2rem; font-weight: 800; color: {pal["ink"]}; letter-spacing: -0.02em; line-height: 1.22; }}

    .about-split {{ display: grid; grid-template-columns: 1fr 1fr; gap: 38px; }}
    @media (max-width: 780px) {{ .about-split {{ grid-template-columns: 1fr; }} }}
    .about-split p {{ color: #475569; font-size: 1.02rem; }}

    .cards-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 24px; }}
    @media (max-width: 860px) {{ .cards-3 {{ grid-template-columns: 1fr; }} }}
    .feature-card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: {card_r}; padding: 30px; box-shadow: 0 8px 24px -10px rgba(15,23,42,0.06); display: flex; flex-direction: column; justify-content: space-between; }}
    .fc-top {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }}
    .fc-idx {{ font-size: 0.78rem; font-weight: 800; color: {pal["accent"]}; background: {pal["accent_soft"]}; border: 1px solid {pal["border"]}; padding: 4px 10px; border-radius: 6px; }}
    .fc-tag {{ font-size: 0.74rem; font-weight: 700; color: #64748b; }}
    .feature-card h3 {{ font-size: 1.18rem; color: {pal["ink"]}; margin-bottom: 10px; font-weight: 800; }}
    .feature-card p {{ font-size: 0.94rem; color: #475569; margin-bottom: 16px; }}
    .fc-bullets {{ list-style: none; display: flex; flex-direction: column; gap: 7px; font-size: 0.87rem; color: #334155; font-weight: 600; margin-bottom: 20px; }}
    .fc-link {{ font-size: 0.88rem; font-weight: 700; color: {pal["accent"]}; text-decoration: none; }}

    .zigzag-list {{ display: flex; flex-direction: column; gap: 24px; }}
    .zz-row {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: {card_r}; padding: 32px; display: grid; grid-template-columns: 1.25fr 0.95fr; gap: 32px; align-items: center; box-shadow: 0 6px 20px -10px rgba(15,23,42,0.05); }}
    @media (max-width: 820px) {{ .zz-row {{ grid-template-columns: 1fr; }} }}
    .zz-content h3 {{ font-size: 1.26rem; color: {pal["ink"]}; margin: 12px 0 10px; font-weight: 800; }}
    .zz-content p {{ color: #475569; font-size: 0.95rem; margin-bottom: 16px; }}
    .zz-box {{ background: {pal["accent_soft"]}; border: 1px solid {pal["border"]}; border-radius: {card_r}; padding: 24px; }}
    .zz-box-head {{ font-size: 0.8rem; font-weight: 800; text-transform: uppercase; letter-spacing: 0.05em; color: {pal["ink"]}; margin-bottom: 12px; }}
    .zz-box .fc-bullets {{ margin-bottom: 0; }}

    .steps-4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin-bottom: 44px; }}
    @media (max-width: 900px) {{ .steps-4 {{ grid-template-columns: repeat(2, 1fr); }} }}
    @media (max-width: 540px) {{ .steps-4 {{ grid-template-columns: 1fr; }} }}
    .step-card {{ background: #ffffff; border: 1px solid #e2e8f0; border-top: 3px solid {pal["accent"]}; border-radius: {card_r}; padding: 24px; }}
    .st-head {{ font-weight: 800; font-size: 1rem; color: {pal["ink"]}; margin-bottom: 8px; }}
    .step-card p {{ font-size: 0.89rem; color: #475569; }}

    .outcomes-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }}
    @media (max-width: 760px) {{ .outcomes-2 {{ grid-template-columns: 1fr; }} }}
    .outcome-card {{ background: {pal["accent_soft"]}; color: #1e293b; border: 1px solid {pal["border"]}; border-left: 4px solid {pal["accent"]}; border-radius: {card_r}; padding: 28px 32px; }}
    .oc-metric {{ font-size: 1.35rem; font-weight: 800; color: {pal["ink"]}; margin-bottom: 8px; }}
    .outcome-card p {{ font-size: 0.94rem; color: #334155; margin-bottom: 12px; }}
    .oc-role {{ font-size: 0.82rem; font-weight: 700; color: {pal["accent"]}; }}

    .faq-wrap {{ max-width: 840px; display: flex; flex-direction: column; gap: 14px; }}
    .faq-item {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: {card_r}; padding: 20px 24px; }}
    .faq-item summary {{ font-weight: 700; font-size: 1.02rem; color: {pal["ink"]}; cursor: pointer; }}
    .faq-item p {{ margin-top: 10px; font-size: 0.93rem; color: #475569; }}

    .contact-grid {{ display: grid; grid-template-columns: 1fr 1.35fr; gap: 40px; align-items: start; }}
    @media (max-width: 840px) {{ .contact-grid {{ grid-template-columns: 1fr; }} }}
    .contact-card {{ background: {pal["accent_soft"]}; border: 1px solid {pal["border"]}; border-radius: {card_r}; padding: 32px; }}
    .contact-card h3 {{ color: {pal["ink"]}; font-size: 1.28rem; margin-bottom: 10px; }}
    .contact-card p {{ color: #334155; font-size: 0.95rem; margin-bottom: 14px; }}
    .form-panel {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: {card_r}; padding: 32px; box-shadow: 0 12px 30px -12px rgba(15,23,42,0.08); }}
    .row2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
    @media (max-width: 560px) {{ .row2 {{ grid-template-columns: 1fr; }} }}
    label {{ display: block; font-size: 0.84rem; font-weight: 700; color: #1e293b; margin-bottom: 6px; }}
    input, textarea {{ width: 100%; padding: 11px 14px; margin-bottom: 16px; border: 1px solid #cbd5e1; border-radius: {btn_r}; font-family: inherit; font-size: 0.94rem; }}
    button[type="submit"] {{ background: {pal["accent"]}; color: #ffffff; border: none; padding: 13px 26px; border-radius: {btn_r}; font-weight: 700; font-size: 0.95rem; cursor: pointer; }}

    footer {{ background: {pal["foot_bg"]}; color: #475569; border-top: 1px solid #e2e8f0; padding: 40px 0; font-size: 0.88rem; }}
    .foot-row {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; }}
    .foot-link {{ color: {pal["ink"]}; font-weight: 600; text-decoration: none; border-bottom: 1px solid transparent; transition: border-color 0.15s, color 0.15s; }}
    .foot-link:hover {{ color: {pal["accent"]}; border-bottom-color: {pal["accent"]}; }}
  </style>
</head>
<body>
  <header>
    <div class="container nav-bar">
      <a href="#home" class="brand"><span class="brand-icon">{_html.escape(brand[0].upper())}</span>{safe_brand}</a>
      <nav>
        <a href="#home">Home</a>
        <a href="#about">About</a>
        <a href="#services">Services</a>
        <a href="#process">Process</a>
        {faq_nav_link}
        <a href="#contact" class="nav-cta">Contact</a>
      </nav>
    </div>
  </header>

  {hero_html}

  <div class="metrics-wrap">
    <div class="container metrics-grid">
      {stats_cards}
    </div>
  </div>

  {middle_html}

  {context_images_html}

  <section id="contact" class="sec">
    <div class="container contact-grid">
      <div class="contact-card">
        <span class="kicker">Direct Desk</span>
        <h3>Connect with {safe_brand}</h3>
        <p>Reach our advisory desk directly by email for inquiries, reviews, and documentation requests.</p>
        {contact_info_html}
      </div>
      <div class="form-panel">
        <form onsubmit="event.preventDefault(); document.getElementById('formAck').textContent='Thank you. Your inquiry has been received by {safe_brand} ({safe_email}).';">
          <div class="row2">
            <div>
              <label>Full Name</label>
              <input type="text" required placeholder="Alex Morgan" />
            </div>
            <div>
              <label>Work Email</label>
              <input type="email" required placeholder="alex@company.com" />
            </div>
          </div>
          <label>Subject</label>
          <input type="text" required placeholder="General Inquiry" />
          <label>Message</label>
          <textarea rows="4" required placeholder="Tell us how {safe_brand} can assist you..."></textarea>
          <button type="submit">Send Inquiry</button>
          <p id="formAck" style="margin-top:12px;color:#047857;font-weight:700;font-size:0.9rem;"></p>
        </form>
      </div>
    </div>
  </section>

  {newsletter_html}

  <footer>
    <div class="container foot-row">
      <div>&copy; 2026 {safe_brand} ({safe_domain}). All rights reserved.{infoscience_footer_html}{footer_links_html}</div>
      {footer_right_html}
    </div>
  </footer>
  {optional_modals_html}
{spa_script}{pwa_script}
</body>
</html>"""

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
        }

    try:
        raw_text = data.get("domains_text", "") or ""
        seen = set()
        domains = []
        for line in raw_text.replace(",", "\n").splitlines():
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

        action = (data.get("s3_action") or data.get("action") or "deploy").strip().lower()
        website_type = (data.get("website_type") or "auto").strip().lower()
        industry = (data.get("industry") or "auto_domain").strip().lower()
        custom_industry = (data.get("custom_industry") or "").strip()
        reference_url = (data.get("reference_url") or "").strip()
        custom_prompt = (data.get("custom_prompt") or "").strip()
        use_gemini = str(data.get("use_gemini", "false")).lower() == "true"
        gemini_api_key = (data.get("gemini_api_key") or "").strip()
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
                            if "s3-website" in rcontent or rname in (domain, f"www.{domain}"):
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
                try:
                    if aws_region == "us-east-1":
                        s3_client.create_bucket(Bucket=domain)
                    else:
                        s3_client.create_bucket(
                            Bucket=domain,
                            CreateBucketConfiguration={"LocationConstraint": aws_region},
                        )
                    website_created = f"Created ({aws_region})"
                except ClientError as ce:
                    err_code = ce.response.get("Error", {}).get("Code", "")
                    if err_code in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                        website_created = f"Exists ({aws_region})"
                    else:
                        raise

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
                s3_client.put_bucket_policy(Bucket=domain, Policy=json.dumps(policy))
                s3_client.put_bucket_website(
                    Bucket=domain,
                    WebsiteConfiguration={
                        "IndexDocument": {"Suffix": "index.html"},
                        "ErrorDocument": {"Key": "index.html"},
                    },
                )

                gen_engine = "Local Engine"
                site_html = None
                if use_gemini:
                    site_html = _generate_gemini_full_html(
                        domain=domain,
                        brand=_humanize_brand(domain),
                        website_type=website_type,
                        industry=industry,
                        custom_prompt=custom_prompt,
                        reference_url=reference_url,
                        gemini_api_key=gemini_api_key,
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
                    if site_html:
                        gen_engine = "Gemini AI"

                site_payload = _build_domain_site_payload(
                    domain,
                    industry,
                    custom_prompt,
                    reference_url,
                    batch_idx=idx,
                    website_type=website_type,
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
                )
                if not site_html:
                    site_html = site_payload["html"]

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

                s3_client.put_object(
                    Bucket=domain,
                    Key="index.html",
                    Body=site_html.encode("utf-8"),
                    ContentType="text/html; charset=utf-8",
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

            if hdrs and zone_id:
                added_hosts = []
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
                    cst, _ = _cf_call(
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
                    if cst in (200, 201):
                        added_hosts.append(f"{host} CNAME")

                records_added = f"Added ({', '.join(added_hosts)})" if added_hosts else "Updated CNAME"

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
                "ok": True,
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

        results = await asyncio.gather(*(asyncio.to_thread(_process_one, d, idx) for idx, d in enumerate(domains)))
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