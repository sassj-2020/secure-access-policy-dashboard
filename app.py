#!/usr/bin/env python3
"""
Secure Access Policy Toggle Dashboard
=====================================

A small, self-hostable web app to view specific Cisco Secure Access *Access
Policy* rules, flip them enabled/disabled, and schedule a rule to stay enabled
for a set duration then auto-disable. Optionally gated behind Duo SSO (SAML).

It runs entirely on your own machine and talks directly to the Secure Access
API, so your API key secret never leaves your host.

Secure Access API endpoints used:
  - POST /auth/v2/token        (client-credentials -> bearer token)
  - GET  /policies/v2/rules    (list access rules)   scope: policies.rules:read
  - PUT  /policies/v2/rules    (enable/disable)       scope: policies.rules:write

All configuration comes from environment variables (see .env.example).
Run:  python app.py
"""

import base64
import json
import os
import re
import sys
import time
import threading
from datetime import timedelta
from functools import wraps
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, request, Response, session, redirect

# --- .env loading (no hard dependency on python-dotenv) ----------------------
def _load_dotenv(path=".env"):
    if not os.path.exists(path):
        return
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))

_load_dotenv()


def _flag(name, default=False):
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


# --- Config ------------------------------------------------------------------
API_BASE = os.environ.get("SECURE_ACCESS_API_BASE", "https://api.sse.cisco.com").rstrip("/")
TOKEN_URL = f"{API_BASE}/auth/v2/token"
RULES_URL = f"{API_BASE}/policies/v2/rules"

KEY = os.environ.get("SECURE_ACCESS_KEY", "")
SECRET = os.environ.get("SECURE_ACCESS_SECRET", "")

TARGET_RULE_NAMES = [
    n.strip()
    for n in os.environ.get(
        "SECURE_ACCESS_RULE_NAMES", "Lego World Admin Access,Lego World Access"
    ).split(",")
    if n.strip()
]

HTTP_TIMEOUT = 30
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "5000"))
USE_HTTPS = _flag("USE_HTTPS")
DEBUG_ENDPOINTS = _flag("DEBUG_ENDPOINTS")
SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "8"))

APP_DIR = os.path.dirname(os.path.abspath(__file__))
SCHED_FILE = os.path.join(APP_DIR, "schedules.json")

app = Flask(__name__)

# A persistent FLASK_SECRET keeps you logged in across restarts; without one we
# generate a random key per run (sessions reset on restart — still safe).
_HAVE_SECRET = bool(os.environ.get("FLASK_SECRET"))
app.secret_key = os.environ.get("FLASK_SECRET") or base64.b16encode(os.urandom(32)).decode()

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_flag("COOKIE_SECURE") or USE_HTTPS,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_HOURS),
    MAX_CONTENT_LENGTH=256 * 1024,  # refuse oversized request bodies
)

# --- SAML / Duo SSO (optional) ----------------------------------------------
SAML_IDP_ENTITY_ID = os.environ.get("SAML_IDP_ENTITY_ID", "")
SAML_IDP_SSO_URL = os.environ.get("SAML_IDP_SSO_URL", "")
SAML_IDP_SLO_URL = os.environ.get("SAML_IDP_SLO_URL", "")
SAML_IDP_X509 = os.environ.get("SAML_IDP_X509_CERT", "")
SAML_SP_ENTITY_ID = os.environ.get("SAML_SP_ENTITY_ID", f"http://localhost:{PORT}/saml/metadata")
SAML_SP_ACS_URL = os.environ.get("SAML_SP_ACS_URL", f"http://localhost:{PORT}/saml/acs")
SAML_ALLOWED = [e.strip().lower() for e in os.environ.get("SAML_ALLOWED_EMAILS", "").split(",") if e.strip()]

try:
    from onelogin.saml2.auth import OneLogin_Saml2_Auth
    from onelogin.saml2.settings import OneLogin_Saml2_Settings
    _SAML_LIB = True
except Exception:
    _SAML_LIB = False

AUTH_ENABLED = _SAML_LIB and bool(SAML_IDP_SSO_URL and SAML_IDP_X509 and SAML_IDP_ENTITY_ID)


def _saml_settings():
    return {
        "strict": True,
        "debug": False,
        "sp": {
            "entityId": SAML_SP_ENTITY_ID,
            "assertionConsumerService": {
                "url": SAML_SP_ACS_URL,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            },
            "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        },
        "idp": {
            "entityId": SAML_IDP_ENTITY_ID,
            "singleSignOnService": {
                "url": SAML_IDP_SSO_URL,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            },
            "x509cert": SAML_IDP_X509,
        },
        "security": {
            "wantAssertionsSigned": True,
            "wantMessagesSigned": False,
            "wantAttributeStatement": False,
            "requestedAuthnContext": False,
        },
    }


def _prepare_saml(req):
    return {
        "https": "on" if (req.scheme == "https" or USE_HTTPS) else "off",
        "http_host": req.host,
        "script_name": req.path,
        "get_data": req.args.copy(),
        "post_data": req.form.copy(),
    }


def login_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if AUTH_ENABLED and not session.get("user"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required", "login": "/saml/login"}), 401
            return redirect("/saml/login")
        return f(*args, **kwargs)
    return wrapped


# --- Hardening: CSRF/origin guard + security headers ------------------------
@app.before_request
def _origin_guard():
    """Block cross-origin state-changing requests (defense in depth with the
    SameSite=Lax session cookie). The SAML ACS is exempt: it's an unauthenticated
    cross-site POST from the IdP, validated by the signed assertion instead."""
    if request.method in ("POST", "PUT", "DELETE", "PATCH") and request.path != "/saml/acs":
        origin = request.headers.get("Origin")
        if origin:
            netloc = urlparse(origin).netloc
            if netloc and netloc != request.host:
                return jsonify({"error": "Cross-origin request blocked."}), 403


@app.after_request
def _security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; form-action 'self' https:; "
        "frame-ancestors 'none'; base-uri 'none'",
    )
    return resp


# --- Token cache (thread-safe) ----------------------------------------------
_token_lock = threading.Lock()
_token_cache = {"access_token": None, "expires_at": 0.0, "scope": None}


class ApiError(Exception):
    def __init__(self, message, status=502, detail=None):
        super().__init__(message)
        self.message, self.status, self.detail = message, status, detail


def _require_creds():
    if not KEY or not SECRET:
        raise ApiError("Missing credentials. Set SECURE_ACCESS_KEY and SECURE_ACCESS_SECRET (see .env.example).",
                       status=500)


def get_token():
    _require_creds()
    with _token_lock:
        now = time.time()
        if _token_cache["access_token"] and now < _token_cache["expires_at"] - 60:
            return _token_cache["access_token"]
        basic = base64.b64encode(f"{KEY}:{SECRET}".encode()).decode()
        try:
            resp = requests.post(
                TOKEN_URL,
                headers={"Authorization": f"Basic {basic}",
                         "Content-Type": "application/x-www-form-urlencoded",
                         "Accept": "application/json"},
                data={"grant_type": "client_credentials"}, timeout=HTTP_TIMEOUT)
        except requests.RequestException as exc:
            raise ApiError(f"Could not reach token endpoint: {exc}", status=502)
        if resp.status_code != 200:
            raise ApiError("Authentication failed. Check the API key/secret and its scopes.",
                           status=resp.status_code, detail=_safe_body(resp))
        data = resp.json()
        _token_cache["access_token"] = data["access_token"]
        _token_cache["expires_at"] = now + float(data.get("expires_in", 3600))
        _token_cache["scope"] = data.get("scope")
        return _token_cache["access_token"]


def _safe_body(resp):
    try:
        return resp.json()
    except Exception:
        return resp.text[:1000]


def _auth_headers():
    return {"Authorization": f"Bearer {get_token()}", "Accept": "application/json",
            "Content-Type": "application/json"}


def _extract_rules(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("results", "result", "rules", "data", "items", "accessRules"):
            v = data.get(k)
            if isinstance(v, list):
                return v
        for v in data.values():
            if isinstance(v, list) and (not v or isinstance(v[0], dict)):
                return v
    return []


def list_rules():
    try:
        resp = requests.get(RULES_URL, headers=_auth_headers(), params={"limit": 100}, timeout=HTTP_TIMEOUT)
    except requests.RequestException as exc:
        raise ApiError(f"Could not reach rules endpoint: {exc}", status=502)
    if resp.status_code == 401:
        _token_cache["access_token"] = None
    if resp.status_code != 200:
        raise ApiError("Failed to list rules.", status=resp.status_code, detail=_safe_body(resp))
    return _extract_rules(resp.json())


def set_rule_enabled(rule_id, enabled):
    body = {"ruleIds": [int(rule_id)], "properties": [{"ruleIsEnabled": bool(enabled)}]}
    try:
        resp = requests.put(RULES_URL, headers=_auth_headers(), json=body, timeout=HTTP_TIMEOUT)
    except requests.RequestException as exc:
        raise ApiError(f"Could not reach rules endpoint: {exc}", status=502)
    if resp.status_code == 401:
        _token_cache["access_token"] = None
    if resp.status_code not in (200, 207):
        raise ApiError("Failed to update rule.", status=resp.status_code, detail=_safe_body(resp))
    return _safe_body(resp)


def _valid_rule_id(rid):
    return bool(re.fullmatch(r"\d{1,19}", str(rid)))


# --- Scheduling --------------------------------------------------------------
_sched_lock = threading.Lock()
_schedules = {}


def _load_schedules():
    global _schedules
    try:
        with open(SCHED_FILE) as f:
            _schedules = {str(k): v for k, v in json.load(f).items()}
    except Exception:
        _schedules = {}


def _save_schedules():
    try:
        with open(SCHED_FILE, "w") as f:
            json.dump(_schedules, f)
    except Exception as exc:
        print(f"[sched] save failed: {exc}", file=sys.stderr)


def _scheduler_loop():
    while True:
        now, due = time.time(), []
        with _sched_lock:
            for rid, s in list(_schedules.items()):
                if s.get("disableAt", 0) <= now:
                    due.append(s)
                    _schedules.pop(rid, None)
            if due:
                _save_schedules()
        for s in due:
            try:
                set_rule_enabled(s["ruleId"], False)
                print(f"[sched] auto-disabled rule {s['ruleId']} ({s.get('ruleName')})", file=sys.stderr)
            except Exception as exc:
                print(f"[sched] auto-disable FAILED for {s['ruleId']}: {exc}", file=sys.stderr)
                with _sched_lock:
                    _schedules.setdefault(str(s["ruleId"]), s)
                    _save_schedules()
        time.sleep(5)


# --- API routes --------------------------------------------------------------
@app.get("/api/rules")
@login_required
def api_rules():
    try:
        rules = list_rules()
    except ApiError as exc:
        return jsonify({"error": exc.message, "detail": exc.detail}), exc.status
    by_name = {}
    for r in rules:
        name = r.get("ruleName") or r.get("name")
        if name:
            by_name[name.lower()] = r
    out = []
    with _sched_lock:
        for want in TARGET_RULE_NAMES:
            r = by_name.get(want.lower())
            if r:
                rid = r.get("ruleId") or r.get("id")
                sched = _schedules.get(str(rid))
                out.append({"ruleName": r.get("ruleName") or want, "ruleId": rid,
                            "ruleAction": r.get("ruleAction"), "rulePriority": r.get("rulePriority"),
                            "ruleIsEnabled": bool(r.get("ruleIsEnabled")),
                            "ruleIsDefault": bool(r.get("ruleIsDefault")), "found": True,
                            "disableAt": sched["disableAt"] if sched else None})
            else:
                out.append({"ruleName": want, "ruleId": None, "found": False,
                            "ruleIsEnabled": False, "ruleIsDefault": False, "disableAt": None})
    return jsonify({"rules": out})


@app.put("/api/rules/<rule_id>")
@login_required
def api_toggle(rule_id):
    if not _valid_rule_id(rule_id):
        return jsonify({"error": "Invalid rule id."}), 400
    enabled = bool((request.get_json(silent=True) or {}).get("enabled"))
    try:
        set_rule_enabled(rule_id, enabled)
    except ApiError as exc:
        return jsonify({"error": exc.message, "detail": exc.detail}), exc.status
    with _sched_lock:
        if _schedules.pop(str(rule_id), None) is not None:
            _save_schedules()
    return jsonify({"ok": True, "ruleId": rule_id, "enabled": enabled})


@app.post("/api/schedule")
@login_required
def api_schedule():
    payload = request.get_json(silent=True) or {}
    rule_id, rule_name = payload.get("ruleId"), payload.get("ruleName")
    if not _valid_rule_id(rule_id):
        return jsonify({"error": "Invalid rule id."}), 400
    try:
        minutes = float(payload.get("minutes"))
    except (TypeError, ValueError):
        minutes = 0
    # cap the window at 24h to avoid a stuck-open rule from a typo
    if minutes <= 0 or minutes > 24 * 60:
        return jsonify({"error": "Duration must be between 1 minute and 24 hours."}), 400
    try:
        set_rule_enabled(rule_id, True)
    except ApiError as exc:
        return jsonify({"error": exc.message, "detail": exc.detail}), exc.status
    disable_at = time.time() + minutes * 60
    with _sched_lock:
        _schedules[str(rule_id)] = {"ruleId": int(rule_id),
                                    "ruleName": str(rule_name)[:120] if rule_name else None,
                                    "disableAt": disable_at}
        _save_schedules()
    return jsonify({"ok": True, "ruleId": rule_id, "disableAt": disable_at})


@app.delete("/api/schedule/<rule_id>")
@login_required
def api_cancel_schedule(rule_id):
    if not _valid_rule_id(rule_id):
        return jsonify({"error": "Invalid rule id."}), 400
    with _sched_lock:
        existed = _schedules.pop(str(rule_id), None) is not None
        if existed:
            _save_schedules()
    return jsonify({"ok": True, "cancelled": existed})


@app.get("/api/me")
def api_me():
    return jsonify({"auth": AUTH_ENABLED, "user": session.get("user")})


@app.get("/api/raw")
@login_required
def api_raw():
    if not DEBUG_ENDPOINTS:
        return jsonify({"error": "Diagnostic endpoint disabled. Set DEBUG_ENDPOINTS=1 to enable."}), 404
    try:
        token = get_token()
    except ApiError as exc:
        return jsonify({"stage": "token", "error": exc.message, "detail": exc.detail}), exc.status
    try:
        resp = requests.get(RULES_URL, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                            params={"limit": 100}, timeout=HTTP_TIMEOUT)
    except requests.RequestException as exc:
        return jsonify({"stage": "rules", "error": str(exc)}), 502
    return jsonify({"scopes": _token_cache.get("scope"), "api_base": API_BASE,
                    "status": resp.status_code, "raw": _safe_body(resp)})


# --- SAML routes -------------------------------------------------------------
@app.get("/saml/login")
def saml_login():
    if not AUTH_ENABLED:
        return redirect("/")
    auth = OneLogin_Saml2_Auth(_prepare_saml(request), _saml_settings())
    return redirect(auth.login())


@app.post("/saml/acs")
def saml_acs():
    if not AUTH_ENABLED:
        return redirect("/")
    auth = OneLogin_Saml2_Auth(_prepare_saml(request), _saml_settings())
    auth.process_response()
    errors = auth.get_errors()
    if errors:
        return Response("SAML error: " + ", ".join(errors) + " — " + (auth.get_last_error_reason() or ""),
                        status=401, mimetype="text/plain")
    if not auth.is_authenticated():
        return Response("SAML authentication failed.", status=401, mimetype="text/plain")
    nameid = (auth.get_nameid() or "").strip()
    if SAML_ALLOWED and nameid.lower() not in SAML_ALLOWED:
        return Response(f"User {nameid} is not permitted.", status=403, mimetype="text/plain")
    session.clear()
    session.permanent = True
    session["user"] = {"nameid": nameid}
    return redirect("/")


@app.get("/saml/metadata")
def saml_metadata():
    settings = OneLogin_Saml2_Settings(_saml_settings(), sp_validation_only=True)
    metadata = settings.get_sp_metadata()
    errors = settings.validate_metadata(metadata)
    if errors:
        return Response(", ".join(errors), status=500, mimetype="text/plain")
    return Response(metadata, mimetype="text/xml")


@app.get("/logout")
def logout():
    session.clear()
    # If a Duo SLO URL is configured, end the Duo SSO session too (forces fresh MFA).
    if AUTH_ENABLED and SAML_IDP_SLO_URL:
        return redirect(SAML_IDP_SLO_URL)
    return redirect("/")


@app.get("/")
@login_required
def index():
    return Response(DASHBOARD_HTML, mimetype="text/html")


# --- Dashboard (single-page UI) ---------------------------------------------
DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Secure Access — Policy Toggle</title>
<style>
  :root{--bg:#0b1220;--panel:#131c2e;--panel2:#1b2740;--line:#243149;--text:#e8eef9;
    --muted:#93a1bf;--accent:#17b26a;--accent2:#4b9bff;--danger:#f05252;--warn:#f6b73c;}
  *{box-sizing:border-box}
  body{margin:0;background:linear-gradient(180deg,#0b1220,#0d1526);color:var(--text);
    font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
  header{padding:22px 28px;border-bottom:1px solid var(--line);display:flex;align-items:center;
    gap:14px;flex-wrap:wrap;background:rgba(10,16,30,.6)}
  header h1{font-size:18px;margin:0;font-weight:650;letter-spacing:.2px}
  .dot{width:9px;height:9px;border-radius:50%;background:var(--muted);box-shadow:0 0 0 4px rgba(147,161,191,.12)}
  .dot.ok{background:var(--accent);box-shadow:0 0 0 4px rgba(23,178,106,.15)}
  .dot.err{background:var(--danger);box-shadow:0 0 0 4px rgba(240,82,82,.15)}
  .status{color:var(--muted);font-size:13px}
  .who{margin-left:auto;color:var(--muted);font-size:12.5px}
  .who a{color:var(--accent2);text-decoration:none}
  .wrap{max-width:760px;margin:0 auto;padding:24px 28px 60px}
  .toolbar{display:flex;gap:12px;align-items:center;margin-bottom:18px;justify-content:flex-end}
  button.refresh{background:var(--panel2);border:1px solid var(--line);color:var(--text);
    padding:9px 15px;border-radius:10px;cursor:pointer}
  button.refresh:hover{border-color:var(--accent2)}
  .rule{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:20px;margin-bottom:16px}
  .rule.notfound{opacity:.75;border-style:dashed}
  .row{display:flex;align-items:center;gap:16px}
  .meta{flex:1;min-width:0}
  .name{font-weight:650;font-size:16px}
  .pill{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;font-weight:700;padding:3px 10px;
    border-radius:999px;text-transform:uppercase;letter-spacing:.5px;margin-top:6px}
  .pill.on{color:#9ff0c6;background:rgba(23,178,106,.14);border:1px solid rgba(23,178,106,.35)}
  .pill.off{color:#c7d2e6;background:rgba(147,161,191,.12);border:1px solid rgba(147,161,191,.3)}
  .pill.na{color:#ffe0a8;background:rgba(246,183,60,.12);border:1px solid rgba(246,183,60,.35)}
  .pilldot{width:7px;height:7px;border-radius:50%;background:currentColor}
  .sub{color:var(--muted);font-size:12.5px;margin-top:6px}
  .switch{position:relative;width:52px;height:30px;flex:none}
  .switch input{opacity:0;width:0;height:0}
  .slider{position:absolute;inset:0;background:#33415c;border-radius:999px;cursor:pointer;transition:.2s;border:1px solid var(--line)}
  .slider:before{content:"";position:absolute;height:22px;width:22px;left:4px;top:3px;background:#e8eef9;border-radius:50%;transition:.2s}
  input:checked + .slider{background:var(--accent)}
  input:checked + .slider:before{transform:translateX(22px)}
  input:disabled + .slider{opacity:.45;cursor:not-allowed}
  .switch.busy .slider{opacity:.6}
  .sched{margin-top:18px;padding-top:16px;border-top:1px solid var(--line)}
  .sched h4{margin:0 0 10px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.6px;color:var(--muted)}
  .chips{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  .chip{background:var(--panel2);border:1px solid var(--line);color:var(--text);padding:7px 13px;border-radius:999px;cursor:pointer;font-size:13px}
  .chip:hover{border-color:var(--accent2)}
  .chip.sel{background:rgba(75,155,255,.16);border-color:var(--accent2)}
  .custom{display:flex;align-items:center;gap:6px;color:var(--muted);font-size:13px}
  .custom input{width:62px;background:var(--bg);border:1px solid var(--line);color:var(--text);padding:6px 8px;border-radius:8px;text-align:center}
  .go{margin-left:auto;background:var(--accent);border:none;color:#06281a;font-weight:700;padding:9px 16px;border-radius:10px;cursor:pointer}
  .go:disabled{opacity:.5;cursor:not-allowed}
  .active-sched{display:flex;align-items:center;gap:12px;background:rgba(75,155,255,.08);border:1px solid rgba(75,155,255,.3);border-radius:12px;padding:12px 14px}
  .count{font-variant-numeric:tabular-nums;font-weight:700;color:#cfe0ff;font-size:17px}
  .cancel{margin-left:auto;background:transparent;border:1px solid var(--line);color:var(--text);padding:7px 13px;border-radius:10px;cursor:pointer}
  .cancel:hover{border-color:var(--danger);color:#ffc3c3}
  .error-box{background:rgba(240,82,82,.08);border:1px solid rgba(240,82,82,.35);color:#ffd6d6;padding:14px 16px;border-radius:12px;margin-bottom:16px;display:none}
  .error-box.show{display:block}
  .error-box pre{white-space:pre-wrap;word-break:break-word;margin:8px 0 0;font-size:12px;color:#ffb3b3}
  #toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%) translateY(20px);background:var(--panel2);border:1px solid var(--line);padding:12px 18px;border-radius:12px;opacity:0;transition:.25s;pointer-events:none;max-width:90vw}
  #toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
  #toast.ok{border-color:rgba(23,178,106,.5)} #toast.err{border-color:rgba(240,82,82,.5)}
</style>
</head>
<body>
<header>
  <span id="dot" class="dot"></span>
  <h1>Secure Access · Policy Toggle</h1>
  <span id="status" class="status">Connecting…</span>
  <span id="who" class="who"></span>
</header>
<div class="wrap">
  <div id="error" class="error-box"></div>
  <div class="toolbar"><button class="refresh" id="refresh">↻ Refresh</button></div>
  <div id="list"></div>
</div>
<div id="toast"></div>
<script>
const $ = s => document.querySelector(s);
let RULES = [];
const DURATIONS=[{m:15,l:'15m'},{m:30,l:'30m'},{m:60,l:'1h'},{m:120,l:'2h'},{m:240,l:'4h'},{m:480,l:'8h'}];
const picked={};
function esc(s){return (s??'').toString().replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function fmt(sec){sec=Math.max(0,Math.round(sec));const h=Math.floor(sec/3600),m=Math.floor((sec%3600)/60),s=sec%60;return (h>0?h+':'+String(m).padStart(2,'0'):m)+':'+String(s).padStart(2,'0');}
function render(){
  $('#list').innerHTML = RULES.map(r=>{
    if(!r.found){return `<div class="rule notfound"><div class="row"><div class="meta">
      <div class="name">${esc(r.ruleName)}</div>
      <span class="pill na"><span class="pilldot"></span>Not in policy</span>
      <div class="sub">This rule doesn't exist in Secure Access yet. Create it and it'll appear here.</div>
      </div></div></div>`;}
    const on=r.ruleIsEnabled;
    const sched=r.disableAt?`<div class="active-sched" data-count="${r.disableAt}">
        <div>Auto-disables in <span class="count" id="cd-${r.ruleId}">—</span></div>
        <button class="cancel" onclick="cancelSched(${r.ruleId})">Cancel schedule</button></div>`
      :`<div class="chips">
        ${DURATIONS.map(d=>`<button class="chip ${picked[r.ruleId]===d.m?'sel':''}" onclick="pick(${r.ruleId},${d.m})">${d.l}</button>`).join('')}
        <span class="custom">or <input type="number" min="1" max="1440" placeholder="min" value="${picked[r.ruleId]&&!DURATIONS.some(d=>d.m===picked[r.ruleId])?picked[r.ruleId]:''}" oninput="pick(${r.ruleId}, this.value?+this.value:0, true)"> min</span>
        <button class="go" ${picked[r.ruleId]?'':'disabled'} onclick="startSched(${r.ruleId})">Enable for this long</button></div>`;
    return `<div class="rule"><div class="row">
      <div class="meta"><div class="name">${esc(r.ruleName)}</div>
        <span class="pill ${on?'on':'off'}"><span class="pilldot"></span>${on?'Enabled':'Disabled'}</span>
        <div class="sub">Rule ID ${r.ruleId} · priority ${r.rulePriority ?? '—'}${r.ruleAction?' · '+esc(r.ruleAction):''}</div></div>
      <label class="switch"><input type="checkbox" ${on?'checked':''} onchange="onToggle(${r.ruleId}, this)"><span class="slider"></span></label>
    </div><div class="sched"><h4>Schedule</h4>${sched}</div></div>`;
  }).join('');
}
function pick(id,m,custom){picked[id]=m;if(!custom)render();else{const card=[...document.querySelectorAll('.rule')].find(el=>el.querySelector(`[onclick*="startSched(${id})"]`));if(card){const go=card.querySelector('.go');if(go)go.disabled=!m;}}}
function setStatus(ok,msg){$('#dot').className='dot '+(ok?'ok':'err');$('#status').textContent=msg;}
function showError(m,d){const b=$('#error');b.classList.add('show');b.innerHTML=esc(m)+(d?`<pre>${esc(typeof d==='string'?d:JSON.stringify(d,null,2))}</pre>`:'');}
function clearError(){$('#error').classList.remove('show');$('#error').innerHTML='';}
let tt;function toast(m,ok=true){const t=$('#toast');t.textContent=m;t.className='show '+(ok?'ok':'err');clearTimeout(tt);tt=setTimeout(()=>t.className='',2600);}
function handle401(res){ if(res.status===401){ location.href='/saml/login'; return true;} return false; }
async function loadWho(){ try{ const d=await (await fetch('/api/me')).json(); if(d.auth&&d.user){ $('#who').innerHTML=`${esc(d.user.nameid||'signed in')} · <a href="/logout">Log out</a>`;} }catch(e){} }
async function load(){
  setStatus(true,'Loading…');
  try{
    const res=await fetch('/api/rules'); if(handle401(res))return; const data=await res.json();
    if(!res.ok){setStatus(false,'Error');showError(data.error||'Failed to load',data.detail);return;}
    clearError();RULES=data.rules||[];
    const live=RULES.filter(r=>r.found).length;
    setStatus(true,`${live} of ${RULES.length} rule${RULES.length===1?'':'s'} live`);render();
  }catch(e){setStatus(false,'Error');showError('Could not reach the local app: '+e.message);}
}
async function onToggle(id,el){
  const enabled=el.checked,sw=el.closest('.switch');sw.classList.add('busy');el.disabled=true;
  try{
    const res=await fetch('/api/rules/'+id,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({enabled})});
    if(handle401(res))return; const data=await res.json();
    if(!res.ok){el.checked=!enabled;toast(data.error||'Update failed',false);showError(data.error||'Update failed',data.detail);}
    else{toast(enabled?'Enabled':'Disabled',true);clearError();load();}
  }catch(e){el.checked=!enabled;toast('Network error',false);}
  finally{sw.classList.remove('busy');el.disabled=false;}
}
async function startSched(id){
  const minutes=picked[id];if(!minutes)return;const r=RULES.find(x=>x.ruleId===id);
  try{
    const res=await fetch('/api/schedule',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ruleId:id,ruleName:r?r.ruleName:null,minutes})});
    if(handle401(res))return; const data=await res.json();
    if(!res.ok){toast(data.error||'Could not schedule',false);showError(data.error||'Could not schedule',data.detail);}
    else{toast(`Enabled for ${minutes} min`,true);clearError();delete picked[id];load();}
  }catch(e){toast('Network error',false);}
}
async function cancelSched(id){try{await fetch('/api/schedule/'+id,{method:'DELETE'});toast('Schedule cancelled',true);load();}catch(e){toast('Network error',false);}}
setInterval(()=>{document.querySelectorAll('.active-sched').forEach(el=>{const at=parseFloat(el.dataset.count)*1000;const left=(at-Date.now())/1000;const span=el.querySelector('.count');if(span)span.textContent=fmt(left);if(left<=0)load();});},1000);
setInterval(load,20000);
$('#refresh').addEventListener('click',load);
loadWho();load();
</script>
</body>
</html>"""


def _startup_banner():
    scheme = "https" if USE_HTTPS else "http"
    print(f"\n  Secure Access Policy Toggle → {scheme}://{HOST}:{PORT}")
    print(f"  Managing rules : {', '.join(TARGET_RULE_NAMES)}")
    print(f"  Duo SAML login : {'ENABLED' if AUTH_ENABLED else 'off (not configured)'}")
    print(f"  Diagnostics    : {'/api/raw enabled' if DEBUG_ENDPOINTS else 'off'}\n")
    if not KEY or not SECRET:
        print("  ⚠  SECURE_ACCESS_KEY / SECURE_ACCESS_SECRET not set — see .env.example.")
    if AUTH_ENABLED and not _HAVE_SECRET:
        print("  ⚠  No FLASK_SECRET set — logins reset on restart. Set one in .env to persist sessions.")
    if not AUTH_ENABLED:
        print("  ℹ  Running WITHOUT login. Fine for a single user on your own machine.")
        print("     For shared/hosted use, configure Duo SAML and put TLS in front.")
    if HOST not in ("127.0.0.1", "localhost", "::1"):
        print(f"  ⚠  Bound to {HOST} (not loopback) — reachable from the network. Use TLS + auth.")
    print()


if __name__ == "__main__":
    _load_schedules()
    threading.Thread(target=_scheduler_loop, daemon=True).start()
    _startup_banner()
    app.run(host=HOST, port=PORT, debug=False, ssl_context="adhoc" if USE_HTTPS else None)
