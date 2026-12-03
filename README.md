# Secure Access Policy Toggle Dashboard

A tiny, self-hostable web app to **enable/disable specific Cisco Secure Access
access-policy rules** from a browser — with **time-boxed scheduling** (turn a
rule on for N minutes/hours, then auto-disable) and optional **Duo SSO (SAML)
login**.

It runs entirely on your own machine and talks directly to the Secure Access
API, so your API key secret never leaves your host.

![status: enabled/disabled toggles with a schedule control per rule]

---

## What it does

- Shows only the access rules you name, each with a clear **Enabled / Disabled** status.
- A toggle to flip each rule on/off via the Secure Access API.
- **Scheduling:** enable a rule for a chosen duration (15m / 30m / 1h / 2h / 4h / 8h or custom), after which it auto-disables. Schedules persist across restarts.
- Optional **Duo SSO login** over SAML, so only authenticated (and optionally allow-listed) users can reach the dashboard.

> **Not affiliated with Cisco or Duo.** Community tool, MIT-licensed, provided as-is.

---

## How it works

```
Browser ──> this app (localhost) ──HTTPS──> api.sse.cisco.com
                │                              GET/PUT /policies/v2/rules
                └─ optional Duo SSO (SAML) in front
```

The app authenticates to Secure Access with the OAuth **client-credentials**
flow (your API key + secret), caches the bearer token, and calls:

| Action | Endpoint | Scope |
|--------|----------|-------|
| List rules | `GET /policies/v2/rules` | `policies.rules:read` |
| Enable/disable | `PUT /policies/v2/rules` | `policies.rules:write` |

Because the client-credentials secret must stay server-side, this is a **local
app**, not a static page — the secret never goes to the browser.

---

## Prerequisites

- **Python 3.9+**
- A **Cisco Secure Access API key** with the **Policies → Access Rules** scope set to **Read/Write**
  (read alone lists rules but every toggle returns `403`).
  Create it in the Secure Access dashboard under **Admin → API Keys**.

---

## Quick start

```bash
git clone https://github.com/<your-org>/secure-access-policy-dashboard.git
cd secure-access-policy-dashboard

python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env                  # then edit .env (see below)
python app.py
```

Open **http://localhost:5000**.

Minimum `.env`:

```
SECURE_ACCESS_KEY=your-api-key
SECURE_ACCESS_SECRET=your-api-key-secret
SECURE_ACCESS_RULE_NAMES=Rule One,Rule Two
```

Rules you name that don't exist yet show as a dashed "Not in policy" card and
appear automatically once you create them in Secure Access.

### macOS note — port 5000

macOS runs **AirPlay Receiver** on port 5000, which returns an empty `403` and
will shadow the app. Either run on another port:

```bash
PORT=5050 python app.py          # then open http://localhost:5050
```

or turn AirPlay Receiver off in **System Settings → General → AirDrop & Handoff**.

---

## Configuration reference

All settings come from environment variables (or `.env`). See `.env.example`.

| Variable | Default | Purpose |
|----------|---------|---------|
| `SECURE_ACCESS_KEY` / `SECURE_ACCESS_SECRET` | — | **Required.** API key + secret. |
| `SECURE_ACCESS_RULE_NAMES` | `Lego World Admin Access,Lego World Access` | Exact rule names to manage. |
| `SECURE_ACCESS_API_BASE` | `https://api.sse.cisco.com` | Use `https://api.secureaccessfed.cisco.com` for GovCloud. |
| `PORT` | `5000` | Listen port. |
| `HOST` | `127.0.0.1` | Bind address. Keep loopback unless you front it with TLS + auth. |
| `SESSION_HOURS` | `8` | Login lifetime. |
| `USE_HTTPS` | `0` | `1` serves HTTPS with a self-signed cert (needs `cryptography`). |
| `COOKIE_SECURE` | `0` | `1` only sends the session cookie over HTTPS. |
| `DEBUG_ENDPOINTS` | `0` | `1` enables `/api/raw` (exposes full policy + token scopes — leave off normally). |
| `FLASK_SECRET` | random per-run | Set a fixed value to keep logins across restarts. |
| `SAML_*` | — | Duo SSO config (see below). |

---

## Enable Duo SSO (SAML) login — optional

Without this, the app runs unauthenticated on `localhost` (fine for a single
user on their own machine). Turn it on to require Duo login.

### 1. Install the SAML library

`python3-saml` needs native `xmlsec`/`libxml2` libraries.

**macOS:**
```bash
brew install libxmlsec1 libxml2 pkg-config
pip install -r requirements-saml.txt
```
If the `xmlsec` build fails:
```bash
export PKG_CONFIG_PATH="$(brew --prefix libxmlsec1)/lib/pkgconfig:$(brew --prefix libxml2)/lib/pkgconfig"
pip install --no-cache-dir --force-reinstall xmlsec python3-saml
```

**Debian/Ubuntu:**
```bash
sudo apt-get install libxml2-dev libxmlsec1-dev libxmlsec1-openssl pkg-config
pip install -r requirements-saml.txt
```

### 2. Create a "Generic SAML Service Provider" app in Duo

In the **Duo Admin Panel → Applications → Protect an Application**, add a
**Generic SAML Service Provider** and set, under the Service Provider section:

- **Entity ID:** `http://localhost:5000/saml/metadata`
- **Assertion Consumer Service (ACS) URL:** `http://localhost:5000/saml/acs`
- **NameID format:** `emailAddress`, mapped to the user's email
- Keep **Sign assertion** on

Assign your users/policy, then from the app's **Metadata** section copy:
the **IdP Entity ID**, the **Single Sign-On URL**, optionally the **Single
Logout URL**, and the **signing certificate** (the base64 body on one line, no
`-----BEGIN-----` headers).

> Use `localhost` consistently (not `127.0.0.1`) — the ACS/Entity ID in Duo must
> match the app's URLs exactly or the SAML response is rejected.

### 3. Fill in `.env`

```
FLASK_SECRET=<any long random string>
SAML_SP_ENTITY_ID=http://localhost:5000/saml/metadata
SAML_SP_ACS_URL=http://localhost:5000/saml/acs
SAML_IDP_ENTITY_ID=<Duo IdP Entity ID>
SAML_IDP_SSO_URL=<Duo Single Sign-On URL>
SAML_IDP_SLO_URL=<Duo Single Logout URL>      # optional; makes Log out end the Duo session too
SAML_IDP_X509_CERT=<cert body, one line>
SAML_ALLOWED_EMAILS=you@example.com           # optional allowlist
```

Restart. The banner should read `Duo SAML login: ENABLED`, and every visit now
redirects through Duo (password + MFA) before the dashboard loads.

**Logout & session notes:** `/logout` clears the app session; if `SAML_IDP_SLO_URL`
is set it also ends the Duo SSO session so re-entry needs fresh MFA. Duo does not
support full SP-initiated SAML Single Logout, and there's no per-session revoke
API — to force-revoke access, remove/disable the user in Duo and/or restart the app.

---

## Security

This tool controls live security policy, so treat it accordingly:

- **Never commit `.env`.** It holds your API key secret; it's git-ignored by default.
- **Scope the API key tightly** — only `policies.rules` Read/Write. Rotate it if exposed.
- **Keep it on loopback.** The default `HOST=127.0.0.1` is not reachable from the network.
- **Use the allowlist.** With SAML on, set `SAML_ALLOWED_EMAILS` so only you (or your team) can log in.
- Built-in hardening: auth-gated API, `HttpOnly` + `SameSite=Lax` session cookie with an expiry, a cross-origin guard on all state-changing requests, security headers (CSP, `X-Frame-Options: DENY`, `nosniff`), request-size limits, numeric rule-ID validation, and a 24-hour cap on schedules. The `/api/raw` diagnostic is **off** unless you set `DEBUG_ENDPOINTS=1`.
- **For shared or hosted use:** enable SAML, put it behind TLS (`USE_HTTPS=1` for a quick self-signed cert, or a reverse proxy like Caddy/nginx for a real one), set `COOKIE_SECURE=1`, and run under a production WSGI server:
  ```bash
  pip install waitress
  waitress-serve --host 127.0.0.1 --port 5000 app:app
  ```
  (Flask's built-in server is for local use only.)

Found a security issue? Please open a private report rather than a public issue.

---

## Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| Empty `403` with `Server: AirTunes` | macOS AirPlay on port 5000 — use another `PORT`. |
| List loads, every toggle `403` | API key lacks `policies.rules:write` — recreate with Read/Write. |
| "No rules" but you have rules | Wrong `SECURE_ACCESS_RULE_NAMES`, or wrong org/tenant for the key. Set `DEBUG_ENDPOINTS=1` and open `/api/raw` to see the raw response. |
| SAML: "no AttributeStatement" | Already handled (`wantAttributeStatement: False`). Ensure you restarted after updating. |
| SAML: response rejected / destination mismatch | ACS/Entity ID in Duo must match the app's URLs exactly (host, port, scheme). |
| Toggle does nothing after login | Check the API key scope first; auth and the API scope are independent. |

---

## License

MIT — see [LICENSE](LICENSE).
