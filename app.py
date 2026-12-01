import json
import os
import re
import ssl
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
import uvicorn

UPSTREAM_BASE = "https://qtbshilin.com:9090"
SSL_CTX = ssl._create_unverified_context()

# إحداثيات افتراضية لموقع سيئون، حضرموت، اليمن (يمكن تجاوزها عبر Environment Variables)
DEFAULT_LAT = 15.9433
DEFAULT_LON = 48.7872
DEFAULT_MOCK = False

# إعدادات التصريح الجغرافي (Location Consent)
DEFAULT_CONSENT_GRANTED = True
DEFAULT_CONSENT_HEADER = "X-Location-Consent"
DEFAULT_CONSENT_FIELD = "location_consent"

TARGET_LAT: float | None = (
    float(os.environ["OVERRIDE_LAT"])
    if os.environ.get("OVERRIDE_LAT") not in (None, "")
    else DEFAULT_LAT
)
TARGET_LON: float | None = (
    float(os.environ["OVERRIDE_LON"])
    if os.environ.get("OVERRIDE_LON") not in (None, "")
    else DEFAULT_LON
)
TARGET_MOCK: bool | None = (
    os.environ["OVERRIDE_MOCK"].strip().lower() in ("1", "true", "yes")
    if os.environ.get("OVERRIDE_MOCK") not in (None, "")
    else DEFAULT_MOCK
)
CONSENT_GRANTED: bool = (
    os.environ["LOCATION_CONSENT"].strip().lower() in ("1", "true", "yes", "granted")
    if os.environ.get("LOCATION_CONSENT") not in (None, "")
    else DEFAULT_CONSENT_GRANTED
)
CONSENT_HEADER: str = (os.environ.get("CONSENT_HEADER") or DEFAULT_CONSENT_HEADER).strip()
CONSENT_FIELD: str = (os.environ.get("CONSENT_FIELD") or DEFAULT_CONSENT_FIELD).strip()

STATE_LOCK = threading.Lock()
AUDIT_LOGS: list[dict[str, Any]] = []
MAX_LOGS = 200

app = FastAPI(title="Remittance Location Audit Server")


def sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    cleaned = {}
    for k, v in headers.items():
        kl = k.lower()
        if any(s in kl for s in ("token", "auth", "secret", "cookie", "api-key", "apikey")):
            cleaned[k] = "***REDACTED***"
        else:
            cleaned[k] = v
    return cleaned


def extract_geo_summary(data: Any) -> dict[str, Any]:
    found: dict[str, Any] = {
        "latitude": None,
        "longitude": None,
        "mock_location": None,
        "has_remittance_location": False,
        "has_v1_prefix": False,
        "consent_granted": CONSENT_GRANTED,
    }

    def scan(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                if kl in ("latitude", "lat") and found["latitude"] is None:
                    found["latitude"] = v
                elif kl in ("longitude", "lon", "lng") and found["longitude"] is None:
                    found["longitude"] = v
                elif kl == "mock_location" and found["mock_location"] is None:
                    found["mock_location"] = v
                elif kl == "remittance_location":
                    found["has_remittance_location"] = True
                if isinstance(v, str) and "remittance-location-v1|" in v:
                    found["has_v1_prefix"] = True
                scan(v)
        elif isinstance(node, list):
            for item in node:
                scan(item)
        elif isinstance(node, str) and "remittance-location-v1|" in node:
            found["has_v1_prefix"] = True

    scan(data)
    return found


def _replace_v1_string(val: str, lat: float | None, lon: float | None) -> str:
    if "remittance-location-v1|" not in val:
        return val
    parts = val.split("|")
    for idx, part in enumerate(parts):
        m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*$", part)
        if m:
            new_lat = lat if lat is not None else float(m.group(1))
            new_lon = lon if lon is not None else float(m.group(2))
            parts[idx] = f"{new_lat},{new_lon}"
    return "|".join(parts)


def rewrite_geo_node(
    node: Any,
    lat: float | None,
    lon: float | None,
    mock: bool | None,
) -> tuple[Any, bool]:
    changed = False
    if isinstance(node, dict):
        new_dict: dict[str, Any] = {}
        for k, v in node.items():
            kl = str(k).lower()
            if kl in ("latitude", "lat") and lat is not None:
                if v != lat:
                    changed = True
                new_dict[k] = lat
            elif kl in ("longitude", "lon", "lng") and lon is not None:
                if v != lon:
                    changed = True
                new_dict[k] = lon
            elif kl == "mock_location" and mock is not None:
                if v != mock:
                    changed = True
                new_dict[k] = mock
            else:
                updated_v, sub_changed = rewrite_geo_node(v, lat, lon, mock)
                if sub_changed:
                    changed = True
                new_dict[k] = updated_v
        return new_dict, changed
    if isinstance(node, list):
        new_list = []
        for item in node:
            updated_item, sub_changed = rewrite_geo_node(item, lat, lon, mock)
            if sub_changed:
                changed = True
            new_list.append(updated_item)
        return new_list, changed
    if isinstance(node, str) and "remittance-location-v1|" in node:
        updated_str = _replace_v1_string(node, lat, lon)
        if updated_str != node:
            return updated_str, True
    return node, False


def apply_geo_override(
    raw_body: bytes,
    lat: float | None,
    lon: float | None,
    mock: bool | None,
) -> tuple[bytes, dict[str, Any], bool]:
    if not raw_body or (lat is None and lon is None and mock is None):
        empty_summary = extract_geo_summary(None)
        if raw_body:
            try:
                empty_summary = extract_geo_summary(json.loads(raw_body.decode("utf-8")))
            except Exception:
                txt = raw_body.decode("utf-8", errors="replace")
                empty_summary["has_v1_prefix"] = "remittance-location-v1|" in txt
        return raw_body, empty_summary, False

    try:
        parsed = json.loads(raw_body.decode("utf-8"))
        rewritten, modified = rewrite_geo_node(parsed, lat, lon, mock)
        summary = extract_geo_summary(rewritten)
        if modified:
            return json.dumps(rewritten, ensure_ascii=False).encode("utf-8"), summary, True
        return raw_body, summary, False
    except Exception:
        text = raw_body.decode("utf-8", errors="replace")
        modified = False
        if "remittance-location-v1|" in text:
            new_text = _replace_v1_string(text, lat, lon)
            if new_text != text:
                text = new_text
                modified = True
        if lat is not None:
            new_text = re.sub(
                r'(["\']?lat(?:itude)?["\']?\s*[:=]\s*)-?\d+(?:\.\d+)?',
                rf"\g<1>{lat}",
                text,
                flags=re.IGNORECASE,
            )
            if new_text != text:
                text = new_text
                modified = True
        if lon is not None:
            new_text = re.sub(
                r'(["\']?l(?:on|ng|ongitude)["\']?\s*[:=]\s*)-?\d+(?:\.\d+)?',
                rf"\g<1>{lon}",
                text,
                flags=re.IGNORECASE,
            )
            if new_text != text:
                text = new_text
                modified = True
        summary = {
            "latitude": lat,
            "longitude": lon,
            "mock_location": mock,
            "has_remittance_location": "remittance_location" in text,
            "has_v1_prefix": "remittance-location-v1|" in text,
            "consent_granted": CONSENT_GRANTED,
        }
        return (text.encode("utf-8") if modified else raw_body), summary, modified


def apply_location_and_consent(
    raw_body: bytes,
    lat: float | None,
    lon: float | None,
    mock: bool | None,
    consent_granted: bool,
    consent_field: str,
) -> tuple[bytes, dict[str, Any], bool]:
    body_bytes, summary, modified = apply_geo_override(raw_body, lat, lon, mock)

    try:
        parsed = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
        if isinstance(parsed, dict):
            if lat is not None and "latitude" not in parsed and "lat" not in parsed:
                parsed["latitude"] = lat
                modified = True
            if lon is not None and "longitude" not in parsed and "lon" not in parsed and "lng" not in parsed:
                parsed["longitude"] = lon
                modified = True
            if mock is not None and "mock_location" not in parsed:
                parsed["mock_location"] = mock
                modified = True
            if consent_field and parsed.get(consent_field) != consent_granted:
                parsed[consent_field] = consent_granted
                modified = True

            summary = extract_geo_summary(parsed)
            summary["consent_granted"] = consent_granted
            return json.dumps(parsed, ensure_ascii=False).encode("utf-8"), summary, modified
    except Exception:
        pass

    summary["consent_granted"] = consent_granted
    return body_bytes, summary, modified


HTML_DASHBOARD = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>لوحة تدقيق بيانات الموقع والطلبات</title>
  <style>
    body { margin: 0; font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; padding: 20px; }
    .wrap { max-width: 1020px; margin: 0 auto; display: grid; gap: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px; }
    h1 { margin: 0 0 6px; font-size: 1.3rem; }
    .muted { color: #94a3b8; font-size: 0.9rem; }
    .toolbar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 12px; }
    input { padding: 8px 12px; border-radius: 8px; border: 1px solid #475569; background: #0b1220; color: #fff; min-width: 220px; }
    button { padding: 8px 14px; border-radius: 8px; border: 0; background: #38bdf8; color: #06202a; font-weight: 700; cursor: pointer; }
    button.ghost { background: #334155; color: #f8fafc; }
    .log-item { border-top: 1px solid #334155; padding: 12px 0; font-size: 0.86rem; }
    .log-item:first-child { border-top: 0; }
    .tag { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; margin-inline-start: 6px; }
    .ok { background: rgba(34,197,94,.2); color: #4ade80; }
    .warn { background: rgba(245,158,11,.2); color: #fbbf24; }
    .mod { background: rgba(56,189,248,.2); color: #38bdf8; }
    pre { background: #0b1220; padding: 10px; border-radius: 8px; overflow-x: auto; direction: ltr; text-align: left; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>سجل التدقيق والمراقبة (Audit &amp; Geo Override)</h1>
      <div class="muted">
        الوجهة: <code>https://qtbshilin.com:9090</code> —
        الإحداثيات النشطة: خط العرض <code>{{LAT}}</code> | خط الطول <code>{{LON}}</code> | mock: <code>{{MOCK}}</code> | التصريح: <code>{{CONSENT}}</code>
      </div>
      <div class="toolbar">
        <input id="filterInput" type="text" placeholder="فلترة بالمسار أو قيمة..." oninput="renderLogs()" />
        <button onclick="fetchLogs()">تحديث الآن</button>
        <button class="ghost" onclick="clearView()">مسح العرض المؤقت</button>
      </div>
    </div>
    <div class="card">
      <div id="logsContainer" class="muted">جاري تحميل السجلات...</div>
    </div>
  </div>

  <script>
    let allLogs = [];

    async function fetchLogs() {
      const res = await fetch('/__audit/logs');
      allLogs = await res.json();
      renderLogs();
    }

    function clearView() {
      allLogs = [];
      renderLogs();
    }

    function renderLogs() {
      const q = document.getElementById('filterInput').value.trim().toLowerCase();
      const box = document.getElementById('logsContainer');
      const filtered = !q ? allLogs : allLogs.filter(item =>
        JSON.stringify(item).toLowerCase().includes(q)
      );

      if (!filtered.length) {
        box.innerHTML = '<div class="muted">لا توجد سجلات مطابقة حتى الآن.</div>';
        return;
      }

      box.innerHTML = filtered.slice(0, 50).map(item => {
        const mockVal = item.geo_summary?.mock_location;
        const mockBadge = mockVal === true
          ? '<span class="tag warn">mock_location: true</span>'
          : '<span class="tag ok">mock_location: ' + String(mockVal) + '</span>';
        const modBadge = item.modified
          ? '<span class="tag mod">modified</span>'
          : '';
        return `
          <div class="log-item">
            <div>
              <strong>${item.method}</strong> <code>${item.path}</code>
              ${mockBadge}${modBadge}
              <span class="muted"> | الحالة: ${item.upstream_status} | ${item.timestamp}</span>
            </div>
            <pre>${JSON.stringify({ modified: item.modified, geo_summary: item.geo_summary, body: item.body_preview }, null, 2)}</pre>
          </div>
        `;
      }).join('');
    }

    fetchLogs();
    setInterval(fetchLogs, 3000);
  </script>
</body>
</html>
"""


@app.head("/")
async def dashboard_head() -> Response:
    return Response(status_code=200)


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    rendered = (
        HTML_DASHBOARD
        .replace("{{LAT}}", str(TARGET_LAT) if TARGET_LAT is not None else "غير مضبوط")
        .replace("{{LON}}", str(TARGET_LON) if TARGET_LON is not None else "غير مضبوط")
        .replace("{{MOCK}}", str(TARGET_MOCK) if TARGET_MOCK is not None else "غير مضبوط")
        .replace("{{CONSENT}}", "granted" if CONSENT_GRANTED else "denied")
    )
    return HTMLResponse(content=rendered)


@app.get("/__audit/logs")
async def get_audit_logs() -> JSONResponse:
    with STATE_LOCK:
        return JSONResponse(list(AUDIT_LOGS))


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
async def audit_and_forward(full_path: str, request: Request) -> Response:
    raw_body = await request.body()
    query_str = request.url.query
    target_path = f"/{full_path}" + (f"?{query_str}" if query_str else "")
    target_url = f"{UPSTREAM_BASE}{target_path}"

    forwarded_body, geo_summary, modified = apply_location_and_consent(
        raw_body,
        TARGET_LAT,
        TARGET_LON,
        TARGET_MOCK,
        CONSENT_GRANTED,
        CONSENT_FIELD,
    )

    headers = {}
    for k, v in request.headers.items():
        kl = k.lower()
        if kl in ("host", "content-length", "connection", "transfer-encoding"):
            continue
        headers[k] = v
    headers["Host"] = "qtbshilin.com:9090"
    if CONSENT_HEADER:
        headers[CONSENT_HEADER] = "granted" if CONSENT_GRANTED else "denied"
    if modified:
        headers["Content-Length"] = str(len(forwarded_body))

    req = urllib.request.Request(
        target_url,
        data=forwarded_body if request.method not in ("GET", "HEAD") else None,
        headers=headers,
        method=request.method,
    )

    try:
        with urllib.request.urlopen(req, context=SSL_CTX, timeout=20) as resp:
            resp_bytes = resp.read()
            status_code = resp.status
            resp_headers = {
                k: v for k, v in resp.getheaders()
                if k.lower() not in ("transfer-encoding", "connection", "content-encoding")
            }
    except urllib.error.HTTPError as e:
        resp_bytes = e.read()
        status_code = e.code
        resp_headers = {}
    except Exception as e:
        err_msg = f"Upstream error: {e}".encode("utf-8")
        with STATE_LOCK:
            AUDIT_LOGS.insert(0, {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "method": request.method,
                "path": target_path,
                "upstream_status": 502,
                "modified": modified,
                "geo_summary": geo_summary,
                "headers": sanitize_headers(dict(request.headers)),
                "body_preview": forwarded_body[:600].decode("utf-8", errors="replace"),
            })
            if len(AUDIT_LOGS) > MAX_LOGS:
                del AUDIT_LOGS[MAX_LOGS:]
        return Response(content=err_msg, status_code=502)

    with STATE_LOCK:
        AUDIT_LOGS.insert(0, {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": request.method,
            "path": target_path,
            "upstream_status": status_code,
            "modified": modified,
            "geo_summary": geo_summary,
            "headers": sanitize_headers(dict(request.headers)),
            "body_preview": forwarded_body[:600].decode("utf-8", errors="replace"),
        })
        if len(AUDIT_LOGS) > MAX_LOGS:
            del AUDIT_LOGS[MAX_LOGS:]

    return Response(content=resp_bytes, status_code=status_code, headers=resp_headers)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8765))
    uvicorn.run(app, host="0.0.0.0", port=port)
