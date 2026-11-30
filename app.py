import json
import os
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
    pre { background: #0b1220; padding: 10px; border-radius: 8px; overflow-x: auto; direction: ltr; text-align: left; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>سجل التدقيق والمراقبة (Read-Only Audit Log)</h1>
      <div class="muted">يعرض الطلبات الواردة وحالة حقول الموقع دون تعديل معاملات التحويل — الوجهة: <code>https://qtbshilin.com:9090</code></div>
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
        return `
          <div class="log-item">
            <div>
              <strong>${item.method}</strong> <code>${item.path}</code>
              ${mockBadge}
              <span class="muted"> | الحالة: ${item.upstream_status} | ${item.timestamp}</span>
            </div>
            <pre>${JSON.stringify({ geo_summary: item.geo_summary, body: item.body_preview }, null, 2)}</pre>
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


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    return HTMLResponse(content=HTML_DASHBOARD)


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

    parsed_json: Any = None
    geo_summary = {
        "latitude": None,
        "longitude": None,
        "mock_location": None,
        "has_remittance_location": False,
        "has_v1_prefix": False,
    }

    if raw_body:
        try:
            parsed_json = json.loads(raw_body.decode("utf-8"))
            geo_summary = extract_geo_summary(parsed_json)
        except Exception:
            text_preview = raw_body.decode("utf-8", errors="replace")
            geo_summary["has_v1_prefix"] = "remittance-location-v1|" in text_preview

    headers = {}
    for k, v in request.headers.items():
        kl = k.lower()
        if kl in ("host", "content-length", "connection", "transfer-encoding"):
            continue
        headers[k] = v
    headers["Host"] = "qtbshilin.com:9090"

    req = urllib.request.Request(
        target_url,
        data=raw_body if request.method not in ("GET", "HEAD") else None,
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
                "geo_summary": geo_summary,
                "headers": sanitize_headers(dict(request.headers)),
                "body_preview": raw_body[:600].decode("utf-8", errors="replace"),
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
            "geo_summary": geo_summary,
            "headers": sanitize_headers(dict(request.headers)),
            "body_preview": raw_body[:600].decode("utf-8", errors="replace"),
        })
        if len(AUDIT_LOGS) > MAX_LOGS:
            del AUDIT_LOGS[MAX_LOGS:]

    return Response(content=resp_bytes, status_code=status_code, headers=resp_headers)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8765))
    uvicorn.run(app, host="0.0.0.0", port=port)
