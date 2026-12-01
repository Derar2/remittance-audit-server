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

# إحداثيات افتراضية لموقع سيئون، حضرموت، اليمن (يمكن تجاوزها عبر Environment Variables أو من اللوحة)
DEFAULT_LAT = 15.9433
DEFAULT_LON = 48.7872
DEFAULT_MOCK = False

# إعدادات التصريح الجغرافي وتصريح الاستلام (None تعني عدم التعديل والبقاء على الوضع العادي)
DEFAULT_CONSENT_HEADER = "X-Location-Consent"
DEFAULT_RECIPIENT_HEADER = "X-Recipient-Consent"
DEFAULT_CONSENT_FIELD = "location_consent"


def _parse_optional_bool(val: Any) -> bool | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return val
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "granted", "authorized"):
        return True
    if s in ("0", "false", "no", "denied", "unauthorized"):
        return False
    return None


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
CONSENT_GRANTED: bool | None = _parse_optional_bool(os.environ.get("LOCATION_CONSENT"))
RECIPIENT_ALLOWED_DEFAULT: bool | None = _parse_optional_bool(os.environ.get("RECIPIENT_ALLOWED"))
CONSENT_HEADER: str = (os.environ.get("CONSENT_HEADER") or DEFAULT_CONSENT_HEADER).strip()
CONSENT_FIELD: str = (os.environ.get("CONSENT_FIELD") or DEFAULT_CONSENT_FIELD).strip()

# خريطة ربط رقم الحوالة بالإحداثيات (والتصريح فقط إذا تم تحديده صراحةً)
DEFAULT_REMITTANCE_PROFILES: dict[str, dict[str, Any]] = {
    "917336552307": {
        "latitude": 15.9433,
        "longitude": 48.7872,
        "mock_location": False,
        "location_consent": None,
        "recipient_allowed": None,
        "purpose": "receive_network_remittance",
    },
}

try:
    _env_profiles = json.loads(os.environ.get("REMITTANCE_RULES_JSON", "{}") or "{}")
    REMITTANCE_PROFILES: dict[str, dict[str, Any]] = {
        **DEFAULT_REMITTANCE_PROFILES,
        **(_env_profiles if isinstance(_env_profiles, dict) else {}),
    }
except Exception:
    REMITTANCE_PROFILES = dict(DEFAULT_REMITTANCE_PROFILES)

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


def extract_geo_summary(
    data: Any,
    consent_granted: bool | None = CONSENT_GRANTED,
    recipient_allowed: bool | None = RECIPIENT_ALLOWED_DEFAULT,
) -> dict[str, Any]:
    found: dict[str, Any] = {
        "latitude": None,
        "longitude": None,
        "mock_location": None,
        "has_remittance_location": False,
        "has_v1_prefix": False,
        "consent_override": consent_granted,
        "recipient_override": recipient_allowed,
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
    consent_granted: bool | None,
    recipient_allowed: bool | None,
) -> tuple[bytes, dict[str, Any], bool]:
    if not raw_body or (lat is None and lon is None and mock is None):
        empty_summary = extract_geo_summary(None, consent_granted, recipient_allowed)
        if raw_body:
            try:
                empty_summary = extract_geo_summary(
                    json.loads(raw_body.decode("utf-8")),
                    consent_granted,
                    recipient_allowed,
                )
            except Exception:
                txt = raw_body.decode("utf-8", errors="replace")
                empty_summary["has_v1_prefix"] = "remittance-location-v1|" in txt
        return raw_body, empty_summary, False

    try:
        parsed = json.loads(raw_body.decode("utf-8"))
        rewritten, modified = rewrite_geo_node(parsed, lat, lon, mock)
        summary = extract_geo_summary(rewritten, consent_granted, recipient_allowed)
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
            "consent_override": consent_granted,
            "recipient_override": recipient_allowed,
        }
        return (text.encode("utf-8") if modified else raw_body), summary, modified


def apply_location_and_consent(
    raw_body: bytes,
    lat: float | None,
    lon: float | None,
    mock: bool | None,
    consent_granted: bool | None,
    recipient_allowed: bool | None,
    consent_field: str,
) -> tuple[bytes, dict[str, Any], bool]:
    body_bytes, summary, modified = apply_geo_override(
        raw_body, lat, lon, mock, consent_granted, recipient_allowed
    )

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

            # لا يتم تعديل التصريح إلا إذا تم تحديد قيمة صريحة له (ليست None)
            if consent_granted is not None and consent_field:
                if parsed.get(consent_field) != consent_granted:
                    parsed[consent_field] = consent_granted
                    modified = True
                expected_consent_status = "granted" if consent_granted else "denied"
                if parsed.get("consent_status") != expected_consent_status:
                    parsed["consent_status"] = expected_consent_status
                    modified = True

            if recipient_allowed is not None:
                if parsed.get("recipient_allowed") != recipient_allowed:
                    parsed["recipient_allowed"] = recipient_allowed
                    modified = True
                expected_recipient_status = "authorized" if recipient_allowed else "unauthorized"
                if parsed.get("recipient_consent_status") != expected_recipient_status:
                    parsed["recipient_consent_status"] = expected_recipient_status
                    modified = True

            summary = extract_geo_summary(parsed, consent_granted, recipient_allowed)
            return json.dumps(parsed, ensure_ascii=False).encode("utf-8"), summary, modified
    except Exception:
        pass

    summary["consent_override"] = consent_granted
    summary["recipient_override"] = recipient_allowed
    return body_bytes, summary, modified


def match_remittance_profile(raw_text: str, parsed_json: Any) -> tuple[str | None, dict[str, Any] | None]:
    with STATE_LOCK:
        profiles_snapshot = {k: dict(v) for k, v in REMITTANCE_PROFILES.items()}

    for ref_no, profile in profiles_snapshot.items():
        if ref_no and ref_no in raw_text:
            return ref_no, profile

    candidate_keys = {
        "remittance_no",
        "remittance_number",
        "transfer_no",
        "transfer_number",
        "reference_no",
        "reference_number",
        "voucher_no",
        "code",
        "id",
    }

    def scan_keys(node: Any) -> tuple[str | None, dict[str, Any] | None]:
        if isinstance(node, dict):
            for k, v in node.items():
                if str(k).lower() in candidate_keys and v is not None:
                    val_str = str(v).strip()
                    if val_str in profiles_snapshot:
                        return val_str, profiles_snapshot[val_str]
                res = scan_keys(v)
                if res[1] is not None:
                    return res
        elif isinstance(node, list):
            for item in node:
                res = scan_keys(item)
                if res[1] is not None:
                    return res
        return None, None

    if parsed_json is not None:
        return scan_keys(parsed_json)
    return None, None


HTML_DASHBOARD = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>لوحة تدقيق وإرسال الحوالات والموقع والتصريح</title>
  <style>
    body { margin: 0; font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; padding: 20px; }
    .wrap { max-width: 1060px; margin: 0 auto; display: grid; gap: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px; }
    h1 { margin: 0 0 6px; font-size: 1.25rem; }
    .muted { color: #94a3b8; font-size: 0.9rem; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(215px, 1fr)); gap: 10px; margin-top: 12px; }
    .toolbar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 12px; }
    input, select { padding: 8px 12px; border-radius: 8px; border: 1px solid #475569; background: #0b1220; color: #fff; min-width: 180px; }
    button { padding: 8px 14px; border-radius: 8px; border: 0; background: #38bdf8; color: #06202a; font-weight: 700; cursor: pointer; }
    button.secondary { background: #22c55e; color: #052e16; }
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
      <h1>إرسال وتعديل إحداثيات وتصريح استلام الحوالة</h1>
      <div class="muted">
        الوجهة: <code>https://qtbshilin.com:9090</code> —
        الافتراضي: خط العرض <code>{{LAT}}</code> | خط الطول <code>{{LON}}</code> | mock: <code>{{MOCK}}</code> | التصريح غير المحدد يبقى على وضعه العادي
      </div>
      <form id="sendForm" onsubmit="submitRemittance(event)">
        <div class="grid">
          <input id="targetPath" type="text" value="/api/remittance/receive" placeholder="مسار الوجهة (مثال: /api/...)" required />
          <input id="network" type="text" placeholder="شبكة التحويل (مثال: شبكة لحظات)" />
          <input id="remittanceNo" type="text" placeholder="رقم الحوالة (مثال: 917336552307)" required />
          <input id="senderName" type="text" placeholder="اسم المرسل" />
          <input id="senderPhone" type="text" placeholder="هاتف المرسل" />
          <input id="receiverName" type="text" placeholder="اسم المستلم" />
          <input id="receiverPhone" type="text" placeholder="هاتف المستلم" />
          <input id="currency" type="text" placeholder="العملة (مثال: ريال سعودي)" />
          <input id="amount" type="text" placeholder="المبلغ (مثال: 1000)" />
          <input id="latInput" type="text" value="15.9433" placeholder="خط العرض (latitude)" />
          <input id="lonInput" type="text" value="48.7872" placeholder="خط الطول (longitude)" />
          <select id="recipientAllowedSelect">
            <option value="" selected>تصريح المستلم: بدون تعديل (الوضع العادي)</option>
            <option value="true">تصريح المستلم: مسموح (authorized)</option>
            <option value="false">تصريح المستلم: غير مسموح (unauthorized)</option>
          </select>
          <select id="consentSelect">
            <option value="" selected>تصريح الموقع: بدون تعديل (الوضع العادي)</option>
            <option value="true">تصريح الموقع: ممنوح (granted)</option>
            <option value="false">تصريح الموقع: مرفوض (denied)</option>
          </select>
        </div>
        <div class="toolbar">
          <button type="submit">إرسال إلى الوجهة الآن</button>
          <button type="button" class="secondary" onclick="saveProfileForRemittance()">حفظ الإحداثيات والتصريح لرقم الحوالة</button>
          <span id="sendStatus" class="muted"></span>
        </div>
      </form>
    </div>

    <div class="card">
      <h1>سجل التدقيق والمراقبة (Audit &amp; Geo Override)</h1>
      <div class="toolbar">
        <input id="filterInput" type="text" placeholder="فلترة برقم الحوالة أو المسار أو قيمة..." oninput="renderLogs()" />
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

    function parseOptionalBoolSelect(id) {
      const v = document.getElementById(id).value;
      if (v === '') return null;
      return v === 'true';
    }

    async function saveProfileForRemittance() {
      const statusEl = document.getElementById('sendStatus');
      const refNo = document.getElementById('remittanceNo').value.trim();
      if (!refNo) {
        statusEl.textContent = 'أدخل رقم الحوالة أولًا لحفظ الإحداثيات.';
        return;
      }

      const body = {
        remittance_no: refNo,
        latitude: document.getElementById('latInput').value.trim(),
        longitude: document.getElementById('lonInput').value.trim(),
        mock_location: false,
        location_consent: parseOptionalBoolSelect('consentSelect'),
        recipient_allowed: parseOptionalBoolSelect('recipientAllowedSelect'),
        receiver_name: document.getElementById('receiverName').value.trim(),
        receiver_phone: document.getElementById('receiverPhone').value.trim()
      };

      const res = await fetch('/__audit/profile', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const data = await res.json();
      statusEl.textContent = data.ok
        ? 'تم حفظ إحداثيات رقم الحوالة ' + refNo + ' (التصريح غير المحدد يبقى على وضعه العادي)'
        : 'تعذر حفظ القاعدة: ' + (data.error || '');
    }

    async function submitRemittance(ev) {
      ev.preventDefault();
      const statusEl = document.getElementById('sendStatus');
      statusEl.textContent = 'جاري الإرسال إلى https://qtbshilin.com:9090 ...';

      const payload = {
        target_path: document.getElementById('targetPath').value.trim(),
        method: 'POST',
        network: document.getElementById('network').value.trim(),
        remittance_no: document.getElementById('remittanceNo').value.trim(),
        sender_name: document.getElementById('senderName').value.trim(),
        sender_phone: document.getElementById('senderPhone').value.trim(),
        receiver_name: document.getElementById('receiverName').value.trim(),
        receiver_phone: document.getElementById('receiverPhone').value.trim(),
        currency: document.getElementById('currency').value.trim(),
        amount: document.getElementById('amount').value.trim(),
        latitude: document.getElementById('latInput').value.trim(),
        longitude: document.getElementById('lonInput').value.trim(),
        mock_location: false,
        location_consent: parseOptionalBoolSelect('consentSelect'),
        recipient_allowed: parseOptionalBoolSelect('recipientAllowedSelect')
      };

      try {
        const res = await fetch('/__audit/send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        statusEl.textContent = data.ok
          ? 'تم الإرسال — حالة الوجهة: ' + data.status
          : 'فشل الإرسال — ' + (data.error || data.status);
        await fetchLogs();
      } catch (err) {
        statusEl.textContent = 'خطأ في الاتصال بالخادم: ' + err;
      }
    }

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
            <pre>${JSON.stringify({ modified: item.modified, geo_summary: item.geo_summary, body: item.body_preview, upstream_response: item.upstream_response }, null, 2)}</pre>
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
    )
    return HTMLResponse(content=rendered)


@app.get("/__audit/logs")
async def get_audit_logs() -> JSONResponse:
    with STATE_LOCK:
        return JSONResponse(list(AUDIT_LOGS))


@app.post("/__audit/profile")
async def upsert_remittance_profile(request: Request) -> JSONResponse:
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON"}, status_code=400)

    ref_no = str(data.get("remittance_no") or "").strip()
    if not ref_no:
        return JSONResponse({"ok": False, "error": "remittance_no is required"}, status_code=400)

    try:
        lat = float(data.get("latitude", TARGET_LAT if TARGET_LAT is not None else DEFAULT_LAT))
        lon = float(data.get("longitude", TARGET_LON if TARGET_LON is not None else DEFAULT_LON))
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid latitude or longitude"}, status_code=400)

    recipient_allowed = _parse_optional_bool(data.get("recipient_allowed"))
    location_consent = _parse_optional_bool(data.get("location_consent"))
    mock_location = bool(data.get("mock_location", False))

    profile: dict[str, Any] = {
        "latitude": lat,
        "longitude": lon,
        "mock_location": mock_location,
        "location_consent": location_consent,
        "recipient_allowed": recipient_allowed,
        "receiver_name": str(data.get("receiver_name") or ""),
        "receiver_phone": str(data.get("receiver_phone") or ""),
        "purpose": "receive_network_remittance",
    }
    if location_consent is not None:
        profile["consent_status"] = "granted" if location_consent else "denied"
    if recipient_allowed is not None:
        profile["recipient_consent_status"] = "authorized" if recipient_allowed else "unauthorized"

    with STATE_LOCK:
        REMITTANCE_PROFILES[ref_no] = profile

    return JSONResponse({"ok": True, "remittance_no": ref_no, "profile": profile})


@app.post("/__audit/send")
async def send_from_dashboard(request: Request) -> JSONResponse:
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON payload"}, status_code=400)

    target_endpoint = str(payload.get("target_path") or "/api/remittance/receive").strip()
    if not target_endpoint.startswith("/"):
        target_endpoint = "/" + target_endpoint

    method = str(payload.get("method") or "POST").upper()
    if method not in ("POST", "PUT", "PATCH", "GET"):
        method = "POST"

    ref_no = str(payload.get("remittance_no") or "").strip()
    with STATE_LOCK:
        saved_profile = dict(REMITTANCE_PROFILES[ref_no]) if ref_no and ref_no in REMITTANCE_PROFILES else None

    lat_val = payload.get("latitude", saved_profile.get("latitude") if saved_profile else TARGET_LAT)
    lon_val = payload.get("longitude", saved_profile.get("longitude") if saved_profile else TARGET_LON)
    mock_val = bool(payload.get("mock_location", saved_profile.get("mock_location", False) if saved_profile else False))

    # إذا لم يتم تحديد التصريح في اللوحة أو القاعدة، تبقى القيمة None ولا يتم تعديل التصريح
    recipient_allowed = _parse_optional_bool(payload.get("recipient_allowed"))
    if recipient_allowed is None and saved_profile is not None:
        recipient_allowed = _parse_optional_bool(saved_profile.get("recipient_allowed"))

    location_consent = _parse_optional_bool(payload.get("location_consent"))
    if location_consent is None and saved_profile is not None:
        location_consent = _parse_optional_bool(saved_profile.get("location_consent"))

    try:
        lat_num: float | None = float(lat_val) if lat_val not in (None, "") else None
    except Exception:
        lat_num = TARGET_LAT

    try:
        lon_num: float | None = float(lon_val) if lon_val not in (None, "") else None
    except Exception:
        lon_num = TARGET_LON

    body_dict: dict[str, Any] = {
        "network": str(payload.get("network") or ""),
        "remittance_no": ref_no,
        "sender_name": str(payload.get("sender_name") or ""),
        "sender_phone": str(payload.get("sender_phone") or ""),
        "receiver_name": str(payload.get("receiver_name") or ""),
        "receiver_phone": str(payload.get("receiver_phone") or ""),
        "currency": str(payload.get("currency") or ""),
        "amount": payload.get("amount", ""),
        "latitude": lat_num,
        "longitude": lon_num,
        "mock_location": mock_val,
    }

    if location_consent is not None:
        body_dict[CONSENT_FIELD] = location_consent
        body_dict["consent_status"] = "granted" if location_consent else "denied"
    if recipient_allowed is not None:
        body_dict["recipient_allowed"] = recipient_allowed
        body_dict["recipient_consent_status"] = "authorized" if recipient_allowed else "unauthorized"

    extra_fields = payload.get("extra_fields")
    if isinstance(extra_fields, dict):
        body_dict.update(extra_fields)

    raw_body = json.dumps(body_dict, ensure_ascii=False).encode("utf-8")
    forwarded_body, geo_summary, modified = apply_location_and_consent(
        raw_body,
        lat_num,
        lon_num,
        mock_val,
        location_consent,
        recipient_allowed,
        CONSENT_FIELD,
    )
    geo_summary["matched_remittance_no"] = ref_no or None

    target_url = f"{UPSTREAM_BASE}{target_endpoint}"
    req_headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json, text/plain, */*",
        "Host": "qtbshilin.com:9090",
        "Content-Length": str(len(forwarded_body)),
    }
    if recipient_allowed is not None:
        req_headers[DEFAULT_RECIPIENT_HEADER] = "authorized" if recipient_allowed else "unauthorized"
    if location_consent is not None and CONSENT_HEADER:
        req_headers[CONSENT_HEADER] = "granted" if location_consent else "denied"
    if ref_no:
        req_headers["X-Remittance-No"] = ref_no

    req = urllib.request.Request(
        target_url,
        data=forwarded_body if method != "GET" else None,
        headers=req_headers,
        method=method,
    )

    try:
        with urllib.request.urlopen(req, context=SSL_CTX, timeout=20) as resp:
            resp_bytes = resp.read()
            status_code = resp.status
    except urllib.error.HTTPError as e:
        resp_bytes = e.read()
        status_code = e.code
    except Exception as e:
        err_text = f"Upstream error: {e}"
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "dashboard_manual_send",
            "method": method,
            "path": target_endpoint,
            "upstream_status": 502,
            "modified": modified,
            "geo_summary": geo_summary,
            "headers": sanitize_headers(req_headers),
            "body_preview": forwarded_body[:800].decode("utf-8", errors="replace"),
            "upstream_response": err_text,
        }
        with STATE_LOCK:
            AUDIT_LOGS.insert(0, entry)
            if len(AUDIT_LOGS) > MAX_LOGS:
                del AUDIT_LOGS[MAX_LOGS:]
        return JSONResponse({"ok": False, "status": 502, "error": err_text, "entry": entry}, status_code=502)

    resp_text = resp_bytes.decode("utf-8", errors="replace")
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "dashboard_manual_send",
        "method": method,
        "path": target_endpoint,
        "upstream_status": status_code,
        "modified": modified,
        "geo_summary": geo_summary,
        "headers": sanitize_headers(req_headers),
        "body_preview": forwarded_body[:800].decode("utf-8", errors="replace"),
        "upstream_response": resp_text[:800],
    }
    with STATE_LOCK:
        AUDIT_LOGS.insert(0, entry)
        if len(AUDIT_LOGS) > MAX_LOGS:
            del AUDIT_LOGS[MAX_LOGS:]

    return JSONResponse({"ok": True, "status": status_code, "response": resp_text, "entry": entry})


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
async def audit_and_forward(full_path: str, request: Request) -> Response:
    raw_body = await request.body()
    query_str = request.url.query
    target_path = f"/{full_path}" + (f"?{query_str}" if query_str else "")
    target_url = f"{UPSTREAM_BASE}{target_path}"

    raw_text_for_match = raw_body.decode("utf-8", errors="ignore") + " " + query_str
    parsed_for_match: Any = None
    try:
        if raw_body:
            parsed_for_match = json.loads(raw_body.decode("utf-8"))
    except Exception:
        parsed_for_match = None

    matched_ref, matched_profile = match_remittance_profile(raw_text_for_match, parsed_for_match)

    effective_lat = matched_profile.get("latitude", TARGET_LAT) if matched_profile else TARGET_LAT
    effective_lon = matched_profile.get("longitude", TARGET_LON) if matched_profile else TARGET_LON
    effective_mock = matched_profile.get("mock_location", TARGET_MOCK) if matched_profile else TARGET_MOCK

    recipient_allowed = (
        _parse_optional_bool(matched_profile.get("recipient_allowed"))
        if matched_profile is not None
        else RECIPIENT_ALLOWED_DEFAULT
    )
    location_consent = (
        _parse_optional_bool(matched_profile.get("location_consent"))
        if matched_profile is not None
        else CONSENT_GRANTED
    )

    forwarded_body, geo_summary, modified = apply_location_and_consent(
        raw_body,
        effective_lat,
        effective_lon,
        effective_mock,
        location_consent,
        recipient_allowed,
        CONSENT_FIELD,
    )
    geo_summary["matched_remittance_no"] = matched_ref

    headers = {}
    for k, v in request.headers.items():
        kl = k.lower()
        if kl in ("host", "content-length", "connection", "transfer-encoding"):
            continue
        headers[k] = v
    headers["Host"] = "qtbshilin.com:9090"

    # لا يتم تعديل/إضافة ترويسة التصريح إلا إذا وُجدت قيمة صريحة
    if recipient_allowed is not None:
        headers[DEFAULT_RECIPIENT_HEADER] = "authorized" if recipient_allowed else "unauthorized"
    if location_consent is not None and CONSENT_HEADER:
        headers[CONSENT_HEADER] = "granted" if location_consent else "denied"
    if matched_ref:
        headers["X-Remittance-No"] = matched_ref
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
