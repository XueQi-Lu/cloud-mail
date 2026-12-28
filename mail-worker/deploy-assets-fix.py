#!/usr/bin/env python3
"""Redeploy cloud-mail Worker with correct asset MIME types.

Root cause of mail.mousou.top downloading index.html: the original
deploy.py uploaded every asset part with
mimetypes.guess_type("x") -> application/octet-stream, and Workers
Assets stores that Content-Type per asset hash. Re-uploading the same
hashes is deduplicated (upload session returns no buckets), so each
file gets a trailing newline appended to change its hash and force a
fresh upload with the correct MIME type.

Secrets are preserved via keep_bindings=["secret_text"]; this script
never generates or rotates password/jwt_secret.
"""
import base64, hashlib, json, mimetypes, os, sys, urllib.request, urllib.error, uuid
sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request

ACCT = "68fc8196cc1ab1ebb2ba5fb54a2e76f0"
SCRIPT = "cloud-mail"
DIST = os.path.expanduser("~/workspace/cloud-mail/build/dist-out")
BUNDLE = os.path.expanduser("~/workspace/cloud-mail/build/wrangler-out/index.js")
API = "https://api.cloudflare.com/client/v4"

MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
    ".webmanifest": "application/manifest+json",
    ".png": "image/png",
    ".webp": "image/webp",
    ".jpg": "image/jpeg",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".ttf": "font/ttf",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".ts": "text/plain; charset=utf-8",
}

def mime_for(path):
    ext = os.path.splitext(path)[1].lower()
    return MIME.get(ext) or mimetypes.guess_type(path)[0] or "application/octet-stream"

def req(method, path, body=None, ctype=None, bearer=None):
    headers = {"Accept": "application/json", "User-Agent": "coco-cloud-mail-deploy"}
    if ctype: headers["Content-Type"] = ctype
    if bearer: headers["Authorization"] = "Bearer " + bearer
    r = urllib.request.Request(API + path, data=body, method=method, headers=headers)
    if not bearer:
        add_surrogate_to_request(r, "custom.cloudflare-api", allowed_hosts=["api.cloudflare.com"])
    try:
        with urllib.request.urlopen(r, timeout=180) as resp:
            payload = resp.read()
            return resp.status, json.loads(payload) if payload else {}
    except urllib.error.HTTPError as e:
        payload = e.read().decode(errors="ignore")
        raise SystemExit(f"{method} {path} -> {e.code} {payload[:800]}")

def multipart(parts):
    boundary = "----coco" + uuid.uuid4().hex
    out = b""
    for name, filename, ctype, data in parts:
        out += f"--{boundary}\r\n".encode()
        disp = f'Content-Disposition: form-data; name="{name}"'
        if filename: disp += f'; filename="{filename}"'
        out += (disp + "\r\n").encode()
        if ctype: out += f"Content-Type: {ctype}\r\n".encode()
        out += b"\r\n" + data + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return out, f"multipart/form-data; boundary={boundary}"

manifest, by_hash, mime_by_hash = {}, {}, {}
for root, dirs, files in os.walk(DIST):
    for fn in files:
        full = os.path.join(root, fn)
        rel = "/" + os.path.relpath(full, DIST)
        data = open(full, "rb").read() + b"\n"  # change hash, defeat dedup of octet-stream assets
        h = hashlib.sha256(data).hexdigest()[:32]
        manifest[rel] = {"hash": h, "size": len(data)}
        by_hash[h] = data
        mime_by_hash[h] = mime_for(rel)
print("assets", len(manifest), "bytes", sum(v["size"] for v in manifest.values()))

s, d = req("POST", f"/accounts/{ACCT}/workers/scripts/{SCRIPT}/assets-upload-session",
           json.dumps({"manifest": manifest}).encode(), "application/json")
result = d.get("result") or {}
jwt = result.get("jwt")
buckets = result.get("buckets") or []
print("upload session", s, "buckets", [len(b) for b in buckets])
completion = jwt if not buckets else None
for bucket in buckets:
    parts = [(h, h, mime_by_hash[h], base64.b64encode(by_hash[h])) for h in bucket]
    body, ctype = multipart(parts)
    s, d = req("POST", f"/accounts/{ACCT}/workers/assets/upload?base64=true", body, ctype, bearer=jwt)
    r = d.get("result") or {}
    if r.get("jwt"): completion = r["jwt"]
    print("uploaded bucket", len(bucket), s, "completion", bool(completion))
assert completion, "no assets completion jwt"

metadata = {
    "main_module": "index.js",
    "compatibility_date": "2025-06-04",
    "compatibility_flags": ["nodejs_compat"],
    "keep_bindings": ["secret_text"],
    "bindings": [
        {"type": "d1", "name": "db", "id": "a66f6b2e-b93c-4910-9ad1-91caeaea5cd1"},
        {"type": "kv_namespace", "name": "kv", "namespace_id": "f0ded375496e4e13971002edf9244c8b"},
        {"type": "r2_bucket", "name": "r2", "bucket_name": "cloud-mail"},
        {"type": "ai", "name": "ai"},
        {"type": "assets", "name": "assets"},
        {"type": "durable_object_namespace", "name": "ws", "class_name": "MailHub"},
        {"type": "send_email", "name": "forward"},
        {"type": "plain_text", "name": "domain", "text": json.dumps(["mousou.top"])},
        {"type": "plain_text", "name": "admin", "text": "hans@mousou.top"},
    ],
    "assets": {"jwt": completion, "config": {
        "html_handling": "auto-trailing-slash",
        "not_found_handling": "single-page-application",
        "run_worker_first": ["/api/*", "/oss/*", "/static/*", "/attachments/*", "/proxy", "/realtime"],
    }},
    "observability": {"enabled": True},
}
bundle = open(BUNDLE, "rb").read()
body, ctype = multipart([
    ("metadata", None, "application/json", json.dumps(metadata).encode()),
    ("index.js", "index.js", "application/javascript+module", bundle),
])
s, d = req("PUT", f"/accounts/{ACCT}/workers/scripts/{SCRIPT}", body, ctype)
print("worker put", s, json.dumps(d.get("result") or {})[:400], d.get("errors"))
