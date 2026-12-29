# -*- coding: utf-8 -*-
"""vault.server —— 本地密码库站点（只绑回环）。

安全口径:
    * 默认只监听 `127.0.0.1`：**不要**为了手机访问改成 0.0.0.0，那等于把密码库
      扔到局域网；真要跨设备用，另走 SSH 端口转发（ssh -L 8899:127.0.0.1:8899）。
    * 主密码只在内存里派生密钥，落盘的只有 salt/verifier；网页端拿到的 token
      是随机串，空闲超时（默认 900s）自动失效，可手动 lock 立刻失效。
    * 连续 5 次主密码错误 → 指数退避（30s 起，最长 300s），防本机脚本暴力试。
    * 列表接口**不返回 password**，查看密码要单独请求 `/api/items/<id>/secret`，
      减少一次请求把全库密码塞进浏览器内存的面。
    * 只接受 `Origin` 为空或本机地址的写请求，配合同源 CSP 挡 CSRF。
    * 访问日志只记方法+路径，不记请求体/查询串（别把密码写进日志）。

@author 国华
"""
import base64
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import xlsx
from .store import Vault, VaultError, VaultNotFound, WrongMasterPassword

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/app.js": "app.js",
    "/style.css": "style.css",
}
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
}
DEFAULT_PORT = 8899
DEFAULT_IDLE_SECONDS = 900
MAX_UNLOCK_FAILURES = 5
MAX_EXPORT_FAILURES = 5
EXPORT_LOCK_SECONDS = 30
LOCKOUT_BASE_SECONDS = 30
LOCKOUT_MAX_SECONDS = 300
MAX_BODY_BYTES = 32 * 1024 * 1024     # 附件走 base64，最大 20MB 原文 → 约 27MB


class VaultApp(object):
    """把 Vault + 会话状态放在一个线程安全的对象里（HTTP handler 只做翻译）。"""

    def __init__(self, vault, idle_seconds=DEFAULT_IDLE_SECONDS):
        self.vault = vault
        self.idle_seconds = idle_seconds
        self._tokens = {}
        self._failures = 0
        self._lock_until = 0.0
        self._export_failures = 0
        self._export_lock_until = 0.0
        self._mutex = threading.RLock()

    # ---- 会话 ----

    def unlock(self, password):
        with self._mutex:
            now = time.time()
            if now < self._lock_until:
                return False, "尝试过多，请 %d 秒后再试" % int(self._lock_until - now + 0.99)
            try:
                self.vault.unlock(password)
            except WrongMasterPassword:
                self._failures += 1
                if self._failures >= MAX_UNLOCK_FAILURES:
                    penalty = LOCKOUT_BASE_SECONDS * (2 ** (self._failures - MAX_UNLOCK_FAILURES))
                    self._lock_until = now + min(penalty, LOCKOUT_MAX_SECONDS)
                return False, "主密码错误"
            self._failures = 0
            token = secrets.token_urlsafe(32)
            self._tokens[token] = now + self.idle_seconds
            return True, token

    def authenticate(self, token):
        with self._mutex:
            now = time.time()
            expiry = self._tokens.get(token)
            if expiry is None or expiry <= now:
                self._tokens.pop(token, None)
                return False
            self._tokens[token] = now + self.idle_seconds  # 滑动空闲
            return True

    def lock(self, token=None):
        with self._mutex:
            if token:
                self._tokens.pop(token, None)
            else:
                self._tokens.clear()
            self.vault.lock()

    def locked(self):
        return not self.vault.unlocked

    # ---- 导出密码（独立于主密码，且每次导出都要校验） ----

    def try_export(self, password):
        with self._mutex:
            now = time.time()
            if now < self._export_lock_until:
                return False, "导出密码尝试过多，请 %d 秒后再试" % int(self._export_lock_until - now + 0.99)
            if self.vault.verify_export_password(password):
                self._export_failures = 0
                return True, ""
            self._export_failures += 1
            if self._export_failures >= MAX_EXPORT_FAILURES:
                self._export_lock_until = now + EXPORT_LOCK_SECONDS
                self._export_failures = 0
            return False, "导出密码错误"


class VaultHandler(BaseHTTPRequestHandler):
    server_version = "DeepWorksVault/1.0"
    app = None  # 由 make_server 注入

    # ---- 基础 ----

    def log_message(self, fmt, *args):  # 只记方法/路径/状态码，绝不记 body
        path = urlparse(self.path).path
        print("[vault] %s %s %s" % (self.command, path, args[1] if len(args) > 1 else ""))

    def _send(self, code, payload=None, content_type="application/json; charset=utf-8", raw=None):
        body = raw if raw is not None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _error(self, code, message):
        self._send(code, {"error": message})

    def _origin_ok(self):
        """放行「同源」与回环地址。

        经 nginx 反代后 Host 头是 `password`（不是 127.0.0.1:8900），浏览器发来的
        Origin 也是 `http://password`——只比对回环地址会把正常请求全 403 掉，
        所以先按「Origin 的主机:端口 == Host 头」判同源，再兼容回环白名单。
        """
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed = urlparse(origin)
        if not parsed.netloc:
            return False
        host_header = (self.headers.get("Host") or "").strip().lower()
        if host_header and parsed.netloc.lower() == host_header:
            return True
        allowed = {"http://127.0.0.1:%d" % self.server.server_port,
                   "http://localhost:%d" % self.server.server_port}
        return origin.lower() in allowed

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY_BYTES:
            return None
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return None

    def _require_auth(self):
        token = self.headers.get("X-Vault-Token") or ""
        if not token or not self.app.authenticate(token):
            self._error(401, "未解锁或会话已超时")
            return None
        return token

    # ---- 静态 ----

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path in STATIC_FILES:
            filename = STATIC_FILES[path]
            full = os.path.join(STATIC_DIR, filename)
            if not os.path.isfile(full):
                return self._error(404, "静态文件缺失")
            with open(full, "rb") as fh:
                raw = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", CONTENT_TYPES.get(os.path.splitext(filename)[1],
                                                              "application/octet-stream"))
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self'; style-src 'self'; "
                             "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            return self.wfile.write(raw)

        if path == "/api/status":
            return self._send(200, {
                "unlocked": self.app.vault.unlocked,
                "total": self.app.vault.count(),
                "idle_seconds": self.app.idle_seconds,
            })

        if path == "/api/export/status":
            if not self._require_auth():
                return
            return self._send(200, {"configured": self.app.vault.has_export_password()})

        if path == "/api/items":
            if not self._require_auth():
                return
            query = parse_qs(parsed.query).get("q", [""])[0]
            return self._send(200, {"items": self.app.vault.list_items(query=query)})

        if path.startswith("/api/items/"):
            parts = path.strip("/").split("/")
            if len(parts) == 4 and parts[3] == "secret":
                if not self._require_auth():
                    return
                try:
                    item = self.app.vault.get_item(parts[2], include_secret=True)
                except VaultNotFound as exc:
                    return self._error(404, str(exc))
                return self._send(200, {
                    "id": parts[2],
                    "password": item.get("password", ""),
                    "fields": item.get("fields") or [],
                })
            if len(parts) == 4 and parts[3] == "attachments":
                if not self._require_auth():
                    return
                try:
                    self.app.vault.get_item(parts[2])
                except VaultNotFound as exc:
                    return self._error(404, str(exc))
                return self._send(200, {"attachments": self.app.vault.list_attachments(parts[2])})
            if len(parts) == 5 and parts[3] == "attachments":
                if not self._require_auth():
                    return
                try:
                    name, data = self.app.vault.get_attachment(parts[2], parts[4])
                except VaultNotFound as exc:
                    return self._error(404, str(exc))
                except VaultError as exc:
                    return self._error(400, str(exc))
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", 'attachment; filename="%s"' % name.replace('"', ""))
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return self.wfile.write(data)
            if len(parts) == 3:
                if not self._require_auth():
                    return
                try:
                    item = self.app.vault.get_item(parts[2])
                except VaultNotFound as exc:
                    return self._error(404, str(exc))
                return self._send(200, {"item": item})

        if path == "/api/export":
            if not self._require_auth():
                return
            plaintext = parse_qs(parsed.query).get("plaintext", ["0"])[0] == "1"
            data = self.app.vault.export(include_plaintext=plaintext)
            name = "vault-export-plain-%s.json" if plaintext else "vault-export-%s.json"
            stamp = time.strftime("%Y%m%d-%H%M%S")
            body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % (name % stamp))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return self.wfile.write(body)

        return self._error(404, "not found")

    # ---- 写操作 ----

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._origin_ok():
            return self._error(403, "跨源请求被拒")

        payload = self._read_json()

        if path == "/api/unlock":
            if not isinstance(payload, dict) or not payload.get("password"):
                return self._error(400, "缺少 password")
            ok, detail = self.app.unlock(payload["password"])
            if not ok:
                return self._error(401, detail)
            return self._send(200, {"token": detail,
                                    "idle_seconds": self.app.idle_seconds,
                                    "total": self.app.vault.count()})

        if path == "/api/lock":
            if not self._require_auth():
                return
            self.app.lock()
            return self._send(200, {"locked": True})

        if path == "/api/export/status":
            if not self._require_auth():
                return
            return self._send(200, {"configured": self.app.vault.has_export_password()})

        if path == "/api/items":
            if not self._require_auth():
                return
            if not isinstance(payload, dict):
                return self._error(400, "请求体不是 JSON")
            try:
                item_id = self.app.vault.upsert(payload)
            except VaultError as exc:
                return self._error(400, str(exc))
            return self._send(200, {"id": item_id})

        if path.startswith("/api/items/") and path.endswith("/attachments"):
            if not self._require_auth():
                return
            parts = path.strip("/").split("/")
            if len(parts) != 4:
                return self._error(404, "not found")
            if not isinstance(payload, dict) or "data" not in payload:
                return self._error(400, "缺少 data（base64）")
            try:
                raw = base64.b64decode(payload["data"], validate=False)
                att_id = self.app.vault.add_attachment(parts[2], payload.get("name") or "file", raw)
            except VaultError as exc:
                return self._error(400, str(exc))
            except Exception:
                return self._error(400, "base64 解码失败")
            return self._send(200, {"id": att_id, "size": len(raw)})

        if path == "/api/export/password":
            if not self._require_auth():
                return
            payload = payload or {}
            new_password = payload.get("new_password") or ""
            master_password = payload.get("master_password") or ""
            try:
                self.app.vault.set_export_password(new_password, master_password)
            except WrongMasterPassword:
                return self._error(403, "主密码错误")
            except VaultError as exc:
                return self._error(400, str(exc))
            return self._send(200, {"configured": True})

        if path == "/api/export/excel":
            if not self._require_auth():
                return
            payload = payload or {}
            if not self.app.vault.has_export_password():
                return self._error(409, "还没有设置导出密码")
            ok, message = self.app.try_export(payload.get("password") or "")
            if not ok:
                return self._error(403, message)
            data = xlsx.build_xlsx(
                self.app.vault.export_rows(),
                sheet_name="密码库",
                widths=[26, 12, 20, 26, 26, 28, 40, 60, 30])
            stamp = time.strftime("%Y%m%d-%H%M%S")
            self.send_response(200)
            self.send_header("Content-Type",
                             "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
            self.send_header("Content-Disposition",
                             'attachment; filename="vault-export-%s.xlsx"' % stamp)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return self.wfile.write(data)

        if path == "/api/passwd":
            if not self._require_auth():
                return
            new_password = (payload or {}).get("new_password") or ""
            if len(new_password) < 8:
                return self._error(400, "新主密码至少 8 位")
            try:
                count = self.app.vault.change_master(new_password)
            except VaultError as exc:
                return self._error(400, str(exc))
            self.app.lock()
            return self._send(200, {"reencrypted": count, "locked": True})

        return self._error(404, "not found")

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._origin_ok():
            return self._error(403, "跨源请求被拒")
        if path.startswith("/api/items/"):
            if not self._require_auth():
                return
            parts = path.strip("/").split("/")
            if len(parts) == 5 and parts[3] == "attachments":
                try:
                    self.app.vault.delete_attachment(parts[2], parts[4])
                except VaultNotFound as exc:
                    return self._error(404, str(exc))
                return self._send(200, {"deleted": True})
            if len(parts) != 3:
                return self._error(404, "not found")
            try:
                self.app.vault.delete(parts[2])
            except VaultNotFound as exc:
                return self._error(404, str(exc))
            return self._send(200, {"deleted": True})
        return self._error(404, "not found")


def make_server(vault, host="127.0.0.1", port=DEFAULT_PORT, idle_seconds=DEFAULT_IDLE_SECONDS):
    app = VaultApp(vault, idle_seconds=idle_seconds)
    handler = type("BoundVaultHandler", (VaultHandler,), {"app": app})
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    return httpd, app
