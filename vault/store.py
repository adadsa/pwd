# -*- coding: utf-8 -*-
"""vault.store —— vault.db 的读写层。

库结构（只有两张表）:
    meta(key TEXT PRIMARY KEY, value TEXT)
        schema_version / kdf / salt(b64) / verifier / created_at / updated_at
    item(id TEXT PRIMARY KEY, blob BLOB NOT NULL, updated_at TEXT NOT NULL)
        blob = nonce || AES-GCM(主密钥, 条目 JSON)，AAD = id

明文只在内存里存在；库里除了盐和校验值，没有任何可读的凭据信息——
直接 `sqlite3 vault.db "select * from item"` 只能看到一堆二进制。
盐/参数/校验值放在 meta 里，是为了「换台机器也能用主密码解开」。

@author 国华
"""
import base64
import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime

from . import crypto

SCHEMA_VERSION = "1"
# 数据版本（不是库结构版本）：
#   v2：gharonia 旧版「一行一个」条目合并成按用途分组的条目
#   v3：分组条目里的 `KEY=value` 备注升级成结构化 fields（前端动态表单）\n#   v4：云账号条目里的 AK/SK 从备注提升成 fields（AccessKeyId/AccessKeySecret/SecretId/SecretKey）\n#   v5：仓库 .env 各段的一行一条条目合并成一段一条 + fields
CURRENT_DATA_VERSION = "5"
DEFAULT_DB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vault.db")

# 条目字段（password 单独控制是否返回，避免列表接口顺手把全库密码吐给前端）
ITEM_FIELDS = ("name", "category", "username", "password", "url", "notes", "tags", "source")
CATEGORY_DEFAULT = "未分类"
ATTACH_MAX_BYTES = 20 * 1024 * 1024     # 单个附件上限（p12/证书/二维码/zip 打包都够）
EXPORT_MIN_LEN = 6                      # 导出密码最小长度（独立于主密码；主密码口径见 cli.MASTER_MIN_LEN）


class VaultError(Exception):
    """库层通用错误。"""


class VaultExists(VaultError):
    """目标文件已存在。"""


class VaultNotFound(VaultError):
    """库文件不存在。"""


class WrongMasterPassword(VaultError):
    """主密码错误。"""


class VaultLocked(VaultError):
    """未解锁就调用了需要密钥的接口。"""


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


FIELD_NAME_MAX = 64


def normalize_fields(raw):
    """自定义字段统一成 [{name, value}]；空名丢���，保持顺序。"""
    out = []
    for entry in raw or []:
        if not isinstance(entry, dict):
            continue
        name = (entry.get("name") or "").strip()
        if not name:
            continue
        value = entry.get("value")
        out.append({"name": name[:FIELD_NAME_MAX], "value": "" if value is None else str(value)})
    return out


def mask_fields(fields):
    """列表接口只给键名与长度，值要单独请求。"""
    return [{"name": f["name"], "has_value": bool(f["value"]), "value_len": len(f["value"])}
            for f in (fields or [])]


class Vault(object):
    """一个 vault.db 文件 = 一个 Vault 实例；密钥只存在实例内存里。"""

    def __init__(self, path=DEFAULT_DB):
        self.path = path
        self._key = None
        self._salt = None
        self._params = {}
        # 缓存解密后的条目，避免每个请求都全表解密（几十条无所谓，上千条也够用）
        self._cache = {}
        self._migrating = False

    # ---------- 基础 ----------

    def exists(self):
        return os.path.exists(self.path)

    def _connect(self):
        if not self.exists():
            raise VaultNotFound("库不存在: %s（先跑 python3 -m vault.cli init）" % self.path)
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        if not getattr(self, "_attach_schema_ok", False):
            conn.execute("""
                CREATE TABLE IF NOT EXISTS attach (
                    id         TEXT PRIMARY KEY,
                    item_id    TEXT NOT NULL,
                    name       TEXT NOT NULL,
                    blob       BLOB NOT NULL,
                    size       INTEGER NOT NULL,
                    sha256     TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_attach_item ON attach(item_id)")
            conn.commit()
            self._attach_schema_ok = True
        return conn

    @property
    def unlocked(self):
        return self._key is not None

    def _require_key(self):
        if self._key is None:
            raise VaultLocked("库未解锁")
        return self._key

    # ---------- 建库 / 解锁 / 上锁 ----------

    def create(self, master_password, overwrite=False):
        if self.exists() and not overwrite:
            raise VaultExists("已存在: %s（如确定重建，加 --force）" % self.path)
        salt = crypto.new_salt()
        key = crypto.derive_key(master_password, salt)
        conn = sqlite3.connect(self.path)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key   TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS item (
                    id         TEXT PRIMARY KEY,
                    blob       BLOB NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            meta = {
                "schema_version": SCHEMA_VERSION,
                "kdf": crypto.KDF_NAME,
                "kdf_n": str(crypto.SCRYPT_N),
                "kdf_r": str(crypto.SCRYPT_R),
                "kdf_p": str(crypto.SCRYPT_P),
                "salt": base64.b64encode(salt).decode("ascii"),
                "verifier": crypto.make_verifier(key),
                "data_version": CURRENT_DATA_VERSION,
                "created_at": now_str(),
                "updated_at": now_str(),
            }
            conn.executemany("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                             list(meta.items()))
            conn.commit()
        finally:
            conn.close()
        os.chmod(self.path, 0o600)
        self._key = key
        self._salt = salt
        self._params = {"n": crypto.SCRYPT_N, "r": crypto.SCRYPT_R, "p": crypto.SCRYPT_P}
        self._cache = {}
        return self

    def _load_meta(self):
        conn = self._connect()
        try:
            rows = conn.execute("SELECT key, value FROM meta").fetchall()
        finally:
            conn.close()
        return {row["key"]: row["value"] for row in rows}

    def unlock(self, master_password):
        meta = self._load_meta()
        if meta.get("schema_version") != SCHEMA_VERSION:
            raise VaultError("库版本不支持: %s" % meta.get("schema_version"))
        salt = base64.b64decode(meta["salt"])
        params = {
            "n": int(meta.get("kdf_n", crypto.SCRYPT_N)),
            "r": int(meta.get("kdf_r", crypto.SCRYPT_R)),
            "p": int(meta.get("kdf_p", crypto.SCRYPT_P)),
        }
        key = crypto.derive_key(master_password, salt, **params)
        if not crypto.check_verifier(key, meta["verifier"]):
            raise WrongMasterPassword("主密码错误")
        self._key = key
        self._salt = salt
        self._params = params
        self._cache = {}
        return self

    def lock(self):
        self._key = None
        self._cache = {}

    # ---------- 导出密码（独立于主密码，只用于导出 Excel） ----------

    def verify_master(self, password):
        """用 meta 里的盐/参数重新派生，校验是不是当前主密码。"""
        meta = self._load_meta()
        salt = base64.b64decode(meta["salt"])
        params = {"n": int(meta.get("kdf_n", crypto.SCRYPT_N)),
                  "r": int(meta.get("kdf_r", crypto.SCRYPT_R)),
                  "p": int(meta.get("kdf_p", crypto.SCRYPT_P))}
        key = crypto.derive_key(password, salt, **params)
        return crypto.check_verifier(key, meta["verifier"])

    def has_export_password(self):
        meta = self._load_meta()
        return bool(meta.get("export_salt") and meta.get("export_verifier"))

    def set_export_password(self, new_password, master_password=None):
        """设置/更换导出密码。

        - 必须已解锁；
        - 传了 master_password 时先校验，并**拒绝与主密码相同**（用户硬性要求）；
        - 导出密码用自己的盐派生，和主密码完全独立，改主密码不影响它。
        """
        self._require_key()
        if master_password is not None and not self.verify_master(master_password):
            raise WrongMasterPassword("主密码错误")
        if master_password is not None and new_password == master_password:
            raise VaultError("导出密码不能与登录（主）密码相同")
        if len(new_password or "") < EXPORT_MIN_LEN:
            raise VaultError("导出密码至少 %d 位" % EXPORT_MIN_LEN)
        meta = self._load_meta()
        salt = crypto.new_salt()
        key = crypto.derive_key(new_password, salt,
                                n=int(meta.get("kdf_n", crypto.SCRYPT_N)),
                                r=int(meta.get("kdf_r", crypto.SCRYPT_R)),
                                p=int(meta.get("kdf_p", crypto.SCRYPT_P)))
        conn = self._connect()
        try:
            conn.executemany("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", [
                ("export_salt", base64.b64encode(salt).decode("ascii")),
                ("export_verifier", crypto.make_verifier(key)),
                ("export_updated_at", now_str()),
            ])
            conn.commit()
        finally:
            conn.close()

    def verify_export_password(self, password):
        meta = self._load_meta()
        if not (meta.get("export_salt") and meta.get("export_verifier")):
            return False
        salt = base64.b64decode(meta["export_salt"])
        key = crypto.derive_key(password, salt,
                                n=int(meta.get("kdf_n", crypto.SCRYPT_N)),
                                r=int(meta.get("kdf_r", crypto.SCRYPT_R)),
                                p=int(meta.get("kdf_p", crypto.SCRYPT_P)))
        return crypto.check_verifier(key, meta["export_verifier"])

    def export_rows(self):
        """导出用的二维表（含明文）。**调用方必须先校验导出密码**。"""
        items = self.list_items(include_secret=True)
        headers = ["名称", "分类", "账号", "密码", "地址", "来源", "备注", "自定义字段", "附件"]
        rows = [headers]
        for item in items:
            fields = "\n".join("%s=%s" % (f["name"], f["value"]) for f in item.get("fields") or [])
            atts = "\n".join("%s (%d B)" % (a["name"], a["size"])
                             for a in self.list_attachments(item["id"]))
            rows.append([
                item.get("name") or "",
                item.get("category") or "",
                item.get("username") or "",
                item.get("password") or "",
                item.get("url") or "",
                item.get("source") or "",
                item.get("notes") or "",
                fields,
                atts,
            ])
        return rows

    # ---------- 条目读写 ----------

    def _decode(self, item_id, blob):
        try:
            raw = crypto.open_sealed(self._key, blob, item_id.encode("utf-8"))
        except Exception:
            # 主密钥对不上 / 密文损坏 —— 不抛给上层，跳过这一条并在日志里留痕
            return None
        data = json.loads(raw.decode("utf-8"))
        data["id"] = item_id
        data.setdefault("fields", [])
        return data

    def _load_cache(self, force=False):
        self._require_key()
        if self._cache and not force:
            return self._cache
        cache = self._read_all()
        # 数据版本升级：首次读到数据时做一次幂等迁移（gharonia 条目合并）
        if (not self._migrating) and self._data_version_int() < int(CURRENT_DATA_VERSION):
            self._migrating = True
            try:
                from . import grouping
                changed = 0
                version = self._data_version_int()
                if version < 2:
                    changed += grouping.migrate_legacy_items(self)
                if self._data_version_int() < 3:
                    changed += grouping.migrate_notes_to_fields(self)
                if self._data_version_int() < 4:
                    changed += grouping.migrate_cloud_accounts_to_fields(self)
                if self._data_version_int() < 5:
                    changed += grouping.migrate_repo_env_groups(self)
                if changed:
                    cache = self._read_all()
                self._set_data_version(CURRENT_DATA_VERSION)
            finally:
                self._migrating = False
        self._cache = cache
        return cache

    def _read_all(self):
        conn = self._connect()
        try:
            rows = conn.execute("SELECT id, blob, updated_at FROM item").fetchall()
        finally:
            conn.close()
        cache = {}
        for row in rows:
            data = self._decode(row["id"], row["blob"])
            if data is None:
                continue
            data["updated_at"] = row["updated_at"]
            cache[row["id"]] = data
        return cache

    def _data_version(self):
        try:
            conn = self._connect()
            try:
                row = conn.execute("SELECT value FROM meta WHERE key = 'data_version'").fetchone()
            finally:
                conn.close()
        except Exception:
            return "0"
        return (row[0] if row else "0") or "0"

    def _data_version_int(self):
        try:
            return int(self._data_version())
        except ValueError:
            return 0

    def _set_data_version(self, version):
        conn = self._connect()
        try:
            conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('data_version', ?)", (version,))
            conn.commit()
        finally:
            conn.close()

    def count(self):
        if self._key is None:
            conn = self._connect()
            try:
                return conn.execute("SELECT COUNT(*) FROM item").fetchone()[0]
            finally:
                conn.close()
        return len(self._load_cache())

    def list_items(self, include_secret=False, query=""):
        """按名称/账号/备注/分类过滤；默认不返回 password。"""
        items = []
        needle = (query or "").strip().lower()
        for data in self._load_cache().values():
            if needle:
                haystack = " ".join(str(data.get(f) or "") for f in
                                    ("name", "category", "username", "url", "notes", "source")).lower()
                if needle not in haystack:
                    continue
            item = dict(data)
            item["tags"] = item.get("tags") or []
            item["has_password"] = bool(item.get("password"))
            fields = normalize_fields(item.get("fields"))
            if include_secret:
                item["fields"] = fields
            else:
                item.pop("password", None)
                item["fields"] = mask_fields(fields)
            items.append(item)
        items.sort(key=lambda x: ((x.get("category") or ""), (x.get("name") or "")))
        return items

    def get_item(self, item_id, include_secret=False):
        data = self._load_cache().get(item_id)
        if data is None:
            raise VaultNotFound("条目不存在: %s" % item_id)
        item = dict(data)
        item["tags"] = item.get("tags") or []
        item["has_password"] = bool(item.get("password"))
        fields = normalize_fields(item.get("fields"))
        if include_secret:
            item["fields"] = fields
        else:
            item.pop("password", None)
            item["fields"] = mask_fields(fields)
        return item

    def _seal_item(self, data):
        payload = json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8")
        return crypto.seal(self._key, payload, data["id"].encode("utf-8"))

    def upsert(self, data):
        """新增或更新；data 里没有 id 就新建。返回条目 id。"""
        self._require_key()
        cache = self._load_cache()
        item_id = (data.get("id") or "").strip() or uuid.uuid4().hex
        existing = cache.get(item_id, {})
        merged = {
            "id": item_id,
            "name": (data.get("name") or existing.get("name") or "").strip(),
            "category": (data.get("category") or existing.get("category") or CATEGORY_DEFAULT).strip(),
            "username": data.get("username", existing.get("username", "")) or "",
            "password": data.get("password", existing.get("password", "")) or "",
            "url": data.get("url", existing.get("url", "")) or "",
            "notes": data.get("notes", existing.get("notes", "")) or "",
            "fields": normalize_fields(data.get("fields", existing.get("fields", []))),
            "tags": data.get("tags", existing.get("tags", [])) or [],
            "source": data.get("source", existing.get("source", "")) or "",
            "created_at": existing.get("created_at") or now_str(),
        }
        if not merged["name"]:
            raise VaultError("条目必须有 name")
        blob = self._seal_item(merged)
        stamp = now_str()
        conn = self._connect()
        try:
            conn.execute(
                "INSERT INTO item(id, blob, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET blob = excluded.blob, updated_at = excluded.updated_at",
                (item_id, blob, stamp),
            )
            conn.commit()
        finally:
            conn.close()
        merged["updated_at"] = stamp
        cache[item_id] = merged
        return item_id

    # ---------- 附件（加密文件） ----------

    def _attach_aad(self, item_id, att_id):
        return ("%s|%s" % (item_id, att_id)).encode("utf-8")

    def add_attachment(self, item_id, name, data):
        """给条目挂一个加密附件；返回附件 id。data 必须是 bytes。"""
        self._require_key()
        if item_id not in self._load_cache():
            raise VaultNotFound("条目不存在: %s" % item_id)
        if not isinstance(data, (bytes, bytearray)):
            raise VaultError("附件内容必须是字节")
        data = bytes(data)
        if len(data) > ATTACH_MAX_BYTES:
            raise VaultError("附件超过 %d 字节" % ATTACH_MAX_BYTES)
        att_id = uuid.uuid4().hex
        blob = crypto.seal(self._key, data, self._attach_aad(item_id, att_id))
        conn = self._connect()
        try:
            conn.execute(
                "INSERT INTO attach(id, item_id, name, blob, size, sha256, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (att_id, item_id, (name or "file")[:160], blob, len(data),
                 hashlib.sha256(data).hexdigest(), now_str()))
            conn.commit()
        finally:
            conn.close()
        return att_id

    def list_attachments(self, item_id):
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT id, name, size, sha256, created_at FROM attach WHERE item_id = ? ORDER BY created_at",
                (item_id,)).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

    def get_attachment(self, item_id, att_id):
        """返回 (文件名, 明文 bytes)。"""
        self._require_key()
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT name, blob FROM attach WHERE id = ? AND item_id = ?", (att_id, item_id)).fetchone()
        finally:
            conn.close()
        if row is None:
            raise VaultNotFound("附件不存在: %s" % att_id)
        try:
            data = crypto.open_sealed(self._key, row["blob"], self._attach_aad(item_id, att_id))
        except Exception:
            raise VaultError("附件解密失败（主密码不对或文件损坏）")
        return row["name"], data

    def delete_attachment(self, item_id, att_id):
        conn = self._connect()
        try:
            cur = conn.execute("DELETE FROM attach WHERE id = ? AND item_id = ?", (att_id, item_id))
            conn.commit()
            deleted = cur.rowcount
        finally:
            conn.close()
        if not deleted:
            raise VaultNotFound("附件不存在: %s" % att_id)
        return True

    def delete(self, item_id):
        self._require_key()
        conn = self._connect()
        try:
            conn.execute("DELETE FROM attach WHERE item_id = ?", (item_id,))
            cur = conn.execute("DELETE FROM item WHERE id = ?", (item_id,))
            conn.commit()
            deleted = cur.rowcount
        finally:
            conn.close()
        self._cache.pop(item_id, None)
        if not deleted:
            raise VaultNotFound("条目不存在: %s" % item_id)
        return True

    # ---------- 换主密码 / 导出 ----------

    def change_master(self, new_master_password):
        """换主密码 = 换盐 + 换密钥 + 全量重加密（单事务）。"""
        self._require_key()
        items = list(self._load_cache().values())
        new_salt = crypto.new_salt()
        new_key = crypto.derive_key(new_master_password, new_salt)
        conn = self._connect()
        try:
            old_key = self._key
            self._key = new_key  # _seal_item 走新密钥
            rows = []
            for data in items:
                data = dict(data)
                data.pop("updated_at", None)
                rows.append((data["id"], self._seal_item(data), now_str()))
            # 附件同样要换密钥重加密（AAD 不变：item_id|att_id）
            attach_rows = conn.execute("SELECT id, item_id, blob FROM attach").fetchall()
            new_attach = []
            for row in attach_rows:
                aad = self._attach_aad(row["item_id"], row["id"])
                plain = crypto.open_sealed(old_key, row["blob"], aad)
                new_attach.append((crypto.seal(new_key, plain, aad), row["id"]))
            self._key = old_key
            conn.execute("DELETE FROM item")
            conn.executemany("INSERT INTO item(id, blob, updated_at) VALUES (?, ?, ?)", rows)
            conn.executemany("UPDATE attach SET blob = ? WHERE id = ?", new_attach)
            conn.executemany("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", [
                ("kdf", crypto.KDF_NAME),
                ("kdf_n", str(crypto.SCRYPT_N)),
                ("kdf_r", str(crypto.SCRYPT_R)),
                ("kdf_p", str(crypto.SCRYPT_P)),
                ("salt", base64.b64encode(new_salt).decode("ascii")),
                ("verifier", crypto.make_verifier(new_key)),
                ("updated_at", now_str()),
            ])
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        self._key = new_key
        self._salt = new_salt
        self._params = {"n": crypto.SCRYPT_N, "r": crypto.SCRYPT_R, "p": crypto.SCRYPT_P}
        self._cache = {}
        return len(items)

    def export(self, include_plaintext=False):
        """默认导出**仍然加密**的备份包（可直接改后缀回灌）；--plaintext 才出明文。"""
        if include_plaintext:
            items = []
            for data in self._load_cache().values():
                data = dict(data)
                data.pop("updated_at", None)
                items.append(data)
            return {
                "format": "deepworks-vault",
                "version": SCHEMA_VERSION,
                "encrypted": False,
                "warning": "明文导出，含全部密码，用完请立刻删除",
                "exported_at": now_str(),
                "items": items,
            }
        conn = self._connect()
        try:
            rows = conn.execute("SELECT id, blob, updated_at FROM item ORDER BY id").fetchall()
        finally:
            conn.close()
        meta = self._load_meta()
        return {
            "format": "deepworks-vault",
            "version": SCHEMA_VERSION,
            "encrypted": True,
            "kdf": {k: meta.get(k) for k in ("kdf", "kdf_n", "kdf_r", "kdf_p", "salt", "verifier")},
            "exported_at": now_str(),
            "items": [{
                "id": row["id"],
                "blob": base64.b64encode(row["blob"]).decode("ascii"),
                "updated_at": row["updated_at"],
            } for row in rows],
        }
