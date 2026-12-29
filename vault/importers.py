# -*- coding: utf-8 -*-
"""vault.importers —— 把现有散落的凭据一次性收进 vault.db。

收什么（都是 2026-12-01 现状）:
    1. `gharonia.db` 的 env 表里 is_secret=1 的键（国华 gharonia 生产 .env 的
       数据库/Redis/OSS/微信/支付/京东/短信密钥）；
    2. 国华 mysql8（`gharonia-prod-mysql`）root 那条，单列成「数据库」条目；
    3. `aliyun.db` 的 aliyun_account / ctyun_account / tencent_account
       （控制台密码 + AK/SK）；
    4. 仓库 `.env` 的 [bulaomei] ssh_pass、[tencent_win] rdp_pass、微信小程序 AppSecret；
    5. 拓普 `~/scripts/.env` 的 MySQL 账号（SSH 读取，可用 --skip-remote 跳过）;
    6. `~/.git-credentials` 里的 Gitea HTTPS 管理员凭据（只取主机名做条目名）。

幂等：按「条目名 + 来源」匹配，已存在就更新值，不会每跑一次多一堆重复条目。
打印只给条目名和条数，**绝不打印密码**。

@author 国华
"""
import os
import re
import subprocess

from . import grouping
from .store import CATEGORY_DEFAULT

CAT_CLOUD = "云账号"
CAT_SERVER = "服务器"
CAT_DB = "数据库"
CAT_MP = "微信小程序"
CAT_WEB = "站点/仓库"
GHARONIA_ENV_SOURCE = grouping.GHARONIA_ENV_SOURCE

# 本项目根（password/）与其上级 devops 仓库根（gharonia.db / aliyun.db / .env 仍在那儿）
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.environ.get("VAULT_DEVOPS_ROOT") or os.path.dirname(PROJECT_ROOT)
GHARONIA_DB = os.path.join(REPO_ROOT, "gharonia.db")
ALIYUN_DB = os.path.join(REPO_ROOT, "aliyun.db")
REPO_ENV = os.path.join(REPO_ROOT, ".env")

TUOPU_SSH = "guohua@36.111.35.177"
TUOPU_PORT = "50322"
TUOPU_KEY = "~/.ssh/id_ed25519_guohua_server"
TUOPU_ENV = "~/scripts/.env"

# gharonia env 键的分类 → 条目分类（与 gharonia.db 的 category 对齐）
GHARONIA_CATEGORY_MAP = {
    "数据库": CAT_DB,
    "缓存": CAT_DB,
    "对象存储": "对象存储",
    "微信小程序": CAT_MP,
    "微信支付": "微信支付",
    "小程序 OAuth": CAT_MP,
    "京东": "京东",
    "推广渠道": "推广渠道",
    "短信": "短信",
    "消息通知": "消息通知",
    "地图": "地图",
    "客服": "客服",
    "站点缓存": CAT_WEB,
}
ENV_SECTION_CATEGORY = {
    "bulaomei": CAT_SERVER,
    "tencent_win": CAT_SERVER,
    "guohuashengming": CAT_MP,
    "guohuabulaomei": CAT_MP,
}


def _item(name, category, username="", password="", url="", notes="", source="", tags=None,
          fields=None):
    return {
        "name": name,
        "category": category or CATEGORY_DEFAULT,
        "username": username or "",
        "password": password or "",
        "url": url or "",
        "notes": notes or "",
        "source": source or "",
        "tags": tags or [],
        "fields": fields or [],
    }


def parse_ini_env(path):
    """解析 `[section]` + `key=value` 的 .env（本仓库 .env 就是这个格式）。"""
    sections = {}
    current = "default"
    if not os.path.isfile(path):
        return sections
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                current = line[1:-1].strip()
                sections.setdefault(current, {})
                continue
            if "=" in line:
                key, _, value = line.partition("=")
                sections.setdefault(current, {})[key.strip()] = value.strip()
    return sections


# ---------------- 各来源 ----------------

def from_gharonia(db_path=GHARONIA_DB):
    """gharonia 生产 .env 的敏感键 —— **按用途分组**，不按 key 一行一条。

    26 个密钥合并成 7~8 条（微信小程序 / 微信支付 / 京东 / OSS / 短信通知 /
    地图推广 / 数据库缓存 / 站点令牌），每条把键值写进结构化 `fields`（不是一段备注文本），
    网页端可以逐行「显示/复制」，编辑页按字段动态增删。这样列表不再被 26 行同名条目刷屏。
    """
    import sqlite3
    if not os.path.isfile(db_path):
        return []
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "SELECT key, value, category, note FROM env WHERE is_secret = 1 ORDER BY category, key"
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()

    grouped = {}
    order = []
    db_password = ""
    for key, value, category, note in rows:
        if key == "DB_PASSWORD":
            db_password = value
        group_name, group_category = grouping.group_for(key)
        if group_name not in grouped:
            grouped[group_name] = {"category": group_category, "lines": []}
            order.append(group_name)
        grouped[group_name]["lines"].append((key, value, note or ""))

    items = []
    for group_name in order:
        info = grouped[group_name]
        fields, comments = [], []
        for key, value, note in sorted(info["lines"]):
            if not value:
                continue
            fields.append({"name": key, "value": value})
            if note:
                comments.append("%s：%s" % (key, note))
        if not fields:
            continue
        items.append(_item(
            name=group_name,
            category=info["category"],
            notes="\n".join(comments),
            source=GHARONIA_ENV_SOURCE,
            fields=fields,
            tags=["gharonia", ".env"],
        ))

    if db_password:
        items.append(_item(
            name="国华 mysql8 root（gharonia-prod-mysql）",
            category=CAT_DB,
            username="root",
            password=db_password,
            url="127.0.0.1:3366（容器内 3306，只绑回环）",
            notes="mysql:8.4；密码取自 .env 的 DB_PASSWORD（MYSQL_ROOT_PASSWORD 同值）。"
                  "另有 readonly_user@% 只读账号，密码不在 .env 里。",
            source="国华容器 gharonia-prod-mysql",
            tags=["mysql", "gharonia"],
        ))
    return items


def from_aliyun_accounts(db_path=ALIYUN_DB):
    import sqlite3
    if not os.path.isfile(db_path):
        return []
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    items = []
    try:
        for row in conn.execute("SELECT * FROM aliyun_account"):
            fields = []
            if row["access_key_id"]:
                fields.append({"name": "AccessKeyId", "value": row["access_key_id"]})
            if row["access_key_secret"]:
                fields.append({"name": "AccessKeySecret", "value": row["access_key_secret"]})
            notes = []
            if row["main_domains"]:
                notes.append("主域名：%s" % row["main_domains"])
            items.append(_item(
                name="阿里云 / %s" % row["account"],
                category=CAT_CLOUD,
                username=row["account"] or "",
                password=row["password"] or "",
                url="https://ram.console.aliyun.com",
                notes="\n".join(notes),
                source="aliyun.db / aliyun_account",
                tags=["aliyun"],
                fields=fields,
            ))
        for row in conn.execute("SELECT * FROM ctyun_account"):
            fields = []
            if row["access_key_id"]:
                fields.append({"name": "AccessKeyId", "value": row["access_key_id"]})
            if row["access_key_secret"]:
                fields.append({"name": "AccessKeySecret", "value": row["access_key_secret"]})
            notes = []
            if row["username"]:
                notes.append("控制台登录名：%s" % row["username"])
            if row["remark"]:
                notes.append(row["remark"])
            items.append(_item(
                name="天翼云 / %s" % row["account"],
                category=CAT_CLOUD,
                username=row["username"] or row["account"] or "",
                password=row["password"] or "",
                url="https://www.ctyun.cn",
                notes="\n".join(notes),
                source="aliyun.db / ctyun_account",
                tags=["ctyun"],
                fields=fields,
            ))
        for row in conn.execute("SELECT * FROM tencent_account"):
            fields = []
            if row["secret_id"]:
                fields.append({"name": "SecretId", "value": row["secret_id"]})
            if row["secret_key"]:
                fields.append({"name": "SecretKey", "value": row["secret_key"]})
            notes = []
            if row["remark"]:
                notes.append(row["remark"])
            items.append(_item(
                name="腾讯云 / %s" % row["account"],
                category=CAT_CLOUD,
                username=row["console_login"] or row["account"] or "",
                password=row["password"] or "",
                url="https://console.cloud.tencent.com",
                notes="\n".join(notes),
                source="aliyun.db / tencent_account",
                tags=["tencent"],
                fields=fields,
            ))
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return items


def from_repo_env(path=REPO_ENV):
    sections = parse_ini_env(path)
    items = []
    bm = sections.get("bulaomei") or {}
    if bm.get("ssh_pass"):
        items.append(_item(
            name="不老莓 120.79.160.185（宝塔/控制台）",
            category=CAT_SERVER,
            username="root",
            password=bm["ssh_pass"],
            url="https://120.79.160.185:8888",
            notes="⚠️ SSH 已改为仅钥匙（PasswordAuthentication no），此密码只对宝塔面板/阿里云控制台有效，建议轮换。",
            source="repo .env [bulaomei] ssh_pass",
            tags=["bulaomei", "baota"],
        ))
    win = sections.get("tencent_win") or {}
    if win.get("rdp_pass"):
        items.append(_item(
            name="金蝶 Windows 106.55.134.33（RDP）",
            category=CAT_SERVER,
            username=win.get("rdp_user") or "administrator",
            password=win["rdp_pass"],
            url="rdp://106.55.134.33:3389（只在 VPN 内可达）",
            notes="腾讯云 Windows Server / IIS + 金蝶 ERP；3389 仅放行 14.22.81.201/32。",
            source="repo .env [tencent_win]",
            tags=["kingdee", "windows"],
        ))
    for section, values in sections.items():
        if section in ("bulaomei", "tencent_win", "default"):
            continue
        fields = [{"name": key, "value": value} for key, value in values.items() if value]
        if not fields:
            continue
        items.append(_item(
            name=grouping.REPO_ENV_SECTION_LABEL.get(section, "仓库 .env · %s" % section),
            category=ENV_SECTION_CATEGORY.get(section, CATEGORY_DEFAULT),
            fields=fields,
            notes="来自仓库 .env [%s]" % section,
            source="repo .env [%s]" % section,
            tags=[section],
        ))
    return items


def from_tuopu_mysql():
    """拓普 ~/scripts/.env 里的 MySQL 账号（readonly_user）。SSH 不通返回 []。"""
    cmd = ["ssh", "-p", TUOPU_PORT, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
           "-i", os.path.expanduser(TUOPU_KEY), TUOPU_SSH, "cat %s" % TUOPU_ENV]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=25)
    except Exception:
        return []
    values = {}
    for line in out.decode("utf-8", "replace").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    if not values.get("MYSQL_PASS"):
        return []
    return [_item(
        name="拓普 MySQL（readonly_user）",
        category=CAT_DB,
        username=values.get("MYSQL_USER", "readonly_user"),
        password=values["MYSQL_PASS"],
        url="36.111.35.177（宿主机 mysql57，备份脚本用）",
        notes="来源：拓普 ~/scripts/.env（backup_cross.sh 读取）。⚠️ 该文件权限曾是 664，"
              "同组可读，建议 chmod 600。",
        source="拓普 ~/scripts/.env",
        tags=["tuopu", "mysql"],
    )]


GIT_CRED_RE = re.compile(r"https://(?P<user>[^:@/]+):(?P<pass>[^@/]+)@(?P<host>[^/]+)")


def from_git_credentials(path=os.path.expanduser("~/.git-credentials")):
    if not os.path.isfile(path):
        return []
    items = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                match = GIT_CRED_RE.search(line.strip())
                if not match:
                    continue
                items.append(_item(
                    name="Gitea %s（HTTPS 管理员）" % match.group("host"),
                    category=CAT_WEB,
                    username=match.group("user"),
                    password=match.group("pass"),
                    url="https://%s" % match.group("host"),
                    notes="来自 ~/.git-credentials（credential.helper=store）。"
                          "仓库已改 SSH 推拉，该凭据属历史遗留，建议轮换。",
                    source="~/.git-credentials",
                    tags=["gitea"],
                ))
    except OSError:
        return []
    return items


# ---------------- 汇总 ----------------

def collect_all(include_remote=True):
    """按来源顺序收集，返回 (items, 各来源条数统计)。"""
    sources = [
        ("gharonia .env / mysql8", from_gharonia),
        ("云账号（阿里云/天翼/腾讯）", from_aliyun_accounts),
        ("仓库 .env", from_repo_env),
        ("Gitea 管理员", from_git_credentials),
    ]
    if include_remote:
        sources.append(("拓普 MySQL", from_tuopu_mysql))

    items, stats = [], {}
    for label, func in sources:
        try:
            got = func()
        except Exception as exc:  # noqa: BLE001 - 单个来源失败不该中断整体导入
            print("[WARN] 来源 %s 导入失败: %s" % (label, exc))
            got = []
        stats[label] = len(got)
        items.extend(got)
    return items, stats


def import_all(vault, include_remote=True):
    """幂等导入：按「name + source」匹配已存在条目则更新，否则新增。

    同时**清理旧版遗留**：同一来源下、这次没再产出的条目标题（例如早期
    「gharonia / DB_PASSWORD」那种一行一条）会被删掉，避免列表越导越乱。
    """
    items, stats = collect_all(include_remote=include_remote)
    existing = {}
    for item in vault.list_items(include_secret=True):
        existing[(item.get("name"), item.get("source"))] = item

    created = updated = 0
    managed_names = {}
    for item in items:
        key = (item["name"], item["source"])
        if key in existing:
            item = dict(item)
            item["id"] = existing[key]["id"]
            updated += 1
        else:
            created += 1
        vault.upsert(item)
        managed_names.setdefault(item["source"], set()).add(item["name"])

    removed = 0
    for (name, source), item in existing.items():
        if source in managed_names and name not in managed_names[source]:
            vault.delete(item["id"])
            removed += 1

    return {"created": created, "updated": updated, "removed": removed, "stats": stats}
