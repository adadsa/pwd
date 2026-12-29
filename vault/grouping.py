# -*- coding: utf-8 -*-
"""vault.grouping —— gharonia 条目的分组与格式迁移（幂等）。

两代迁移：
    v2  migrate_legacy_items()     把旧版「一行一个」的 `gharonia / KEY` 条目
                                   合并成按用途分组的条目（每组的键值写进 notes）。
    v3  migrate_notes_to_fields()  把分组条目 notes 里的 `KEY=value` 提升成
                                   结构化 `fields`（网页端动态表单读写）。

为什么 v3 要单独做：
    用户反馈「编辑时看不到那些字段」——因为 v2 把键值塞进了备注文本，
    编辑框只有一个大 textarea。改成 `fields: [{name, value}]` 之后，
    详情页逐行显示、编辑页动态增删，前后端都按结构化数据处理。

@author 国华
"""
import re

GHARONIA_ENV_SOURCE = "国华 /data/www/gharonia/.env"
LEGACY_NAME_PREFIX = "gharonia / "
GROUP_NAME_PREFIX = "gharonia · "
OTHER_LABEL = "gharonia · 其他密钥"
LEGACY_NOTE_SEP = "\n（来源键："
KV_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]{2,64})=(.*)$")

# 云账号：AK/SK 从备注提升为自定义字段（v4）
CLOUD_SOURCES = ("aliyun.db / aliyun_account",
                 "aliyun.db / ctyun_account",
                 "aliyun.db / tencent_account")
CLOUD_KV_RE = re.compile(r"^(AccessKeyId|AccessKeySecret|AK|SK|SecretId|SecretKey)\s*[：:]\s*(\S.*)$")
CLOUD_FIELD_NAME_MAP = {"AK": "AccessKeyId", "SK": "AccessKeySecret"}

# 仓库 .env 里的小程序段 → 合并后的条目名（v5）
REPO_ENV_SECTION_LABEL = {
    "guohuashengming": "微信服务号 · 国华生命（.env guohuashengming）",
    "guohuabulaomei": "微信服务号 · 国华不老莓（.env guohuabulaomei）",
}
REPO_ENV_SOURCE_PREFIX = "repo .env ["
REPO_ENV_LEGACY_SEP = " / "

# (条目名, 分类, 键名匹配)
GROUPS = (
    ("gharonia · 微信小程序（5 套 AppID/AppSecret）", "微信小程序",
     lambda k: k.startswith(("GHSM_MINI", "GHSM_MP", "GHYX_", "GJJY_", "GHBLM_"))),
    ("gharonia · 微信支付", "微信支付", lambda k: "WXPAY" in k),
    ("gharonia · 京东（商家开放平台）", "京东", lambda k: k.startswith("JDL_")),
    ("gharonia · 对象存储 OSS", "对象存储", lambda k: k.startswith("OSS_")),
    ("gharonia · 短信 / 通知 / 客服", "短信",
     lambda k: k in ("SMS_CONFIG_SECRET", "NOTIFY_CONFIG_SECRET", "CS_HMAC_SECRET")),
    ("gharonia · 地图 / 推广渠道", "推广渠道", lambda k: k.startswith(("MAP_", "TGJF_"))),
    ("gharonia · 数据库 / 缓存", "数据库", lambda k: k in ("DB_PASSWORD", "REDIS_PASSWORD")),
    ("gharonia · 站点缓存令牌", "站点/仓库", lambda k: "REVALIDATE" in k),
)


def group_for(key):
    """键名 → (条目名, 分类)。导入与迁移共用这一处规则。"""
    for label, category, match in GROUPS:
        if match(key):
            return label, category
    return OTHER_LABEL, "其他"


def is_legacy_item(item):
    return (item.get("source") == GHARONIA_ENV_SOURCE
            and (item.get("name") or "").startswith(LEGACY_NAME_PREFIX))


def _legacy_comment(notes):
    text = notes or ""
    if LEGACY_NOTE_SEP in text:
        return text.split(LEGACY_NOTE_SEP, 1)[0].strip()
    return text.strip()


def migrate_legacy_items(vault):
    """v2：26 条 `gharonia / KEY` → 按用途分组，键值写进 fields。"""
    items = vault.list_items(include_secret=True)
    legacy = [i for i in items if is_legacy_item(i)]
    if not legacy:
        return 0

    buckets, order = {}, []
    for item in legacy:
        key = (item.get("name") or "")[len(LEGACY_NAME_PREFIX):]
        label, category = group_for(key)
        if label not in buckets:
            buckets[label] = {"category": category, "rows": []}
            order.append(label)
        buckets[label]["rows"].append((key, item.get("password") or "", _legacy_comment(item.get("notes"))))

    for item in legacy:
        vault.delete(item["id"])

    for label in order:
        info = buckets[label]
        fields, comments = [], []
        for key, value, comment in sorted(info["rows"]):
            if not value:
                continue
            fields.append({"name": key, "value": value})
            if comment:
                comments.append("%s：%s" % (key, comment))
        if not fields:
            continue
        vault.upsert({
            "name": label,
            "category": info["category"],
            "fields": fields,
            "notes": ("\n".join(comments)).strip(),
            "source": GHARONIA_ENV_SOURCE,
            "tags": ["gharonia", ".env"],
        })
    return len(legacy)


def _is_grouped_item(item):
    return ((item.get("name") or "").startswith(GROUP_NAME_PREFIX)
            or item.get("source") == GHARONIA_ENV_SOURCE)


def migrate_notes_to_fields(vault):
    """v3：把 gharonia 分组条目 notes 里的 `KEY=value` 行提升成 fields。"""
    changed = 0
    for item in vault.list_items(include_secret=True):
        if not _is_grouped_item(item):
            continue
        if item.get("fields"):
            continue
        notes = item.get("notes") or ""
        if "=" not in notes:
            continue
        fields, rest = [], []
        for line in notes.splitlines():
            match = KV_LINE_RE.match(line.strip())
            if match:
                fields.append({"name": match.group(1), "value": match.group(2)})
            else:
                rest.append(line)
        if not fields:
            continue
        vault.upsert({
            "id": item["id"],
            "fields": fields,
            "notes": "\n".join(rest).strip(),
        })
        changed += 1
    return changed


def migrate_cloud_accounts_to_fields(vault):
    """v4：云账号条目备注里的 AK/SK（`AccessKeyId：xxx`）提升成自定义字段。

    早期导入把 AK/SK 写进了备注文本，编辑时看不到结构；现在统一进 fields，
    与 gharonia 分组条目同一套「逐行显示/复制」体验。
    """
    changed = 0
    for item in vault.list_items(include_secret=True):
        if item.get("source") not in CLOUD_SOURCES:
            continue
        if item.get("fields"):
            continue
        notes = item.get("notes") or ""
        fields, rest = [], []
        for line in notes.splitlines():
            match = CLOUD_KV_RE.match(line.strip())
            if match:
                name = CLOUD_FIELD_NAME_MAP.get(match.group(1), match.group(1))
                fields.append({"name": name, "value": match.group(2).strip()})
            else:
                rest.append(line)
        if not fields:
            continue
        vault.upsert({
            "id": item["id"],
            "fields": fields,
            "notes": "\n".join(rest).strip(),
        })
        changed += 1
    return changed


def migrate_repo_env_groups(vault):
    """v5：仓库 .env 各段的一行一条条目（`section / KEY`）合并成一段一条 + fields。

    例如 `guohuashengming / GHSM_MP_APP_SECRET` → 一条
    「微信服务号 · 国华生命（.env guohuashengming）」，键值进 fields。
    """
    items = vault.list_items(include_secret=True)
    buckets, order = {}, []
    for item in items:
        source = item.get("source") or ""
        name = item.get("name") or ""
        if not source.startswith(REPO_ENV_SOURCE_PREFIX):
            continue
        if REPO_ENV_LEGACY_SEP not in name:
            continue                      # 已经是合并后的条目（或手工条目）
        section = source[len(REPO_ENV_SOURCE_PREFIX):].rstrip("]")
        key = name.split(REPO_ENV_LEGACY_SEP, 1)[1]
        if section not in buckets:
            buckets[section] = {"category": item.get("category") or "未分类",
                                "ids": [], "fields": []}
            order.append(section)
        buckets[section]["ids"].append(item["id"])
        value = item.get("password") or ""
        if value:
            buckets[section]["fields"].append({"name": key, "value": value})

    if not order:
        return 0

    removed = 0
    for section in order:
        info = buckets[section]
        for item_id in info["ids"]:
            vault.delete(item_id)
            removed += 1
        if not info["fields"]:
            continue
        vault.upsert({
            "name": REPO_ENV_SECTION_LABEL.get(section, "仓库 .env · %s" % section),
            "category": info["category"],
            "fields": info["fields"],
            "notes": "来自仓库 .env [%s]" % section,
            "source": "%s%s]" % (REPO_ENV_SOURCE_PREFIX, section),
            "tags": [section],
        })
    return removed
