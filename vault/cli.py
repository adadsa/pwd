# -*- coding: utf-8 -*-
"""vault.cli —— 本地加密密码库的命令行入口。

常用:
    python3 -m vault.cli init            # 建库 + 设主密码 + 导入现有凭据（推荐一次到位）
    python3 -m vault.cli serve           # 起本地站点 → http://127.0.0.1:8899
    python3 -m vault.cli list            # 列表（不显示密码）
    python3 -m vault.cli show 拓普        # 看某条（密码默认掩码，--field password 才显示）
    python3 -m vault.cli add             # 交互新增
    python3 -m vault.cli rm 条目名       # 删除
    python3 -m vault.cli passwd          # 换主密码（全量重加密）
    python3 -m vault.cli export --out backup.json   # 加密备份
    python3 -m vault.cli import          # 再跑一次导入（幂等，不会重复）

主密码一律 `getpass` 交互输入，不接受命令行参数（避免进 shell 历史）。

@author 国华
"""
import argparse
import errno
import datetime
import getpass
import json
import os
import sys

from .server import DEFAULT_IDLE_SECONDS, DEFAULT_PORT, make_server
from .store import DEFAULT_DB, EXPORT_MIN_LEN, Vault, VaultError, VaultExists, VaultNotFound

MAX_PORT_TRIES = 10   # 端口被占时最多往后顺延几个
MASTER_MIN_LEN = 8    # 主密码最小长度（导出密码口径见 store.EXPORT_MIN_LEN）


def _prompt_master(confirm=False, prompt="主密码: ", min_len=MASTER_MIN_LEN, label="主密码"):
    """交互读密码；confirm=True 时要求二次确认并按 min_len/label 校验长度。"""
    password = getpass.getpass(prompt)
    if not password:
        raise VaultError("%s不能为空" % label)
    if confirm:
        again = getpass.getpass("再输一次: ")
        if password != again:
            raise VaultError("两次输入不一致")
        if len(password) < min_len:
            raise VaultError("%s至少 %d 位" % (label, min_len))
    return password


def _open_unlocked(args, prompt="主密码: "):
    vault = Vault(args.db)
    if not vault.exists():
        raise VaultNotFound("库不存在: %s（先跑 python3 -m vault.cli init）" % args.db)
    vault.unlock(_prompt_master(prompt=prompt))
    return vault


def _resolve(vault, key):
    """按 id 或名称匹配；名称支持唯一子串。"""
    items = vault.list_items(include_secret=True)
    for item in items:
        if item["id"] == key:
            return item
    exact = [i for i in items if (i.get("name") or "") == key]
    if len(exact) == 1:
        return exact[0]
    fuzzy = [i for i in items if key.lower() in (i.get("name") or "").lower()]
    if len(fuzzy) == 1:
        return fuzzy[0]
    if not fuzzy:
        raise VaultNotFound("没找到条目: %s" % key)
    names = ", ".join(i.get("name") or "" for i in fuzzy[:8])
    raise VaultNotFound("匹配到多条，请写全名: %s" % names)


# ---------------- 子命令 ----------------

def cmd_init(args):
    vault = Vault(args.db)
    if vault.exists() and not args.force:
        print("[ERROR] 已存在 %s（重建加 --force，会覆盖原库）" % args.db)
        return 1
    print("初始化 %s" % args.db)
    print("⚠️  主密码不可恢复：忘了 = 全库永久打不开，请自己记牢/存好。")
    master = _prompt_master(confirm=True, prompt="设置主密码（至少 %d 位）: " % MASTER_MIN_LEN)
    vault.create(master, overwrite=args.force)
    print("✅ 建库完成：%s（600），当前 0 条" % args.db)

    if not args.no_import:
        from . import importers
        print("开始导入现有凭据…")
        result = importers.import_all(vault, include_remote=not args.skip_remote)
        for label, count in result["stats"].items():
            print("  %-28s %d 条" % (label, count))
        print("✅ 导入完成：新增 %d / 更新 %d，共 %d 条"
              % (result["created"], result["updated"], vault.count()))
    vault.lock()
    print("下一步：python3 -m vault.cli serve   → http://127.0.0.1:%d" % DEFAULT_PORT)
    return 0


def _bind_with_fallback(vault, host, port, idle):
    """端口被占就往后顺延（最多试 MAX_PORT_TRIES 个），返回 (port, httpd)。"""
    for candidate in range(port, port + MAX_PORT_TRIES):
        try:
            httpd, _app = make_server(vault, host=host, port=candidate, idle_seconds=idle)
            return candidate, httpd
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise VaultError("端口 %d 绑定失败: %s" % (candidate, exc.strerror or exc))
            print("[WARN] 端口 %d 已被占用（用 `ss -lptnp | grep :%d` 看是谁），换下一个…"
                  % (candidate, candidate), flush=True)
    raise VaultError("从 %d 起连续 %d 个端口都被占用，换一个 --port 吧"
                     % (port, MAX_PORT_TRIES))


def cmd_serve(args):
    vault = Vault(args.db)
    if not vault.exists():
        print("[ERROR] 库不存在: %s（先跑 init）" % args.db)
        return 1
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("⚠️  监听 %s 会让局域网访问到密码库，确认你真的要这么做。" % args.host)
    port, httpd = _bind_with_fallback(vault, args.host, args.port, args.idle)
    print("密码库已启动: http://%s:%d  （Ctrl-C 停止，库文件 %s）"
          % (args.host, port, args.db), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
    finally:
        httpd.server_close()
    return 0


def cmd_list(args):
    vault = _open_unlocked(args)
    try:
        items = vault.list_items(query=args.query or "")
        if args.json:
            print(json.dumps([{k: v for k, v in i.items() if k != "password"} for i in items],
                             ensure_ascii=False, indent=2))
            return 0
        if not items:
            print("（空）")
            return 0
        print("%-40s %-12s %s" % ("名称", "分类", "账号"))
        for item in items:
            print("%-40s %-12s %s" % ((item.get("name") or "")[:40],
                                      (item.get("category") or "")[:12],
                                      item.get("username") or ""))
        print("\n共 %d 条" % len(items))
    finally:
        vault.lock()
    return 0


def cmd_show(args):
    vault = _open_unlocked(args)
    try:
        item = _resolve(vault, args.key)
        if args.field:
            print(item.get(args.field) or "")
            return 0
        print("名称: %s" % item.get("name"))
        print("分类: %s" % (item.get("category") or ""))
        print("账号: %s" % (item.get("username") or ""))
        print("密码: %s" % ("***" if item.get("password") else ""))
        print("地址: %s" % (item.get("url") or ""))
        print("来源: %s" % (item.get("source") or ""))
        if item.get("notes"):
            print("备注: %s" % item["notes"].replace("\n", "\n      "))
        print("\n（要显示密码：--field password）")
    finally:
        vault.lock()
    return 0


def cmd_add(args):
    vault = _open_unlocked(args)
    try:
        data = {
            "name": args.name or input("名称: ").strip(),
            "category": args.category or input("分类（回车=未分类）: ").strip() or "未分类",
            "username": args.username or input("账号: ").strip(),
            "url": args.url or input("地址（回车=空）: ").strip(),
            "notes": args.notes or input("备注（回车=空）: ").strip(),
            "source": "手工新增",
        }
        data["password"] = getpass.getpass("密码（回车=空）: ")
        item_id = vault.upsert(data)
        print("✅ 已保存: %s（id=%s）" % (data["name"], item_id))
    finally:
        vault.lock()
    return 0


def cmd_cp(args):
    """复制条目：内容整套带走，名字加后缀（重名自动 _copy2/_copy3…）。"""
    vault = _open_unlocked(args)
    try:
        item = _resolve(vault, args.key)
        base = item.get("name") or "条目"
        suffix = args.suffix or "_copy"
        existing = set(i.get("name") for i in vault.list_items())
        name = base + suffix
        n = 2
        while name in existing:
            name = base + suffix + str(n)
            n += 1
        new_id = vault.upsert({
            "name": name,
            "category": item.get("category") or "",
            "username": item.get("username") or "",
            "password": item.get("password") or "",
            "url": item.get("url") or "",
            "notes": item.get("notes") or "",
            "fields": item.get("fields") or [],
            "source": item.get("source") or "",
            "tags": item.get("tags") or [],
        })
        print("✅ 已复制: %s（id=%s）" % (name, new_id))
    finally:
        vault.lock()
    return 0


def cmd_attach(args):
    """把本地文件加密挂到条目上（p12 证书、二维码图片等）。"""
    vault = _open_unlocked(args)
    try:
        item = _resolve(vault, args.key)
        with open(args.file, "rb") as fh:
            data = fh.read()
        name = args.name or os.path.basename(args.file)
        att_id = vault.add_attachment(item["id"], name, data)
        print("✅ 已附加：%s（%d 字节，id=%s）→ %s" % (name, len(data), att_id, item.get("name")))
    finally:
        vault.lock()
    return 0


def cmd_attachments(args):
    vault = _open_unlocked(args)
    try:
        item = _resolve(vault, args.key)
        rows = vault.list_attachments(item["id"])
        if not rows:
            print("（无附件）")
            return 0
        print("%-34s %10s  %-19s  %s" % ("名称", "大小", "时间", "id"))
        for row in rows:
            print("%-34s %10d  %-19s  %s" % (row["name"][:34], row["size"], row["created_at"], row["id"]))
    finally:
        vault.lock()
    return 0


def cmd_download(args):
    vault = _open_unlocked(args)
    try:
        item = _resolve(vault, args.key)
        rows = vault.list_attachments(item["id"])
        target = None
        for row in rows:
            if row["id"] == args.attachment or row["name"] == args.attachment:
                target = row
                break
        if target is None:
            by_prefix = [r for r in rows if r["name"].startswith(args.attachment)]
            if len(by_prefix) == 1:
                target = by_prefix[0]
        if target is None:
            raise VaultNotFound("附件不存在: %s" % args.attachment)
        name, data = vault.get_attachment(item["id"], target["id"])
        out = args.out or name
        with open(out, "wb") as fh:
            fh.write(data)
        os.chmod(out, 0o600)
        print("✅ 已导出：%s（%d 字节，600）" % (out, len(data)))
    finally:
        vault.lock()
    return 0


def cmd_detach(args):
    vault = _open_unlocked(args)
    try:
        item = _resolve(vault, args.key)
        rows = vault.list_attachments(item["id"])
        target = None
        for row in rows:
            if row["id"] == args.attachment or row["name"] == args.attachment:
                target = row
                break
        if target is None:
            raise VaultNotFound("附件不存在: %s" % args.attachment)
        if not args.yes and input("确认删除附件「%s」？(y/N) " % target["name"]).lower() != "y":
            print("已取消")
            return 0
        vault.delete_attachment(item["id"], target["id"])
        print("✅ 已删除附件：%s" % target["name"])
    finally:
        vault.lock()
    return 0


def cmd_rm(args):
    vault = _open_unlocked(args)
    try:
        item = _resolve(vault, args.key)
        if not args.yes:
            if input("确认删除「%s」？(y/N) " % item.get("name")).lower() != "y":
                print("已取消")
                return 0
        vault.delete(item["id"])
        print("✅ 已删除: %s" % item.get("name"))
    finally:
        vault.lock()
    return 0


def cmd_passwd(args):
    vault = _open_unlocked(args, prompt="当前主密码: ")
    try:
        new_master = _prompt_master(confirm=True, prompt="新主密码（至少 %d 位）: " % MASTER_MIN_LEN)
        count = vault.change_master(new_master)
        print("✅ 已重加密 %d 条，后续请用新主密码解锁" % count)
    finally:
        vault.lock()
    return 0


def cmd_export_passwd(args):
    """设置/更换「导出密码」（独立于主密码，导出 Excel 时每次都要输）。"""
    vault = _open_unlocked(args)
    try:
        master = _prompt_master(prompt="当前主密码: ")
        if not vault.verify_master(master):
            raise VaultError("主密码错误")
        while True:
            new = _prompt_master(confirm=True,
                                 prompt="新的导出密码（至少 %d 位）: " % EXPORT_MIN_LEN,
                                 min_len=EXPORT_MIN_LEN, label="导出密码")
            if new == master:
                print("[ERROR] 导出密码不能与登录（主）密码相同，请重设")
                continue
            vault.set_export_password(new, master)
            print("✅ 导出密码已设置（与主密码不同，且改主密码不影响它）")
            return 0
    finally:
        vault.lock()


def cmd_export_excel(args):
    """导出 Excel；每次都要输入「导出密码」。"""
    from . import xlsx
    vault = _open_unlocked(args)
    try:
        if not vault.has_export_password():
            raise VaultError("还没有设置导出密码：先跑 python3 -m vault.cli export-passwd")
        for attempt in range(3):
            pwd = getpass.getpass("导出密码: ")
            if vault.verify_export_password(pwd):
                break
            print("[ERROR] 导出密码错误（%d/3）" % (attempt + 1))
        else:
            return 1
        data = xlsx.build_xlsx(vault.export_rows(), sheet_name="密码库",
                               widths=[26, 12, 20, 26, 26, 28, 40, 60, 30])
        out = args.out or ("vault-export-%s.xlsx" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
        with open(out, "wb") as fh:
            fh.write(data)
        os.chmod(out, 0o600)
        print("✅ 已导出：%s（%d 字节，600；含明文密码，用完请删除或加密保存）" % (out, len(data)))
    finally:
        vault.lock()
    return 0


def cmd_export(args):
    vault = _open_unlocked(args)
    try:
        data = vault.export(include_plaintext=args.plaintext)
        out = args.out or ("vault-export%s.json" % ("-plain" if args.plaintext else ""))
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        os.chmod(out, 0o600)
        if args.plaintext:
            print("⚠️  明文导出：%s（600）。含全部密码，用完立刻删除或收进加密盘。" % out)
        else:
            print("✅ 加密备份：%s（600）。主密码不变即可回灌。" % out)
    finally:
        vault.lock()
    return 0


def cmd_import(args):
    from . import importers
    vault = _open_unlocked(args)
    try:
        result = importers.import_all(vault, include_remote=not args.skip_remote)
        for label, count in result["stats"].items():
            print("  %-28s %d 条" % (label, count))
        print("✅ 新增 %d / 更新 %d，共 %d 条"
              % (result["created"], result["updated"], vault.count()))
    finally:
        vault.lock()
    return 0


def cmd_status(args):
    vault = Vault(args.db)
    if not vault.exists():
        print("未建库：%s" % args.db)
        return 1
    print("库文件: %s" % args.db)
    print("大小:   %d 字节" % os.path.getsize(args.db))
    print("条目:   %d 条（未解锁，仅统计）" % vault.count())
    print("权限:   %o" % (os.stat(args.db).st_mode & 0o777))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python3 -m vault.cli", description="本地加密密码库（scrypt + AES-256-GCM）")
    parser.add_argument("--db", default=DEFAULT_DB, help="库文件（默认仓库根 vault.db）")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("init", help="建库 + 设主密码（默认顺带导入现有凭据）")
    p.add_argument("--force", action="store_true", help="覆盖已存在的库")
    p.add_argument("--no-import", action="store_true", help="只建空库，不导入")
    p.add_argument("--skip-remote", action="store_true", help="不连拓普读 MySQL 账号")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("serve", help="起本地站点")
    p.add_argument("--host", default="127.0.0.1", help="监听地址（默认仅本机）")
    p.add_argument("--port", type=int, default=DEFAULT_PORT, help="端口（默认 %d）" % DEFAULT_PORT)
    p.add_argument("--idle", type=int, default=DEFAULT_IDLE_SECONDS,
                   help="空闲自动锁定秒数（默认 %d）" % DEFAULT_IDLE_SECONDS)
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("list", help="列出条目（不含密码）")
    p.add_argument("query", nargs="?", default="", help="按关键字过滤")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("show", help="查看单条")
    p.add_argument("key", help="条目 id / 名称（支持唯一子串）")
    p.add_argument("--field", help="只输出某字段（如 password）")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("add", help="新增条目")
    p.add_argument("--name")
    p.add_argument("--category")
    p.add_argument("--username")
    p.add_argument("--url")
    p.add_argument("--notes")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("cp", help="复制条目（名字加 _copy）")
    p.add_argument("key", help="条目 id / 名称（支持唯一子串）")
    p.add_argument("--suffix", default="_copy", help="名字后缀（默认 _copy）")
    p.set_defaults(func=cmd_cp)

    p = sub.add_parser("attach", help="给条目挂附件（加密存储）")
    p.add_argument("key", help="条目 id / 名称")
    p.add_argument("file", help="本地文件路径")
    p.add_argument("--name", help="附件显示名（默认取文件名）")
    p.set_defaults(func=cmd_attach)

    p = sub.add_parser("attachments", help="列出条目的附件")
    p.add_argument("key")
    p.set_defaults(func=cmd_attachments)

    p = sub.add_parser("download", help="导出条目附件")
    p.add_argument("key")
    p.add_argument("attachment", help="附件 id / 名称（支持唯一前缀）")
    p.add_argument("--out", help="输出文件名")
    p.set_defaults(func=cmd_download)

    p = sub.add_parser("detach", help="删除条目附件")
    p.add_argument("key")
    p.add_argument("attachment")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(func=cmd_detach)

    p = sub.add_parser("rm", help="删除条目")
    p.add_argument("key")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(func=cmd_rm)

    p = sub.add_parser("passwd", help="更换主密码（全量重加密）")
    p.set_defaults(func=cmd_passwd)

    p = sub.add_parser("export-passwd", help="设置/更换导出密码（独立于主密码）")
    p.set_defaults(func=cmd_export_passwd)

    p = sub.add_parser("export-excel", help="导出 Excel（每次需输入导出密码）")
    p.add_argument("--out", help="输出文件名")
    p.set_defaults(func=cmd_export_excel)

    p = sub.add_parser("export", help="导出备份")
    p.add_argument("--plaintext", action="store_true", help="导出明文（危险）")
    p.add_argument("--out", help="输出文件名")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("import", help="再次导入现有凭据（幂等）")
    p.add_argument("--skip-remote", action="store_true")
    p.set_defaults(func=cmd_import)

    p = sub.add_parser("status", help="看库文件状态（不需要主密码）")
    p.set_defaults(func=cmd_status)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except (VaultError, VaultExists, VaultNotFound) as exc:
        print("[ERROR] %s" % exc)
        return 1
    except KeyboardInterrupt:
        print("\n已中断")
        return 130


if __name__ == "__main__":
    sys.exit(main())
