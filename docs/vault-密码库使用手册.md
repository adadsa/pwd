# 本地加密密码库（vault.db）使用手册

> 位置：`docs/vault-密码库使用手册.md`
> 入口：`python3 -m vault.cli <子命令>`（包 `vault/`）
> 建立时间：2026-12-01

---

## 〇、一句话

密码本来散在 `.env`、`aliyun.db`、服务器 `~/scripts/.env`、文档和你的脑子里——现在收进**一个加密 SQLite + 一个只绑 127.0.0.1 的网页**：输主密码 → 看密码，忘了主密码 → 谁也打不开（包括我）。

---

## 一、安全模型（先看这段，别只看功能）

| 环节 | 做法 | 为什么 |
|---|---|---|
| 主密码 | **从不落盘**，只落 `salt` + `HMAC` 校验值 | 拿到 `vault.db` 没有主密码就是一坨密文 |
| 密钥派生 | `scrypt(password, salt, N=32768, r=8, p=1)` → 32 字节 | 抗 GPU/ASIC 暴力；stdlib 自带，不引新依赖 |
| 逐条加密 | `AES-256-GCM`，随机 12 字节 nonce，**AAD 绑定条目 id** | 密文挪到别的条目上会解密失败；GCM 自带完整性校验 |
| 校验主密码 | `HMAC-SHA256(key, 固定串)` 常量时间比对 | 不用「试着解密一条」也能判断对不对，且不泄露时序 |
| 会话 | 随机 token，**空闲 900s 自动失效**，可手动锁定 | 忘了关浏览器也不会一直裸奔 |
| 防爆破 | 连续 5 次错密码 → 指数退避（30s 起，最长 300s） | 本机脚本狂试会被卡住 |
| 接口 | 列表**不返回密码**，看密码单独请求 `/api/items/<id>/secret` | 少一次把全库密码灌进浏览器内存 |
| 监听 | 默认 **`127.0.0.1:8899`** | 改成 0.0.0.0 = 局域网共享密码库，禁止 |
| 日志 | 只记方法+路径，不记请求体和查询串 | 防止密码进日志/进 `journalctl` |

文件权限：`vault.db` 建库即 `600`；`.gitignore` 已屏蔽 `vault.db`、`vault.db-*`、`vault-export*.json`。

**代价（必须接受）**：主密码忘了 = **全库永久作废**，没有后门、没有恢复码、没有「客服帮你找回」。请把主密码存在你脑子以外的安全地方（纸质/另一台设备的密码管理器）。

---

## 二、快速开始

```bash
cd ~/devops

# 1) 建库（设主密码 + 自动导入现有凭据，一条命令到位）
python3 -m vault.cli init

# 2) 起站点（浏览器打开 http://127.0.0.1:8899）
python3 -m vault.cli serve

# 3) 不想用网页就命令行
python3 -m vault.cli list
python3 -m vault.cli show 国华 mysql8 --field password
```

`serve` 只监听回环；要从别的机器用，**别改 `--host`**，走 SSH 端口转发：

```bash
ssh -L 8899:127.0.0.1:8899 -p 50322 guohua@10.8.0.1   # 然后本机浏览器开 127.0.0.1:8899
```

### 本机自启动（WSL systemd user 单元，2026-12-01 已装）

```bash
# 单元文件：~/.config/systemd/user/vault.service（绑 127.0.0.1:8900）
systemctl --user status vault        # 看状态
systemctl --user restart vault       # 重启
journalctl --user -u vault -f        # 跟日志
systemctl --user disable --now vault # 关掉自启
```

前提是 `loginctl show-user $USER -p Linger` 为 `Linger=yes`（本机已是），这样 WSL 起来就跑，不用登录终端。

**Windows 侧访问**：WSL2 是 NAT，Windows 只能经 localhost 转发（wslrelay）到达 WSL 的 `127.0.0.1`。两条路：

**A. 带端口（零配置）**：`http://localhost:8900`，hosts 写 `127.0.0.1 password` 后就是 `http://password:8900`。

**B. 不带端口（`http://password`）—— 2026-12-01 起推荐 WSL nginx 网关**：

```bash
cd ~/devops
sudo bash scripts/setup_vault_nginx_gateway.sh --move-blm   # 装 nginx + 把 blm-nginx 挪到 127.0.0.1:8080 + 装 vhost
```

之后 hosts（管理员 PowerShell 改）写 `10.126.126.3    password`（easytier 静态 VPN IP，重启不变），浏览器开 `http://password`。
路由：`password` → `127.0.0.1:8900`（vault），其它 Host（blm.com…）→ `127.0.0.1:8080`（blm）。
详见 `docs/vault-本机域名-nginx网关.md`；回滚 `--remove`。

**（备选，Windows 侧转发）**：`scripts/vault_windows_port80.ps1` —— `netsh portproxy` 监听宿主 WiFi IP 的 80 → `127.0.0.1:8900`。缺点是依赖 Windows 侧规则、且主机 IP 换网会变。

**安全边界**：Windows 防火墙默认拦入站 80（本机相关规则实测全是 `Enabled=False`），局域网到不了；**千万别给 80 加放行规则**。端口转发规则是持久的，回滚用 `-Remove`。

> ⚠️ **2026-12-01 事故记录**：该脚本初版用 `Set-Content` 覆盖 hosts，读取异常时把文件截成了 **0 字节**（整份 hosts 丢失）。已从 Windows 卷影副本（`HarddiskVolumeShadowCopy3/4`，11-14 快照）恢复，并重写脚本为「备份 → 临时文件 → 校验长度 → 原子替换」，失败不动原文件。教训：**改 hosts/系统文件一律先备份 + 写临时文件 + 校验再替换**，绝不用会截断的写接口。

---

## 三、命令一览

| 命令 | 作用 |
|---|---|
| `init [--force] [--no-import] [--skip-remote]` | 建库 + 设主密码；默认顺带导入（`--force` 会覆盖老库） |
| `serve [--host 127.0.0.1] [--port 8899] [--idle 900]` | 起本地站点 |
| `list [关键字] [--json]` | 列条目（**不含密码**） |
| `show <id或名称> [--field password]` | 看单条；名称支持唯一子串 |
| `add [--name …]` | 交互新增（密码走 getpass） |
| `rm <id或名称> [--yes]` | 删除 |
| `passwd` | 换主密码 = 换盐 + 换密钥 + **全量重加密**（单事务） |
| `export [--plaintext] [--out F]` | 默认导出**仍加密**的备份；`--plaintext` 才出明文（600 权限 + 自己尽快删） |
| `import [--skip-remote]` | 再跑一次导入（**幂等**：按「名称+来源」更新，不会重复堆条目） |
| `status` | 看库文件大小/条数/权限（**不需要主密码**） |

主密码一律 `getpass` 交互输入，**不接受命令行参数**（避免进 shell 历史/进程列表）。

---

## 三点五、条目分组（2026-12-01）

- 左侧列表按 **分类** 分块（sticky 标题，带条数）。
- gharonia 生产 `.env` 的 26 个密钥**合并成 8 组**：微信小程序 / 微信支付 / 京东 / OSS / 短信·通知·客服 / 地图·推广 / 数据库·缓存 / 站点缓存令牌；组内每一行都是 `KEY=value`，详情页逐行「显示/复制」，不用整段复制。
- 旧库（一行一条）**不用手工迁移**：解锁后首次读列表时，`meta.data_version` 低于 2 会自动合并（`vault/grouping.py`，幂等）。锁定状态下 `/api/status` 仍显示迁移前的条数，属正常。
- 想强制重新导入可跑 `python3 -m vault.cli import`（需要主密码），它同样按分组写库并清理旧标题。

## 四、库结构（两页纸）

```
meta(key, value)      schema_version / kdf / kdf_n / kdf_r / kdf_p /
                      salt(b64) / verifier / created_at / updated_at
item(id, blob, updated_at)
                      blob = nonce(12) || AES-256-GCM(条目 JSON)
```

条目 JSON 字段：`id / name / category / username / password / url / notes / tags / source / created_at`。

直接 `sqlite3 vault.db "select * from item"` 只能看到二进制——**这是设计目标，不是 bug**。

---

## 五、导入来源（`import` / `init` 会自动做）

| 来源 | 内容 | 备注 |
|---|---|---|
| `gharonia.db` 的 `env` 表（`is_secret=1`） | 26 个密钥（DB/Redis/OSS/5 套小程序 AppSecret/微信支付/京东 token/短信/支付/通知） | 依赖 `scripts/gharonia_env_sync.py` 已同步 |
| 同上（`DB_PASSWORD`） | 国华 mysql8 root（`gharonia-prod-mysql`）单列一条 | 端口 `127.0.0.1:3366` |
| `aliyun.db` / `aliyun_account` | 阿里云账号控制台密码 + AK/SK | 每个账号一条 |
| `aliyun.db` / `ctyun_account` | 天翼云控制台账号密码 + AK/SK | |
| `aliyun.db` / `tencent_account` | 腾讯云控制台 + SecretId/Key | 含金蝶那套 |
| 仓库 `.env` `[bulaomei]` | 不老莓 root/宝塔密码 | ⚠️ SSH 已仅钥匙，此密码只对宝塔面板/云控制台有效，**建议轮换** |
| 仓库 `.env` `[tencent_win]` | 金蝶 Windows RDP | 只在 VPN 内可达 |
| 仓库 `.env` 其他段的 `*SECRET/*KEY/*PASS/*TOKEN` | 微信小程序 AppSecret 等 | |
| 拓普 `~/scripts/.env` | MySQL `readonly_user` | SSH 读取，`--skip-remote` 可跳过 |
| `~/.git-credentials` | Gitea HTTPS 管理员 | 历史遗留，建议轮换后删掉该文件 |

导入只打印**条目名与条数**，不打印任何密码。

---

## 六、日常操作

```bash
# 加一条（密码不会进 shell 历史）
python3 -m vault.cli add --name "国华 nginx 后台" --category 服务器 --username admin

# 改主密码（比如担心泄露）
python3 -m vault.cli passwd

# 定期加密备份（搬到别的盘/机器）
python3 -m vault.cli export --out ~/vault-2026-12-01.json

# 应急查密码
python3 -m vault.cli show 拓普 --field password
```

网页端：搜索 → 点条目 → 「显示/复制」；右上「导出」下载加密备份；「改主密码」后自动锁定重进；空闲倒计时在底部，归零自动锁。

---

## 七、已知限制 / 后续可做

1. **没有自动填充/浏览器插件**——这是「本地看密码」不是「替代 Bitwarden 日常用」。
2. **单用户**：一个 `vault.db` 一份主密码；多人共用要各自建库，别共享。
3. **无审计日志**：谁什么时候看过哪条没有记录（本地单人场景够用；要审计得加表）。
4. **备份要自己做**：`export` 出来的加密包直接改后缀回灌即可（同主密码）；`vault.db` 本身也可直接拷。
5. 导入是**快照式**：`.env` 改了之后要再跑 `import`；`gharonia.db` 那条链路仍由 `scripts/gharonia_env_sync.py` 负责。
6. 若将来要上「附件/TOTP/分享」，需要再加表；当前故意不做，保持小而可审计。

---

## 八、出问题怎么办

| 现象 | 原因 / 处理 |
|---|---|
| `主密码错误` | 真错了；连续 5 次会被退避 30s 起 |
| 网页一直「会话已超时」 | 空闲超过 `--idle`；重新输主密码即可 |
| `OSError: [Errno 98] Address already in use` | 端口被占。**新版会自动顺延**（8899→8900…，最多 10 个）并打印 `[WARN]`；也可手动 `--port 8901`。查占用：`ss -lptnp \| grep :8899`（本机 8899 长期被一个 `python3 -m http.server 8899` 占着） |
| 自启服务起不来 | `systemctl --user status vault` 看原因；`ConditionPathExists=vault.db` 不满足时会被跳过（库没建/被移走）；`journalctl --user -u vault -n 50` 看日志 |
| `库不存在` | 还没 `init`，或 `--db` 指错路径 |
| 换机器打不开 | 拷 `vault.db` 过去，用**原主密码**解锁即可（盐和参数都在库里） |
| 忘了主密码 | **无解**。只能靠 `export` 过的旧备份 + 当时的主密码，或者重新录入 |

@author 国华
