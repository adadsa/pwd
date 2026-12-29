# password — 本地加密密码库（vault）

类 Bitwarden 的最小实现：一个加密 SQLite（`vault.db`）+ 一个只绑 `127.0.0.1` 的网页。

- 代码包：`vault/`（纯 Python 3，无第三方依赖）
- 手册：`docs/vault-密码库使用手册.md`
- 网关：`docs/vault-本机域名-nginx网关.md`、`scripts/setup_vault_nginx_gateway.sh`

## 快速开始

```bash
cd ~/devops/password
python3 -m vault.cli init          # 建库 + 设主密码 + 导入现有凭据
python3 -m vault.cli serve --port 8900
```

自启动：`~/.config/systemd/user/vault.service`（`WorkingDirectory=/home/adadsa/devops/password`，绑 `127.0.0.1:8900`）。

## 安全模型

- 主密码不落盘，只用 `scrypt(N=32768, r=8, p=1)` 派生 + `HMAC` 校验；忘了主密码 = 全库永久作废
- 条目用 `AES-256-GCM` 逐条加密，AAD 绑定条目 id
- 导出 Excel 有独立「导出密码」（至少 6 位，不能与主密码相同）
- 只监听回环，禁止 `--host 0.0.0.0`
- `vault.db`、导出物、`.env` 已在 `.gitignore` 中屏蔽，绝不入库

## 外部凭据来源

`vault/importers.py` 导入时需要读取 devops 仓库根（默认 `password/` 的上级目录）的
`gharonia.db`、`aliyun.db`、`.env`，可用环境变量 `VAULT_DEVOPS_ROOT` 覆盖。
