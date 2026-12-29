# `http://password` 的 WSL nginx 网关方案

> 位置：`docs/vault-本机域名-nginx网关.md`
> 脚本：`scripts/setup_vault_nginx_gateway.sh` + `scripts/vault_nginx_gateway.conf`
> 建立时间：2026-12-01（替代 Windows 侧 `netsh portproxy`）

---

## 一、为什么要有这层

| 事实 | 后果 |
|---|---|
| vault 只绑 `127.0.0.1:8900`（安全默认，不改） | 浏览器要能用 `http://password` 访问，就需要 80 上有入口 |
| WSL 的 `0.0.0.0:80` 被 Docker Desktop 给 `blm-nginx` 的端口转发占着（compose 写 `"80:80"`） | 80 必须先腾出来 |
| 内核 `ip_unprivileged_port_start=1024` | 绑 80 必须 root |
| `10.126.126.3` 是 easytier 的**静态** VPN IP（`-i 10.126.126.3` 写死在 unit 里） | 适合当 `password` 的固定解析目标（WSL 的 NAT IP 每次重启会变） |

所以：**blm 挪到 `127.0.0.1:8088`，让出 80；系统 nginx 在 80 上按 Host 分流**。

```
浏览器 http://password
   └─ DNS(hosts) → 10.126.126.3:80
        └─ WSL nginx  server_name password
             └─ proxy_pass → 127.0.0.1:8900   (vault)
   └─ 其它 Host（blm.com…）→ default_server → 127.0.0.1:8088 (blm-nginx)
```

---

## 二、执行（一次到位）

```bash
cd ~/devops
# 需要 sudo 密码；--move-blm 会自动改 compose 并重建 blm-nginx
sudo bash scripts/setup_vault_nginx_gateway.sh --move-blm
```

脚本按顺序做：

1. 没装 nginx 就 `apt-get install`（Ubuntu 22.04 → 1.18）；
2. `--move-blm`：把 `~/blm/docker/docker-compose.yml` 的 `"80:80"` 改成 `"127.0.0.1:8088:80"`（**先备份** `.bak-<时间戳>`），`docker compose up -d nginx` 重建，等 80 腾出；
3. 装 `/etc/nginx/conf.d/vault-gateway.conf`（已有同名文件先备份）；
4. 移除 `/etc/nginx/sites-enabled/default`（它会抢 `default_server`）；
5. `nginx -t` 通过才 reload/start；**失败自动撤下新配置，不动已运行的服务**；
6. 自检：`Host: password` → vault、`Host: blm.com` → blm，并打印 Windows 侧下一步。

然后（管理员 PowerShell）：

```powershell
# hosts：password 指向 VPN 静态 IP（删掉原来的 192.168.11.194 那行）
#   C:\Windows\System32\drivers\etc\hosts
10.126.126.3    password

# 旧的 Windows 80 转发不再需要，删掉
netsh interface portproxy delete v4tov4 listenaddress=192.168.11.194 listenport=80
```

浏览器打开 **`http://password`**。

---

## 三、验证

```bash
# WSL 内部
curl -s -H 'Host: password' http://127.0.0.1/api/status      # {"unlocked":false,"total":42,...}
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: blm.com' http://127.0.0.1/   # 500/200 都正常，502 才是网关没连上
systemctl status nginx --no-pager | head -5
```

```powershell
# Windows
Invoke-WebRequest -UseBasicParsing http://password/api/status
```

---

## 四、回滚

```bash
sudo bash scripts/setup_vault_nginx_gateway.sh --remove     # 撤掉 /etc/nginx/conf.d/vault-gateway.conf + reload
```

blm 回 80：

```bash
cd ~/blm/docker
# compose 里把 "127.0.0.1:8088:80" 改回 "80:80"（或从 .bak-<时间戳> 恢复）
docker compose up -d nginx
sudo systemctl disable --now nginx
```

Windows 侧要恢复无端口访问，再跑 `scripts/vault_windows_port80.ps1`。

---

## 五、已知影响 / 注意

1. **blm 看到的客户端 IP 会变成 `127.0.0.1`**（请求现在来自本机 nginx）。要保留真实 IP，在 `~/blm/docker/nginx/default.conf` 的 `server {` 里加两行：
   ```nginx
   set_real_ip_from 127.0.0.1;
   real_ip_header X-Real-IP;
   ```
   然后 `docker restart blm-nginx`。
2. **blm.com 的 hosts 仍是 `192.168.123.245`（WSL NAT IP，重启会变）**。建议一并改成 `10.126.126.3`，与新网关保持一致。
3. **vault 的 CSRF 校验**已按「Origin 主机:端口 == Host 头」判同源（`vault/server.py::_origin_ok`），所以经 nginx 反代后 `POST /api/unlock` 不会被 403；恶意跨源仍会 403（2026-12-01 实测）。
4. nginx 由 systemd 管（`systemctl status nginx`）；WSL 起来自动跑。若哪天卸载 nginx，`http://password` 会 502/拒绝连接——vault 本体仍可用 `http://localhost:8900`。
5. 这条链路**不经过 Windows 防火墙入站**：`10.126.126.3` 是 easytier 虚拟网卡地址，只有装了 easytier 的机器（你的 Windows）能到，局域网设备进不来。


## 五点五、VPN 内其它机器（10.126.126.0/24）

easytier 网段内的设备（如 `10.126.126.4`）能路由到 `10.126.126.3`，但：

- 敲 `http://password` 需要该机 hosts 里有 `10.126.126.3 password`（这个名字只存在于你 PC 的 hosts）；
- 敲 `http://10.126.126.3` 时 Host 头是 IP，**默认命中 nginx 的 `default_server`（blm），看到 500 `System Error`**——别误判成密码库挂了。

所以模板的 vault 段已把 IP 写进 `server_name`：

```nginx
server_name password password.local 10.126.126.3 192.168.11.194;
```

已部署的机器上补这一条（一次就好）：

```bash
sudo sed -i 's/^    server_name password password.local;$/    server_name password password.local 10.126.126.3 192.168.11.194;/' /etc/nginx/conf.d/vault-gateway.conf
sudo nginx -t && sudo systemctl reload nginx
```

验证：`curl -s -o /dev/null -w '%{http_code}' -H 'Host: 10.126.126.3' http://127.0.0.1/api/status` 应为 200。

## 六、局域网其它机器访问（2026-12-01 加）

`10.126.126.3` 是 easytier 虚拟地址，**只有装了 easytier 的机器能到**；局域网设备要走宿主机的 LAN 地址：

```powershell
# 管理员 PowerShell
netsh interface portproxy add v4tov4 listenaddress=192.168.11.194 listenport=80 connectaddress=127.0.0.1 connectport=8900
New-NetFirewallRule -DisplayName "vault http 80 (LAN)" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow -RemoteAddress 192.168.11.0/24 -Profile Any
```

- 直接转发到 **8900**（vault），**不要转到 80**：转 80 时 Host 是 IP，会命中 nginx 的 `default_server`（blm）。
- 局域网设备访问 `http://192.168.11.194`；想用 `http://password` 这个名字，需在**每台设备** hosts 加 `192.168.11.194 password`（或路由器 DNS 加记录）。
- 安全：这一步把登录页暴露给整个内网，主密码是唯一门（服务端 5 次失败指数退避）。`-RemoteAddress` 建议收窄到具体设备；**别写 0.0.0.0/0**。
- 若本机 LAN IP 是 DHCP 分配，地址变了规则失效 → 路由器做 DHCP 保留。

@author 国华
