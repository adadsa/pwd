#!/usr/bin/env bash
# ==============================================================================
# setup_vault_nginx_gateway.sh — 在 WSL(Ubuntu) 里装一层 nginx，让 http://password
# 和 blm 本地站共用 80 端口（按 Host 分流），替代 Windows 侧 netsh portproxy。
#
# 背景（为什么必须这么做）：
#   * vault 只绑 127.0.0.1:8900（安全默认，不改）；
#   * 浏览器要能用 http://password（无端口）访问，就得有 80 端口上的入口；
#   * WSL 的 0.0.0.0:80 被 Docker Desktop 给 blm-nginx 容器做的端口转发占着
#     （blm compose 原写 "80:80"），所以 80 必须先腾出来；
#   * 绑定 <1024 端口需要 root（内核 ip_unprivileged_port_start=1024）。
#
# 做的事（顺序很重要）：
#   1. 没装 nginx 就 apt 装（Ubuntu 22.04 → nginx 1.18）；
#   2. [--move-blm] 把 blm-nginx 从 "80:80" 改到 "127.0.0.1:<空闲端口>:80"
#      （默认从 8088 起找，因为 8080 常被 gharonia-node 占），重建容器；
#      已经在私有端口上的不重复动；
#   3. 装 conf：/etc/nginx/conf.d/vault-gateway.conf
#      （password → 127.0.0.1:8900；其余 Host → 127.0.0.1:<blm端口>）；
#   4. 停用 Ubuntu 自带的 sites-enabled/default（它会抢 default_server）；
#   5. nginx -t 通过才 reload/start；失败自动撤下新配置，不动已运行的服务；
#   6. 自检两个 Host，并打印 Windows 侧下一步。
#
# 用法：
#   sudo bash scripts/setup_vault_nginx_gateway.sh --move-blm     # 推荐：一次到位
#   sudo bash scripts/setup_vault_nginx_gateway.sh                # 只装 nginx（blm 已让出 80）
#   sudo bash scripts/setup_vault_nginx_gateway.sh --remove       # 回滚本脚本装的配置
#
# 退出码：0 成功；1 前置条件不满足/安装失败（失败不会动已运行的服务）。
#
# 2026-12-01 首跑教训：blm 挪到 8080 时撞上 gharonia-node，compose 返回非零，
# `set -e` 让脚本在装 conf 之前就退出，nginx 起不来且 conf.d 是空的。现在改成
# 自动挑空闲端口，并且 compose 失败会明确报错而不是静默中断。
#
# @author 国华
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF_SRC="${SCRIPT_DIR}/vault_nginx_gateway.conf"
CONF_DST="/etc/nginx/conf.d/vault-gateway.conf"
DEFAULT_SITE="/etc/nginx/sites-enabled/default"
CONF_TEMPLATE_PORT=8088       # 模板里写死的端口，装 conf 时按实际端口替换

VAULT_PORT=8900
BLM_PORT_BASE=8088            # 8080 常被 gharonia-node 占，从 8088 起找
BLM_PORT="$BLM_PORT_BASE"
BLM_DIR="/home/adadsa/blm/docker"
BLM_COMPOSE="${BLM_DIR}/docker-compose.yml"
BLM_USER="adadsa"

MOVE_BLM=0
REMOVE=0
for arg in "$@"; do
  case "$arg" in
    --move-blm) MOVE_BLM=1 ;;
    --remove)   REMOVE=1 ;;
    -h|--help)  sed -n '2,40p' "$0"; exit 0 ;;
    *) echo "[ERROR] 未知参数: $arg"; exit 1 ;;
  esac
done

log()  { echo "[vault-gateway] $*"; }
die()  { echo "[ERROR] $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

[ "$(id -u)" -eq 0 ] || die "需要 root：sudo bash $0"

port80_owner() {
  # 只认「本地地址:端口」这一列且端口恰好是 80；不能用 grep '\*:80'，
  # 那会把 *:8080（gharonia-node）一起匹配进来（2026-12-01 踩过）。
  ss -lntH 2>/dev/null | awk '$4 ~ /:80$/ { print; exit }'
}
port_in_use()  { ss -lnt 2>/dev/null | grep -q ":$1 "; }

# compose 里当前给 blm-nginx 的宿主端口（只认 127.0.0.1:PORT:80 形式）
current_blm_port() {
  sed -n 's/^      - "127\.0\.0\.1:\([0-9][0-9]*\):80"$/\1/p' "$BLM_COMPOSE" 2>/dev/null | head -1
}

pick_free_port() {
  for p in $(seq "$BLM_PORT_BASE" 8099); do
    port_in_use "$p" || { echo "$p"; return 0; }
  done
  return 1
}

blm_published_on() {
  docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null \
    | grep -q "^blm-nginx .*127\.0\.0\.1:$1->80/tcp"
}

wait_port80_free() {
  for _ in $(seq 1 20); do
    [ -z "$(port80_owner)" ] && return 0
    sleep 1
  done
  return 1
}

# ---------- 回滚 ----------
if [ "$REMOVE" -eq 1 ]; then
  log "移走 $CONF_DST"
  rm -f "$CONF_DST"
  if have nginx && nginx -t >/dev/null 2>&1; then
    systemctl reload nginx 2>/dev/null || true
    log "nginx 已 reload（80 不再分流 password）"
  fi
  log "注意：没动 blm 的 compose；要恢复 blm 回 80，把 docker-compose.yml 里的"
  log "      \"127.0.0.1:<port>:80\" 改回 \"80:80\" 再 docker compose up -d nginx"
  exit 0
fi

# ---------- 1. nginx ----------
if ! have nginx; then
  log "未安装 nginx，执行 apt-get install"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq nginx >/dev/null
fi
log "nginx: $(nginx -v 2>&1 | head -1)"

# ---------- 2. 让 blm 让出 80 ----------
NEED_RECREATE=0
if [ "$MOVE_BLM" -eq 1 ]; then
  [ -f "$BLM_COMPOSE" ] || die "找不到 $BLM_COMPOSE"
  CUR="$(current_blm_port)"
  if [ -z "$CUR" ]; then
    NEW="$(pick_free_port)" || die "${BLM_PORT_BASE}~8099 都被占用，请手工腾一个端口"
    BLM_PORT="$NEW"
    backup="${BLM_COMPOSE}.bak-$(date +%Y%m%d-%H%M%S)"
    cp -a "$BLM_COMPOSE" "$backup"
    sed -i 's|^      - "80:80"$|      - "127.0.0.1:'"${BLM_PORT}"':80"|' "$BLM_COMPOSE"
    if grep -q "\"127.0.0.1:${BLM_PORT}:80\"" "$BLM_COMPOSE"; then
      log "compose 已改（备份 $(basename "$backup")）：80:80 → 127.0.0.1:${BLM_PORT}:80"
    else
      cp -a "$backup" "$BLM_COMPOSE"
      die "compose 的端口行不是预期的 \"80:80\"，已还原，请人工确认 ports 段"
    fi
    NEED_RECREATE=1
  else
    BLM_PORT="$CUR"
    if ! blm_published_on "$CUR"; then
      log "compose 已指向 127.0.0.1:${CUR}:80，但容器没起在该端口，重建"
      NEED_RECREATE=1
    else
      log "blm 已在本机端口 ${CUR}，无需改动"
    fi
  fi

  if [ "$NEED_RECREATE" -eq 1 ]; then
    log "重建 blm-nginx 容器（127.0.0.1:${BLM_PORT}:80）"
    if ! ( cd "$BLM_DIR" && sudo -u "$BLM_USER" -H docker compose up -d nginx ); then
      die "docker compose up -d nginx 失败（可能是端口冲突，看 docker logs blm-nginx）"
    fi
    sleep 2
  fi
else
  CUR="$(current_blm_port)"
  [ -n "$CUR" ] && BLM_PORT="$CUR"
fi

if [ -n "$(port80_owner)" ]; then
  # 重跑本脚本时 80 往往已经被“我们自己的 nginx”占着，这属于正常情况
  if systemctl is-active --quiet nginx; then
    log "80 由 nginx 自身监听（重载配置即可）"
  else
    die "80 被其它进程占用：$(port80_owner)。加 --move-blm，或先手工腾出 80。"
  fi
fi
log "80 空闲，blm 端口 = ${BLM_PORT}"

# ---------- 3. 装 conf（按实际 blm 端口替换模板） ----------
[ -f "$CONF_SRC" ] || die "缺少模板 $CONF_SRC"
mkdir -p /etc/nginx/conf.d
TMP_CONF="$(mktemp /tmp/vault-gateway.XXXXXX.conf)"
sed "s|127\.0\.0\.1:${CONF_TEMPLATE_PORT}|127.0.0.1:${BLM_PORT}|g" "$CONF_SRC" > "$TMP_CONF"
if [ -f "$CONF_DST" ]; then
  cp -a "$CONF_DST" "${CONF_DST}.bak-$(date +%Y%m%d-%H%M%S)"
fi
install -m 644 "$TMP_CONF" "$CONF_DST"
rm -f "$TMP_CONF"
log "配置已装到 $CONF_DST（blm 上游 127.0.0.1:${BLM_PORT}）"

# ---------- 4. 停用默认站 ----------
if [ -e "$DEFAULT_SITE" ] || [ -L "$DEFAULT_SITE" ]; then
  rm -f "$DEFAULT_SITE"
  log "已移除 $DEFAULT_SITE（否则它抢 default_server）"
fi

# ---------- 5. 语法校验 + 启动 ----------
if ! nginx -t 2>/tmp/vault-nginx-test.$$; then
  cat /tmp/vault-nginx-test.$$ >&2 || true
  rm -f /tmp/vault-nginx-test.$$ "$CONF_DST"
  die "nginx -t 失败，已撤下新配置（原服务未受影响）"
fi
rm -f /tmp/vault-nginx-test.$$

systemctl enable nginx >/dev/null 2>&1 || true
if systemctl is-active --quiet nginx; then
  systemctl reload nginx
  log "nginx 已 reload"
else
  systemctl start nginx
  log "nginx 已启动"
fi

# ---------- 6. 自检 ----------
sleep 1
log "自检 vault（Host: password）"
if curl -fsS --max-time 5 -H 'Host: password' "http://127.0.0.1/api/status" >/dev/null 2>&1; then
  log "  OK  http://password → 127.0.0.1:${VAULT_PORT}"
else
  log "  [WARN] 失败，检查 systemctl --user status vault（端口 ${VAULT_PORT}）与 /var/log/nginx/vault.error.log"
fi

log "自检 blm（Host: blm.com）"
blm_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: blm.com' "http://127.0.0.1/" || true)
log "  blm.com → HTTP ${blm_code}（500 是 blm 应用自身问题，502 才是网关没连上 ${BLM_PORT}）"

cat <<TIP

下一步（Windows 侧，管理员 PowerShell）：
  1) hosts：password 指向 VPN 静态 IP（删掉 192.168.11.194 那行）
        10.126.126.3    password
  2) 旧的 Windows 80 端口转发不再需要：
        netsh interface portproxy delete v4tov4 listenaddress=192.168.11.194 listenport=80
  3) 浏览器打开 http://password

回滚：sudo bash scripts/setup_vault_nginx_gateway.sh --remove
     并把 blm compose 的 "127.0.0.1:${BLM_PORT}:80" 改回 "80:80" + docker compose up -d nginx
TIP
