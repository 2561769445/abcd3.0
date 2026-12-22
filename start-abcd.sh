#!/bin/bash
# ============================================================
# ABCD 分布式扫描平台 — 一键启动(数据库→分流→主控→本机节点)
# 用法: bash /root/start-abcd.sh     (对应停止: bash /root/stop-abcd.sh)
# ============================================================
GREEN='\033[0;32m'; RED='\033[0;31m'; CYAN='\033[0;36m'; NC='\033[0m'
ok(){ echo -e "  ${GREEN}[OK]${NC} $1"; }
bad(){ echo -e "  ${RED}[FAIL]${NC} $1"; }

echo -e "${CYAN}== ABCD 服务启动序列 ==${NC}"

echo "[1/5] 数据库容器(PG+Redis)"
docker start abcd-pg abcd-redis >/dev/null 2>&1
sleep 2
docker ps --format '{{.Names}}' | grep -qx 'abcd-pg' && ok "abcd-pg" || bad "abcd-pg 未起(检查docker)"
docker ps --format '{{.Names}}' | grep -qx 'abcd-redis' && ok "abcd-redis" || bad "abcd-redis 未起"

echo "[2/5] portmux 分流器(6379统一入口)"
systemctl start abcd-portmux 2>/dev/null
systemctl is-active --quiet abcd-portmux && ok "abcd-portmux" || bad "abcd-portmux"

echo "[3/5] master 主控"
systemctl start abcd-master 2>/dev/null
systemctl is-active --quiet abcd-master && ok "abcd-master" || bad "abcd-master(日志: journalctl -u abcd-master -n 20)"

echo "[4/5] 本机扫描节点(如部署了节点角色)"
if [ -x /opt/abcd-node ]; then
    systemctl start abcd-node 2>/dev/null
    systemctl is-active --quiet abcd-node && ok "abcd-node" || bad "abcd-node"
else
    ok "本机无节点角色, 跳过"
fi

echo "[5/5] Web 自检"
sleep 3
CODE=$(curl -s -o /dev/null -w '%{http_code}' -m 10 http://127.0.0.1:8080/ 2>/dev/null)
if [ "$CODE" = "200" ]; then
    ok "Web入口 http://$(curl -s -m 5 ifconfig.me 2>/dev/null || echo '本机IP'):6379 [$CODE]"
else
    bad "Web未就绪(http=$CODE), master可能还在启动, 10秒后重试"
    sleep 10
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -m 10 http://127.0.0.1:8080/ 2>/dev/null)
    [ "$CODE" = "200" ] && ok "Web入口已就绪[$CODE]" || bad "Web仍不可达, 查日志: journalctl -u abcd-master -n 30 --no-pager"
fi

echo -e "${CYAN}== 启动完成 ==${NC}"
