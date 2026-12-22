#!/bin/bash
# ============================================================
# ABCD 分布式扫描平台 — 一键停止(应用层全停, 数据库容器保留)
# 用法: bash /root/stop-abcd.sh    (对应启动: bash /root/start-abcd.sh)
# 注: PG/Redis容器默认不停(保留数据安全), 确要全停加参数: stop-abcd.sh --all
# ============================================================
GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'
ok(){ echo -e "  ${GREEN}[OK]${NC} $1"; }

echo -e "${CYAN}== ABCD 服务停止序列 ==${NC}"

echo "[1/3] 本机节点"
[ -x /opt/abcd-node ] && { systemctl stop abcd-node 2>/dev/null; ok "abcd-node 已停"; } || ok "本机无节点角色"

echo "[2/3] master 主控"
systemctl stop abcd-master 2>/dev/null
ok "abcd-master 已停"

echo "[3/3] portmux 分流器"
systemctl stop abcd-portmux 2>/dev/null
ok "abcd-portmux 已停"

if [ "$1" = "--all" ]; then
    echo "[extra] 数据库容器(--all模式)"
    docker stop abcd-redis abcd-pg >/dev/null 2>&1
    ok "abcd-redis/abcd-pg 已停"
else
    echo "  (PG/Redis容器保持运行, 数据安全; 确要全停: bash $0 --all)"
fi

echo -e "${CYAN}== 停止完成 ==${NC}"
