#!/usr/bin/env bash
# Diagnostic verification of MyNet Web UI, AmneziaWG container, balanced pools, ipsets, client rules, and tc.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
source "${ROOT_DIR}/scripts/s1-facts.sh"

echo "=== Контейнеры Docker ==="
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' | grep -E 'NAMES|amnezia|awg|mynet' || true

CONTAINER_NAME="$(pick_amnezia_container || true)"
if [ -z "${CONTAINER_NAME}" ]; then
  echo
  echo "WARN: Контейнер AmneziaWG не найден или не запущен."
  exit 1
fi

dexec() {
  docker exec "${CONTAINER_NAME}" sh -c "$*"
}

echo
echo "=== Интерфейсы AmneziaWG (awg show) ==="
dexec "awg show 2>/dev/null || wg show 2>/dev/null || true"

echo
echo "=== Проброс Web UI и DNS (nat MYNET_NAT_PRE) ==="
dexec "iptables -t nat -L MYNET_NAT_PRE -n -v 2>/dev/null || echo 'MYNET_NAT_PRE отсутствует'"

echo
echo "=== Правила policy routing (ip rule) ==="
dexec "ip rule show | grep -E '100[0-9]{2}:|fwmark' || true"

echo
echo "=== Таблицы маршрутизации хопов ==="
dexec "for t in \$(ip rule show | awk '/lookup [0-9]+/{print \$NF}' | sort -u); do echo \"-- table \$t --\"; ip route show table \"\$t\"; done"

echo
echo "=== Списки префиксов ipset ==="
dexec "ipset list -t 2>/dev/null | grep -E '^(Name:|Number of entries:)' || echo 'ipset не инициализирован'"

echo
echo "=== Маркировка и пулы балансировки (mangle) ==="
dexec "iptables -t mangle -L MYNET_MANGLE -n -v 2>/dev/null || echo 'MYNET_MANGLE отсутствует'"
dexec "for ch in \$(iptables -t mangle -S | awk '/^-N MYNET_P_/{print \$2}'); do echo; iptables -t mangle -L \"\$ch\" -n -v; done"

echo
echo "=== Фильтрация клиентов и групп (filter MYNET_FORWARD) ==="
dexec "iptables -L MYNET_FORWARD -n -v 2>/dev/null || echo 'MYNET_FORWARD отсутствует'"

echo
echo "=== Ограничения скорости (tc qdisc awg0) ==="
dexec "tc qdisc show dev awg0 2>/dev/null || true; tc class show dev awg0 2>/dev/null || true"
