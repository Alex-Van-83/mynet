#!/usr/bin/env bash
# Build and start (or update / reset password of) the MyNet Web UI sidecar container on Server1.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: запустите скрипт от имени root (sudo bash scripts/setup-webui.sh)" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UI_PORT="${UI_PORT:-8080}"
CUSTOM_PASSWORD="${UI_PASSWORD:-}"
RESET_PASSWORD=0
S2_INPUT=""
S3_INPUT=""

usage() {
  cat <<'EOF'
Использование:
  bash scripts/setup-webui.sh                           # Установка / обновление контейнера mуnet-ui
  bash scripts/setup-webui.sh --password 'ВашПароль'    # Задать свой пароль администратора
  bash scripts/setup-webui.sh --reset-password          # Сбросить пароль на новый случайный
  bash scripts/setup-webui.sh --port 8080               # Изменить порт Web UI (по умолчанию 8080)
  bash scripts/setup-webui.sh --s2-file /root/s2.vpn    # Опционально сразу импортировать сервер S2
  bash scripts/setup-webui.sh --s3-file /root/s3.vpn    # Опционально сразу импортировать сервер S3 (YouTube)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --password)
      [ "$#" -ge 2 ] || { echo "ERROR: --password требует значение" >&2; exit 2; }
      CUSTOM_PASSWORD="$2"
      shift 2
      ;;
    --reset-password)
      RESET_PASSWORD=1
      shift
      ;;
    --port)
      [ "$#" -ge 2 ] || { echo "ERROR: --port требует номер порта" >&2; exit 2; }
      UI_PORT="$2"
      shift 2
      ;;
    --s2-file|--s2-share|--s2-conf)
      [ "$#" -ge 2 ] || { echo "ERROR: $1 требует значение" >&2; exit 2; }
      S2_INPUT="$2"
      shift 2
      ;;
    --s3-file|--s3-share|--s3-conf)
      [ "$#" -ge 2 ] || { echo "ERROR: $1 требует значение" >&2; exit 2; }
      S3_INPUT="$2"
      shift 2
      ;;
    --update)
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: неизвестный аргумент: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker не найден. Сначала установите AmneziaWG на этот сервер через приложение Amnezia." >&2
  exit 1
fi

# shellcheck source=/dev/null
source "${ROOT_DIR}/scripts/s1-facts.sh"

mkdir -p "${ROOT_DIR}/configs/upstreams" "${ROOT_DIR}/data"

# Авто-импорт настроек хопов со старой установки /opt/amnezia-cascade, если она уже есть на сервере
LEGACY_DIR="/opt/amnezia-cascade"
if [ ! -f "${ROOT_DIR}/configs/settings.json" ] && [ -d "${LEGACY_DIR}" ] && [ "${ROOT_DIR}" != "${LEGACY_DIR}" ]; then
  if [ -f "${LEGACY_DIR}/cascade.env" ] && [ ! -f "${ROOT_DIR}/cascade.env" ]; then
    echo "=== Обнаружен существующий каскад в ${LEGACY_DIR} — перенос настроек хопов ==="
    cp -a "${LEGACY_DIR}/cascade.env" "${ROOT_DIR}/cascade.env"
    [ -f "${LEGACY_DIR}/configs/awg1.conf" ] && cp -a "${LEGACY_DIR}/configs/awg1.conf" "${ROOT_DIR}/configs/awg1.conf"
    [ -f "${LEGACY_DIR}/configs/awg2.conf" ] && cp -a "${LEGACY_DIR}/configs/awg2.conf" "${ROOT_DIR}/configs/awg2.conf"
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled amnezia-cascade.timer >/dev/null 2>&1; then
    echo "Отключение старого таймера amnezia-cascade.timer (теперь за каскадом следит контейнер mynet-ui)..."
    systemctl disable --now amnezia-cascade.timer >/dev/null 2>&1 || true
    systemctl disable amnezia-cascade.service >/dev/null 2>&1 || true
  fi
fi

echo "=== Сборка Docker-образа mynet-ui ==="
docker build -t mynet-ui:latest "${ROOT_DIR}"

# Инициализация настроек / сброс пароля / пред-импорт S2/S3 внутри свежесобранного образа (даже если на хосте нет python3)
if [ "${RESET_PASSWORD}" = "1" ] && [ -z "${CUSTOM_PASSWORD}" ]; then
  CUSTOM_PASSWORD="$(docker run --rm mynet-ui:latest python3 -c 'from webui.auth import generate_random_password; print(generate_random_password(16))')"
fi

read_share_arg() {
  local val="$1"
  if [ -f "${val}" ]; then
    cat "${val}"
  else
    printf '%s' "${val}"
  fi
}

S2_RAW=""
S3_RAW=""
[ -n "${S2_INPUT}" ] && S2_RAW="$(read_share_arg "${S2_INPUT}")"
[ -n "${S3_INPUT}" ] && S3_RAW="$(read_share_arg "${S3_INPUT}")"

INIT_OUT="$(
  docker run --rm \
    -v "${ROOT_DIR}:/opt/mynet" \
    -e "UI_PORT=${UI_PORT}" \
    -e "CUSTOM_PW=${CUSTOM_PASSWORD}" \
    -e "S2_RAW=${S2_RAW}" \
    -e "S3_RAW=${S3_RAW}" \
    mynet-ui:latest \
    python3 -c '
import os
from pathlib import Path
from webui.settings_store import SettingsStore

store = SettingsStore(Path("/opt/mynet"))
gen_pw = store.ensure_initialized()

cfg = store.get_raw()
cfg["system"]["ui_port"] = int(os.environ.get("UI_PORT") or 8080)
store.save(cfg)

custom_pw = os.environ.get("CUSTOM_PW", "").strip()
if custom_pw:
    uname = store.get_raw()["auth"]["username"]
    store.update_credentials(uname, custom_pw)
    gen_pw = custom_pw

s2_raw = os.environ.get("S2_RAW", "").strip()
if s2_raw:
    cfg = store.get_raw()
    if not any(t["id"] == "main" for t in cfg["tunnels"]):
        cfg["tunnels"].append({
            "id": "main",
            "name": "Основной зарубежный туннель (S2)",
            "enabled": True,
            "mode": "weighted",
            "is_default": not any(t.get("is_default") for t in cfg["tunnels"]),
            "nodes": [],
        })
        store.save(cfg)
    store.import_node_into_tunnel("main", s2_raw)

s3_raw = os.environ.get("S3_RAW", "").strip()
if s3_raw:
    cfg = store.get_raw()
    if not any(t["id"] == "youtube" for t in cfg["tunnels"]):
        cfg["tunnels"].append({
            "id": "youtube",
            "name": "Туннель YouTube (S3)",
            "enabled": True,
            "mode": "failover",
            "is_default": False,
            "nodes": [],
        })
        store.save(cfg)
    store.import_node_into_tunnel("youtube", s3_raw)

uname = store.get_raw()["auth"]["username"]
pw_file = Path("/opt/mynet/.admin_initial_password")
shown_pw = gen_pw or (pw_file.read_text(encoding="utf-8").strip() if pw_file.is_file() else "")
print(f"ADMIN_USER={uname}")
print(f"ADMIN_PASS={shown_pw}")
'
)"

ADMIN_USER="$(printf '%s\n' "${INIT_OUT}" | sed -n 's/^ADMIN_USER=//p' | head -1)"
ADMIN_PASS="$(printf '%s\n' "${INIT_OUT}" | sed -n 's/^ADMIN_PASS=//p' | head -1)"

echo "=== Запуск контейнера mynet-ui ==="
if docker compose version >/dev/null 2>&1; then
  (
    cd "${ROOT_DIR}"
    UI_PORT="${UI_PORT}" docker compose up -d --force-recreate
  )
else
  docker rm -f mynet-ui >/dev/null 2>&1 || true
  docker run -d \
    --name mynet-ui \
    --restart unless-stopped \
    --label app.mynet.role=webui \
    -e MYNET_ROOT=/opt/mynet \
    -e UI_HOST=0.0.0.0 \
    -e "UI_PORT=${UI_PORT}" \
    -e SELF_CONTAINER_NAME=mynet-ui \
    -e "TZ=${TZ:-Europe/Moscow}" \
    -p "127.0.0.1:${UI_PORT}:${UI_PORT}" \
    -v "${ROOT_DIR}:/opt/mynet" \
    -v /var/run/docker.sock:/var/run/docker.sock \
    mynet-ui:latest >/dev/null
fi

AMZ_CONTAINER="$(pick_amnezia_container || true)"
GW_IP="10.8.1.1"
if [ -n "${AMZ_CONTAINER}" ]; then
  GW_IP="$(discover_gateway_ip "${AMZ_CONTAINER}")"
  # Дождаться запуска сервиса и гарантированно активировать проброс в VPN
  sleep 2
  docker exec mynet-ui python3 -c '
from pathlib import Path
from webui.app import AppContext
ctx = AppContext(Path("/opt/mynet"))
raw = ctx.store.get_raw()
has_nodes = any(n.get("enabled") and n.get("endpoint_ip") != "CHANGE_ME" for t in raw["tunnels"] if t.get("enabled") for n in t.get("nodes", []))
if has_nodes:
    ctx.engine.apply_all(refresh_zones=True, reason="setup-webui")
else:
    ctx.engine.expose_webui_only()
' >/dev/null 2>&1 || true
fi

echo
echo "===================================================================="
echo "  MyNet Web UI успешно запущен (контейнер: mynet-ui)"
if [ -n "${AMZ_CONTAINER}" ]; then
  echo "  Контейнер Amnezia:    ${AMZ_CONTAINER}"
else
  echo "  Контейнер Amnezia:    не найден (проброс включится автоматически при его появлении)"
fi
echo "  Вход изнутри VPN:     http://${GW_IP}:${UI_PORT}"
echo "  Логин:                ${ADMIN_USER:-admin}"
if [ -n "${ADMIN_PASS}" ]; then
  echo "  Пароль:               ${ADMIN_PASS}"
else
  echo "  Пароль:               (сохранен ранее; для сброса: bash scripts/setup-webui.sh --reset-password)"
fi
echo "  Резервный SSH-туннель: ssh -L ${UI_PORT}:127.0.0.1:${UI_PORT} root@<IP_SERVER1>"
echo "===================================================================="
