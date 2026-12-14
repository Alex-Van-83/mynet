#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_NAME="mynet:latest"
CONTAINER_NAME="mynet"
ENV_FILE="${SCRIPT_DIR}/.env"
UI_SECRET_FILE="${SCRIPT_DIR}/.ui_secret"
INIT_PASS_FILE="${SCRIPT_DIR}/.admin_initial_password"
AUTH_FILE="${SCRIPT_DIR}/data/auth.json"

SUPPORTED_ENV_VARS=(
    IPSET_UPDATE_INTERVAL
    IPSET_FETCH_TIMEOUT
    IPSET_MAX_RESPONSE_MB
    HEALTHCHECK_INTERVAL
    HEALTHCHECK_PING_TARGET
    WEBUI_PORT
    SESSION_TTL
)

info() {
    printf '[INFO] %s\n' "$*"
}

warn() {
    printf '[WARN] %s\n' "$*" >&2
}

die() {
    printf '[ERROR] %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Управление sidecar-контейнером MyNet (Web-UI и маршрутизация AmneziaWG).

Использование:
  bash setup-webui.sh                    Первичная установка и запуск контейнера mynet
  bash setup-webui.sh --pass '<пароль>'  Установка или сброс пароля администратора
  bash setup-webui.sh --pass='<пароль>'  То же самое в форме --pass=<пароль>
  bash setup-webui.sh --update           Пересборка образа и перезапуск с сохранением данных
  bash setup-webui.sh --uninstall        Очистка правил в Amnezia и удаление контейнера mynet
  bash setup-webui.sh --help             Показать эту справку

Примечания:
  - Контейнер mynet не публикует порт на хост; доступ к Web-UI открыт только изнутри VPN.
  - Поддерживаемые переменные окружения (можно задать в .env рядом со скриптом):
      IPSET_UPDATE_INTERVAL, IPSET_FETCH_TIMEOUT, IPSET_MAX_RESPONSE_MB,
      HEALTHCHECK_INTERVAL, HEALTHCHECK_PING_TARGET, WEBUI_PORT, SESSION_TTL
EOF
}

is_supported_env_var() {
    local candidate="$1"
    local name
    for name in "${SUPPORTED_ENV_VARS[@]}"; do
        if [[ "${name}" == "${candidate}" ]]; then
            return 0
        fi
    done
    return 1
}

trim_whitespace() {
    local value="$1"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    printf '%s' "${value}"
}

load_env_file() {
    local file_path="$1"
    if [[ ! -f "${file_path}" ]]; then
        return 0
    fi

    local raw_line line key val
    while IFS= read -r raw_line || [[ -n "${raw_line}" ]]; do
        line="${raw_line%$'\r'}"
        line="$(trim_whitespace "${line}")"

        if [[ -z "${line}" || "${line}" == \#* ]]; then
            continue
        fi

        if [[ "${line}" == export[[:space:]]* ]]; then
            line="${line#export}"
            line="$(trim_whitespace "${line}")"
        fi

        if [[ "${line}" != *=* ]]; then
            continue
        fi

        key="$(trim_whitespace "${line%%=*}")"
        val="$(trim_whitespace "${line#*=}")"

        if ! is_supported_env_var "${key}"; then
            continue
        fi

        if [[ "${val}" == \"*\" && "${val}" != \" ]]; then
            val="${val#\"}"
            val="${val%\"}"
        elif [[ "${val}" == \'*\' && "${val}" != \' ]]; then
            val="${val#\'}"
            val="${val%\'}"
        else
            val="${val%%[[:space:]]#*}"
            val="$(trim_whitespace "${val}")"
        fi

        if [[ -z "${!key:-}" ]]; then
            printf -v "${key}" '%s' "${val}"
        fi
    done < "${file_path}"
}

validate_webui_port() {
    local port="$1"
    if [[ ! "${port}" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
        die "Некорректное значение WEBUI_PORT='${port}' (ожидается целое число 1..65535)."
    fi
}

check_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        die "Команда 'docker' не найдена. Установите Docker и повторите попытку."
    fi
    if ! docker info >/dev/null 2>&1; then
        die "Docker daemon недоступен. Проверьте, что служба Docker запущена и у вас есть права доступа."
    fi
}

find_amnezia_container() {
    local candidate running
    for candidate in amnezia-awg2 amnezia-awg; do
        running="$(docker ps --filter "name=^/${candidate}$" --filter "status=running" --format '{{.Names}}' 2>/dev/null || true)"
        if [[ "${running}" == "${candidate}" ]]; then
            printf '%s\n' "${candidate}"
            return 0
        fi
    done
    return 1
}

container_exists() {
    local name="$1"
    docker ps -a --format '{{.Names}}' 2>/dev/null | grep -Fxq "${name}"
}

container_is_running() {
    local name="$1"
    docker ps --filter "status=running" --format '{{.Names}}' 2>/dev/null | grep -Fxq "${name}"
}

ensure_secret_file() {
    local file_path="$1"
    if [[ -d "${file_path}" ]]; then
        if ! rmdir "${file_path}" 2>/dev/null; then
            die "Путь '${file_path}' является непустым каталогом; ожидался файл."
        fi
    fi
    if [[ ! -f "${file_path}" ]]; then
        (
            umask 077
            : > "${file_path}"
        )
    fi
    chmod 600 "${file_path}"
}

file_has_nonempty_content() {
    local file_path="$1"
    [[ -f "${file_path}" ]] && grep -q '[^[:space:]]' "${file_path}" 2>/dev/null
}

generate_secret_to_file() {
    local target_file="$1"
    local py_expr="$2"
    local tmp_file="${target_file}.tmp.$$"

    (
        umask 077
        trap 'rm -f "${tmp_file}"' EXIT
        docker run --rm "${IMAGE_NAME}" python -c "${py_expr}" > "${tmp_file}"
        chmod 600 "${tmp_file}"
        mv -f "${tmp_file}" "${target_file}"
        trap - EXIT
    )
    chmod 600 "${target_file}"
}

build_image() {
    info "Сборка Docker-образа '${IMAGE_NAME}' из '${SCRIPT_DIR}'..."
    docker build -t "${IMAGE_NAME}" "${SCRIPT_DIR}"
}

prepare_host_files_and_auth() {
    local mode="$1"
    local custom_pass="$2"

    mkdir -p "${SCRIPT_DIR}/configs" "${SCRIPT_DIR}/data"
    ensure_secret_file "${UI_SECRET_FILE}"
    ensure_secret_file "${INIT_PASS_FILE}"

    if ! file_has_nonempty_content "${UI_SECRET_FILE}"; then
        info "Генерация криптографического секрета сессий (.ui_secret)..."
        generate_secret_to_file "${UI_SECRET_FILE}" "import secrets; print(secrets.token_hex(32))"
    fi

    GENERATED_INITIAL_PASSWORD=0

    if [[ "${mode}" == "pass" ]]; then
        info "Обновление пароля администратора..."
        printf '%s\n' "${custom_pass}" | docker run --rm -i \
            -v "${SCRIPT_DIR}/data:/app/data" \
            -v "${UI_SECRET_FILE}:/app/.ui_secret" \
            -v "${INIT_PASS_FILE}:/app/.admin_initial_password" \
            "${IMAGE_NAME}" python -m mynet.auth --set-password-stdin >/dev/null
        (
            umask 077
            : > "${INIT_PASS_FILE}"
        )
        chmod 600 "${INIT_PASS_FILE}"
        return 0
    fi

    if [[ "${mode}" == "install" ]]; then
        if [[ ! -s "${AUTH_FILE}" ]]; then
            if ! file_has_nonempty_content "${INIT_PASS_FILE}"; then
                info "Генерация начального пароля администратора (.admin_initial_password)..."
                generate_secret_to_file "${INIT_PASS_FILE}" "import secrets; print(secrets.token_urlsafe(12))"
            fi
            GENERATED_INITIAL_PASSWORD=1
        fi
    fi

    docker run --rm \
        -v "${SCRIPT_DIR}/data:/app/data" \
        -v "${UI_SECRET_FILE}:/app/.ui_secret" \
        -v "${INIT_PASS_FILE}:/app/.admin_initial_password" \
        "${IMAGE_NAME}" python -m mynet.auth --init >/dev/null
}

start_mynet_container() {
    if container_exists "${CONTAINER_NAME}"; then
        info "Остановка и удаление существующего контейнера '${CONTAINER_NAME}'..."
        docker rm -f "${CONTAINER_NAME}" >/dev/null
    fi

    local -a docker_env_args=(-e "WEBUI_PORT=${WEBUI_PORT}")
    local var_name
    for var_name in "${SUPPORTED_ENV_VARS[@]}"; do
        if [[ "${var_name}" == "WEBUI_PORT" ]]; then
            continue
        fi
        if [[ -n "${!var_name:-}" ]]; then
            docker_env_args+=(-e "${var_name}=${!var_name}")
        fi
    done

    info "Запуск контейнера '${CONTAINER_NAME}' (без публикации портов на хост)..."
    docker run -d \
        --name "${CONTAINER_NAME}" \
        --restart unless-stopped \
        -v /var/run/docker.sock:/var/run/docker.sock \
        -v "${SCRIPT_DIR}/configs:/app/configs" \
        -v "${SCRIPT_DIR}/data:/app/data" \
        -v "${UI_SECRET_FILE}:/app/.ui_secret" \
        -v "${INIT_PASS_FILE}:/app/.admin_initial_password" \
        "${docker_env_args[@]}" \
        "${IMAGE_NAME}" >/dev/null
}

wait_for_health() {
    local max_attempts=30
    local attempt=1

    info "Ожидание готовности Web-UI (/api/health)..."
    while (( attempt <= max_attempts )); do
        if ! container_is_running "${CONTAINER_NAME}"; then
            warn "Контейнер '${CONTAINER_NAME}' неожиданно завершился. Последние логи:"
            docker logs --tail 40 "${CONTAINER_NAME}" >&2 || true
            die "Не удалось запустить контейнер '${CONTAINER_NAME}'."
        fi

        if docker exec "${CONTAINER_NAME}" python -c \
            "import os, urllib.request; port = os.environ.get('WEBUI_PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{port}/api/health', timeout=2)" \
            >/dev/null 2>&1; then
            return 0
        fi

        sleep 1
        attempt=$((attempt + 1))
    done

    warn "Web-UI не ответил на /api/health за ${max_attempts} сек. Последние логи:"
    docker logs --tail 40 "${CONTAINER_NAME}" >&2 || true
    die "Превышено время ожидания запуска сервиса MyNet."
}

read_gateway_ip() {
    local detected
    detected="$(docker exec "${CONTAINER_NAME}" python -c \
        "import json; from pathlib import Path; p = Path('/app/configs/settings.json'); d = json.loads(p.read_text(encoding='utf-8')) if p.exists() else {}; ip = (d.get('amnezia') or {}).get('gateway_ip') or '10.8.1.1'; print(str(ip).strip() or '10.8.1.1')" \
        2>/dev/null || true)"
    if [[ -z "${detected}" ]]; then
        detected="10.8.1.1"
    fi
    printf '%s\n' "${detected}"
}

run_uninstall() {
    info "Запуск полного удаления MyNet..."

    if container_is_running "${CONTAINER_NAME}"; then
        info "Очистка объектов MyNet внутри Amnezia через запущенный контейнер '${CONTAINER_NAME}'..."
        if ! docker exec "${CONTAINER_NAME}" python -m mynet.apply_engine --uninstall; then
            warn "Очистка через запущенный контейнер '${CONTAINER_NAME}' завершилась с ошибкой; продолжаем удаление контейнера."
        fi
    elif docker image inspect "${IMAGE_NAME}" >/dev/null 2>&1; then
        info "Очистка объектов MyNet внутри Amnezia через образ '${IMAGE_NAME}'..."
        local -a uninstall_mounts=(-v /var/run/docker.sock:/var/run/docker.sock)
        if [[ -d "${SCRIPT_DIR}/configs" ]]; then
            uninstall_mounts+=(-v "${SCRIPT_DIR}/configs:/app/configs")
        fi
        if [[ -d "${SCRIPT_DIR}/data" ]]; then
            uninstall_mounts+=(-v "${SCRIPT_DIR}/data:/app/data")
        fi
        if ! docker run --rm \
            "${uninstall_mounts[@]}" \
            -e "WEBUI_PORT=${WEBUI_PORT}" \
            "${IMAGE_NAME}" python -m mynet.apply_engine --uninstall; then
            warn "Очистка через образ '${IMAGE_NAME}' завершилась с ошибкой; продолжаем удаление."
        fi
    else
        warn "Контейнер '${CONTAINER_NAME}' не запущен и образ '${IMAGE_NAME}' не найден — этап очистки объектов внутри Amnezia пропущен."
    fi

    if container_exists "${CONTAINER_NAME}"; then
        info "Остановка и удаление контейнера '${CONTAINER_NAME}'..."
        docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    else
        info "Контейнер '${CONTAINER_NAME}' уже отсутствует."
    fi

    printf '\n'
    printf '============================================================\n'
    printf 'MyNet удалён.\n'
    printf '  - Контейнер %s остановлен и удалён.\n' "${CONTAINER_NAME}"
    printf '  - Сетевые правила и объекты MyNet внутри Amnezia очищены.\n'
    printf '  - Локальные данные на хосте сохранены: %s/configs и %s/data\n' "${SCRIPT_DIR}" "${SCRIPT_DIR}"
    printf '============================================================\n'
}

main() {
    local mode="install"
    local mode_explicit=0
    local custom_pass=""

    while (( $# > 0 )); do
        case "$1" in
            --pass)
                if (( mode_explicit )); then
                    die "Нельзя комбинировать несколько режимов запуска одновременно."
                fi
                if (( $# < 2 )); then
                    die "Флаг --pass требует указания пароля. Пример: bash setup-webui.sh --pass 'НовыйПароль'"
                fi
                if [[ -z "$2" ]]; then
                    die "Пароль для --pass не может быть пустым."
                fi
                mode="pass"
                mode_explicit=1
                custom_pass="$2"
                shift 2
                ;;
            --pass=*)
                if (( mode_explicit )); then
                    die "Нельзя комбинировать несколько режимов запуска одновременно."
                fi
                custom_pass="${1#--pass=}"
                if [[ -z "${custom_pass}" ]]; then
                    die "Пароль для --pass= не может быть пустым."
                fi
                mode="pass"
                mode_explicit=1
                shift
                ;;
            --update)
                if (( mode_explicit )); then
                    die "Нельзя комбинировать несколько режимов запуска одновременно."
                fi
                mode="update"
                mode_explicit=1
                shift
                ;;
            --uninstall)
                if (( mode_explicit )); then
                    die "Нельзя комбинировать несколько режимов запуска одновременно."
                fi
                mode="uninstall"
                mode_explicit=1
                shift
                ;;
            --help|-h)
                usage
                exit 0
                ;;
            *)
                die "Неизвестный аргумент: '$1'. Используйте --help для справки."
                ;;
        esac
    done

    load_env_file "${ENV_FILE}"
    WEBUI_PORT="${WEBUI_PORT:-8080}"
    validate_webui_port "${WEBUI_PORT}"

    check_docker

    if [[ "${mode}" == "uninstall" ]]; then
        run_uninstall
        exit 0
    fi

    local amnezia_container=""
    if amnezia_container="$(find_amnezia_container)"; then
        info "Обнаружен запущенный контейнер Amnezia: ${amnezia_container}"
    else
        if [[ "${mode}" == "update" ]]; then
            warn "Запущенный контейнер Amnezia (amnezia-awg2 или amnezia-awg) не найден. Обновление продолжится; после запуска Amnezia сервис MyNet восстановит правила автоматически."
        else
            die "Запущенный контейнер Amnezia (amnezia-awg2 или amnezia-awg) не найден. Запустите AmneziaVPN на входном сервере и повторите установку."
        fi
    fi

    build_image
    prepare_host_files_and_auth "${mode}" "${custom_pass}"
    start_mynet_container
    wait_for_health

    local gateway_ip
    gateway_ip="$(read_gateway_ip)"

    printf '\n'
    printf '============================================================\n'
    case "${mode}" in
        install)
            printf 'MyNet успешно установлен и запущен.\n'
            ;;
        pass)
            printf 'Пароль администратора обновлён, контейнер MyNet перезапущен.\n'
            ;;
        update)
            printf 'MyNet успешно обновлён (configs/settings.json, data/, .ui_secret и пароль сохранены).\n'
            ;;
    esac
    printf '  - Адрес Web-UI внутри VPN: http://%s:%s\n' "${gateway_ip}" "${WEBUI_PORT}"
    printf '  - Безопасность: порт Web-UI НЕ опубликован на хост (доступ только изнутри VPN).\n'
    if [[ "${GENERATED_INITIAL_PASSWORD}" -eq 1 && "${mode}" == "install" ]]; then
        printf '  - Начальный пароль администратора: %s\n' "${INIT_PASS_FILE}"
        printf '  - Рекомендация: смените пароль после первого входа в Web-UI\n'
        printf '    (или выполните: bash setup-webui.sh --pass '\''<новый_пароль>'\'').\n'
    fi
    printf '============================================================\n'
}

main "$@"
