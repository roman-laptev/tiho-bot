#!/usr/bin/env bash
# Установщик бота «DeepSeek» (tiho-bot) для Linux amd64.
#
# Бот — независимый компонент: он НЕ устанавливает сервер, а подключается
# к уже работающему серверу «Тихий» (см. https://github.com/roman-laptev/tiho-server).
# В users.json сервера должен быть client_id "DeepSeek" с токеном, а в chats.json —
# чаты, где бот участвует.
#
# Что делает:
#   - бинарник tiho-bot → /opt/tiho-bot/tiho-bot
#   - конфиг с токенами → /etc/tiho-bot/config.json (права 0640)
#   - systemd-юнит tiho-bot.service + запуск
#
# Неинтерактивный режим — переменные окружения:
#   TIHO_WS_URL         адрес сервера (по умолчанию ws://127.0.0.1:8080/ws)
#   TIHO_TOKEN          токен бота на сервере (client_id "DeepSeek")
#   DEEPSEEK_API_KEY    ключ DeepSeek API (sk-...)
#   TIHO_MODEL          модель (по умолчанию deepseek-flash)
#   TIHO_SYSTEM_PROMPT  системный промпт
#   TIHO_WEB_SEARCH     true/false (по умолчанию true)
#   TIHO_BIN            путь к уже скачанному бинарнику tiho-bot
#
# Флаги:
#   --no-start   установить, но не запускать systemd-юнит (для контейнеров/тестов)
#   --help       справка

set -euo pipefail

VERSION="1.0.0"
REPO="roman-laptev/tiho-bot"
ASSET="tiho-bot_${VERSION}_linux_amd64"
UNIT_NAME="tiho-bot"

PREFIX="/opt/${UNIT_NAME}"
CONF_DIR="/etc/${UNIT_NAME}"
DATA_DIR="/var/lib/${UNIT_NAME}"
SVC_USER="tiho-bot"
SVC_GROUP="tiho-bot"

NO_START=0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---------- вспомогательные функции ----------

log()  { printf '==> %s\n' "$*"; }
warn() { printf 'ВНИМАНИЕ: %s\n' "$*" >&2; }
die()  { printf 'ОШИБКА: %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
}

# Экранирование строки для JSON (кавычки и обратный слэш).
json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

# Проверка, что порт host:port принимает TCP-соединения (до 2 секунд).
tcp_open() {
  local host="$1" port="$2"
  timeout 2 bash -c "exec 3<>/dev/tcp/${host}/${port}" 2>/dev/null
}

# Разбор ws://host:port/path → "host port".
ws_host_port() {
  local url="$1" rest hostport host port
  rest="${url#*://}"
  hostport="${rest%%/*}"
  if [[ "$hostport" =~ ^\[(.*)\]:([0-9]+)$ ]]; then
    host="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[2]}"
  elif [[ "$hostport" =~ ^(.*):([0-9]+)$ ]]; then
    host="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[2]}"
  else
    host="$hostport"; port="80"
  fi
  printf '%s %s\n' "$host" "$port"
}

have_systemd() {
  [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1
}

# ---------- разбор аргументов ----------

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-start) NO_START=1; shift ;;
    -h|--help)  usage ;;
    *) die "неизвестный аргумент: $1 (см. --help)" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "запустите от root: sudo ./install.sh"
[[ "$(uname -s)" == "Linux" ]] || die "поддерживается только Linux"
[[ "$(uname -m)" == "x86_64" ]] || die "поддерживается только amd64 (x86_64), обнаружено: $(uname -m)"

# ---------- поиск или скачивание бинарника ----------

TMP_DIR=""
cleanup() { if [[ -n "$TMP_DIR" ]]; then rm -rf "$TMP_DIR"; fi; }
trap cleanup EXIT

find_binary() {
  local cand
  for cand in "${TIHO_BIN:-}" \
              "${SCRIPT_DIR}/tiho-bot" \
              "${SCRIPT_DIR}/${ASSET}" \
              "${PREFIX}/tiho-bot"; do
    if [[ -n "$cand" && -f "$cand" ]]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

BIN_SRC=""
if BIN_SRC="$(find_binary)"; then
  log "бинарник: ${BIN_SRC}"
else
  URL="https://github.com/${REPO}/releases/download/v${VERSION}/${ASSET}"
  command -v curl >/dev/null 2>&1 || die "бинарник не найден рядом со скриптом, а curl отсутствует — скачайте ${ASSET} вручную"
  TMP_DIR="$(mktemp -d)"
  BIN_SRC="${TMP_DIR}/tiho-bot"
  log "скачиваю ${URL}"
  curl -fL --retry 3 -o "${BIN_SRC}" "${URL}" || die "не удалось скачать бинарник"
  chmod +x "${BIN_SRC}"
fi

# ---------- системный пользователь и каталоги ----------

log "пользователь ${SVC_USER}"
if ! getent group "$SVC_GROUP" >/dev/null; then
  groupadd --system "$SVC_GROUP"
fi
if ! id -u "$SVC_USER" >/dev/null 2>&1; then
  useradd --system --gid "$SVC_GROUP" --home-dir "$DATA_DIR" \
          --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
fi

log "каталоги: ${PREFIX}, ${CONF_DIR}, ${DATA_DIR}"
install -d -m 0755 -o root -g root "$PREFIX"
install -d -m 0750 -o root -g "$SVC_GROUP" "$CONF_DIR"
install -d -m 0750 -o "$SVC_USER" -g "$SVC_GROUP" "$DATA_DIR"

log "устанавливаю бинарник в ${PREFIX}/tiho-bot"
install -m 0755 -o root -g root "${BIN_SRC}" "${PREFIX}/tiho-bot"

# ---------- config.json ----------

CONF_FILE="${CONF_DIR}/config.json"

# Значения по умолчанию.
WS_URL="${TIHO_WS_URL:-}"
TOKEN="${TIHO_TOKEN:-}"
API_KEY="${DEEPSEEK_API_KEY:-}"
MODEL="${TIHO_MODEL:-deepseek-flash}"
SYSTEM_PROMPT="${TIHO_SYSTEM_PROMPT:-Ты — DeepSeek, AI-ассистент в мессенджере. Отвечай кратко, по-русски.}"
WEB_SEARCH="${TIHO_WEB_SEARCH:-true}"

if [[ -f "$CONF_FILE" && "${TIHO_FORCE_CONFIG:-0}" != "1" ]]; then
  log "config.json уже существует — не трогаю (${CONF_FILE})"
  log "перезаписать: TIHO_FORCE_CONFIG=1 ./install.sh"
else
  # Интерактивный ввод — только если терминал есть и значения не заданы через env.
  if [[ -t 0 ]]; then
    read -rp "Адрес сервера [ws://127.0.0.1:8080/ws]: " in_ws || true
    WS_URL="${WS_URL:-${in_ws:-ws://127.0.0.1:8080/ws}}"
    read -rp "Токен бота на сервере (client_id DeepSeek): " in_token || true
    TOKEN="${TOKEN:-${in_token:-}}"
    read -rsp "Ключ DeepSeek API (sk-...): " in_key || true
    echo
    API_KEY="${API_KEY:-${in_key:-}}"
    read -rp "Модель [${MODEL}]: " in_model || true
    MODEL="${TIHO_MODEL:-${in_model:-${MODEL}}}"
  fi
  WS_URL="${WS_URL:-ws://127.0.0.1:8080/ws}"

  [[ -n "$TOKEN" ]] || die "не задан токен бота: передайте TIHO_TOKEN или запустите интерактивно (токен из users.json сервера, client_id \"DeepSeek\")"
  [[ -n "$API_KEY" ]] || die "не задан ключ DeepSeek: передайте DEEPSEEK_API_KEY или запустите интерактивно"
  case "$WEB_SEARCH" in
    true|false) ;;
    *) die "TIHO_WEB_SEARCH: ожидается true или false, получено '${WEB_SEARCH}'" ;;
  esac

  log "создаю ${CONF_FILE}"
  cat > "$CONF_FILE" <<EOF
{
  "ws_url": "$(json_escape "$WS_URL")",
  "token": "$(json_escape "$TOKEN")",
  "deepseek_api_key": "$(json_escape "$API_KEY")",
  "deepseek_base_url": "https://api.deepseek.com",
  "model": "$(json_escape "$MODEL")",
  "system_prompt": "$(json_escape "$SYSTEM_PROMPT")",
  "memory_messages": 32,
  "request_timeout_sec": 10,
  "web_search_enabled": ${WEB_SEARCH}
}
EOF
  chown root:"$SVC_GROUP" "$CONF_FILE"
  chmod 0640 "$CONF_FILE"
fi

# ---------- systemd-юнит ----------

UNIT_FILE="/etc/systemd/system/${UNIT_NAME}.service"
log "создаю ${UNIT_FILE}"
cat > "$UNIT_FILE" <<EOF
[Unit]
Description=Тихий — бот DeepSeek (AI-ассистент)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SVC_USER}
Group=${SVC_GROUP}
WorkingDirectory=${DATA_DIR}
ExecStart=${PREFIX}/tiho-bot ${CONF_FILE}
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$UNIT_FILE"

# ---------- проверка доступности сервера (не блокирует установку) ----------

if [[ -z "$WS_URL" ]]; then
  WS_URL="$(sed -n 's/.*"ws_url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$CONF_FILE" | head -1)"
fi
read -r SRV_HOST SRV_PORT <<< "$(ws_host_port "${WS_URL:-ws://127.0.0.1:8080/ws}")"
if tcp_open "$SRV_HOST" "$SRV_PORT"; then
  log "сервер доступен на ${WS_URL}"
else
  warn "сервер ${WS_URL} сейчас недоступен — бот будет переподключаться (проверьте, что tiho-server установлен и запущен)."
  warn "Установка сервера: https://github.com/roman-laptev/tiho-server (см. INSTALL.md там)."
fi

# ---------- запуск ----------

if [[ $NO_START -eq 1 ]]; then
  log "установка завершена (--no-start: юнит не запускаю)"
  log "запустить вручную: systemctl daemon-reload && systemctl enable --now ${UNIT_NAME}"
  exit 0
fi

if have_systemd; then
  log "запускаю ${UNIT_NAME}.service"
  systemctl daemon-reload
  systemctl enable "${UNIT_NAME}.service" >/dev/null
  systemctl restart "${UNIT_NAME}.service"
  sleep 1
  systemctl --no-pager --full status "${UNIT_NAME}.service" || true
  log "логи: journalctl -u ${UNIT_NAME} -f"
else
  warn "systemd не обнаружен (контейнер?) — установка на диск завершена, юнит записан в ${UNIT_FILE}"
  warn "запустить вручную: ${PREFIX}/tiho-bot ${CONF_FILE}"
fi

cat <<EOF

Бот установлен.
  конфиг: ${CONF_FILE}
  юнит:   ${UNIT_NAME}.service
  адрес:  ${WS_URL:-см. config.json}

Дальше:
  1) на сервере в users.json должен быть client_id "DeepSeek" с тем же токеном,
     а в chats.json — чаты, где бот участвует;
  2) после правок конфига: systemctl restart ${UNIT_NAME};
  3) «с чистого листа»: команда /reset в чате или перезапуск бота.
EOF
