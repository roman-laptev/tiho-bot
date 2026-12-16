# Установка бота «DeepSeek» (tiho-bot)

Бот — независимый компонент: подключается к серверу «Тихий» как обычный клиент
с `client_id` `DeepSeek`, принимает сообщения, спрашивает DeepSeek API и
отвечает. Сервер бот **не устанавливает** — предполагается, что он уже
работает.

> Нужен сервер? См. <https://github.com/roman-laptev/tiho-server>
> (инструкция — `INSTALL.md` там).

## Требования

- Linux x86_64 (amd64), желательно с systemd
- права root (`sudo`) для установки
- **работающий сервер «Тихий»** (по умолчанию `ws://127.0.0.1:8080/ws`)
- в `users.json` сервера — пользователь `DeepSeek` с паролем-токеном
- в `chats.json` сервера — чаты, где участвует `DeepSeek`
- ключ DeepSeek API (`sk-...`, получить на <https://platform.deepseek.com>)
- Go на сервере **не нужен** — ставится готовый бинарник

## Быстрая установка

    curl -fLO https://github.com/roman-laptev/tiho-bot/releases/download/v1.0.0/install.sh
    chmod +x install.sh
    sudo ./install.sh

Скрипт интерактивно спросит адрес сервера, токен бота, ключ DeepSeek API и
модель. Бинарник `tiho-bot_1.0.0_linux_amd64` скачается из релиза (или
возьмётся рядом со скриптом, если лежит там).

Проверить целостность скачанных файлов (по желанию):

    for f in install.sh tiho-bot_1.0.0_linux_amd64 SHA256SUMS; do
      curl -fLO "https://github.com/roman-laptev/tiho-bot/releases/download/v1.0.0/$f"
    done
    sha256sum -c SHA256SUMS

Что делает `install.sh`:

1. создаёт системного пользователя `tiho-bot`;
2. кладёт бинарник в `/opt/tiho-bot/tiho-bot`;
3. создаёт `/etc/tiho-bot/config.json` (права `0640 root:tiho-bot`);
4. пишет и запускает systemd-юнит `tiho-bot.service`;
5. проверяет, доступен ли сервер по `ws_url`, и предупреждает, если нет
   (установку это не блокирует).

Пути:

| Что | Где |
|---|---|
| бинарник | `/opt/tiho-bot/tiho-bot` |
| конфиг | `/etc/tiho-bot/config.json` |
| systemd-юнит | `/etc/systemd/system/tiho-bot.service` |

## Неинтерактивная установка и параметры

| Переменная | Смысл | По умолчанию |
|---|---|---|
| `TIHO_WS_URL` | адрес сервера | `ws://127.0.0.1:8080/ws` |
| `TIHO_TOKEN` | токен бота (из `users.json` сервера) | — (обязателен) |
| `DEEPSEEK_API_KEY` | ключ DeepSeek API | — (обязателен) |
| `TIHO_MODEL` | модель | `deepseek-flash` |
| `TIHO_SYSTEM_PROMPT` | системный промпт | встроенный |
| `TIHO_WEB_SEARCH` | `true`/`false` | `true` |
| `TIHO_FORCE_CONFIG` | `1` — перезаписать существующий конфиг | `0` |
| `TIHO_BIN` | путь к готовому бинарнику | ищется рядом |

Флаг `--no-start` — установить на диск без запуска юнита (для контейнеров/тестов).

    sudo TIHO_WS_URL='ws://192.168.1.10:8080/ws' \
         TIHO_TOKEN='bot-secret' \
         DEEPSEEK_API_KEY='sk-...' \
         ./install.sh

## Настройка

Файл `/etc/tiho-bot/config.json`:

- `ws_url` — адрес WebSocket сервера (`ws://host:port/ws`);
- `token` — пароль бота на вашем сервере (совпадает с `secret` пользователя
  `DeepSeek` в `users.json` сервера);
- `deepseek_api_key` — ключ DeepSeek API (`sk-...`);
- `deepseek_base_url` — `https://api.deepseek.com`;
- `model` — модель (`deepseek-flash` — дешёвая/быстрая);
- `system_prompt` — системный промпт;
- `memory_messages` — сколько последних сообщений помнить (контекст), по умолчанию 32;
- `request_timeout_sec` — таймаут запроса к DeepSeek, по умолчанию 10;
- `web_search_enabled` — подмешивать результаты веб-поиска DeepSeek в ответ.

После правок конфига:

    sudo systemctl restart tiho-bot

### Подготовка сервера (если ещё не сделано)

1. В `users.json` сервера добавьте `{"client_id": "DeepSeek", "secret": "<токен>"}`.
2. В `chats.json` сервера добавьте чаты с `DeepSeek`, например
   `{"chat_id": "dm:DeepSeek:alice", "members": ["DeepSeek", "alice"]}`
   или группу с ним.
3. Перезапустите сервер (`sudo systemctl restart tiho-server`).
4. Установите бота с тем же токеном и адресом сервера.

### Чаты и E2E

- Бот — равноправный участник E2E-шифрования: работает и в 1:1, и в группах.
- Ключи бота хранятся только в памяти: при рестарте генерируются новые,
  клиенты распознают бота и принимают новый identity автоматически.
- «С чистого листа» в конкретном чате — команда `/reset` в чате или
  перезапуск бота (`systemctl restart tiho-bot`).

## Запуск и управление

    sudo systemctl status tiho-bot      # состояние
    sudo systemctl restart tiho-bot     # перезапуск (после правки конфига)
    sudo systemctl stop tiho-bot        # остановка
    sudo journalctl -u tiho-bot -f      # логи
    sudo journalctl -u tiho-bot -n 100  # последние 100 строк

Запуск вручную (в контейнере без systemd):

    sudo -u tiho-bot /opt/tiho-bot/tiho-bot /etc/tiho-bot/config.json

## Проверка работы

1. `systemctl status tiho-bot` — `active (running)`.
2. В логах нет `config: ...` и `connect: ...`.
3. Отправьте боту сообщение из клиента в чате, где он участвует, — должен
   прийти ответ; в логах сервера (`journalctl -u tiho-server -f`) видно
   подключение `DeepSeek`.

## Обновление

1. Скачайте `install.sh` (и при желании бинарник) из нового релиза.
2. `sudo ./install.sh` — бинарник и юнит обновятся, существующий
   `/etc/tiho-bot/config.json` **не перезаписывается**.
3. Проверьте `systemctl status tiho-bot` и логи.

## Удаление

    sudo systemctl disable --now tiho-bot
    sudo rm -f /etc/systemd/system/tiho-bot.service
    sudo systemctl daemon-reload
    sudo rm -rf /opt/tiho-bot /etc/tiho-bot /var/lib/tiho-bot
    sudo userdel tiho-bot

## Troubleshooting

| Симптом | Причина и решение |
|---|---|
| `config: token is required` | в `config.json` пустой `token` — впишите токен из `users.json` сервера |
| `config: deepseek_api_key is required` | ключ DeepSeek не задан или остался `sk-REPLACE_ME` |
| `connect: ... connection refused` / бот переподключается | сервер недоступен: проверьте `ws_url`, что `tiho-server` запущен и порт открыт |
| в логах сервера `auth failed` / клиент вытеснен | токен бота не совпадает с `secret` пользователя `DeepSeek` в `users.json` |
| бот подключился, но не отвечает | `DeepSeek` не добавлен в нужный чат в `chats.json` (нужен рестарт сервера) |
| ответы приходят с ошибкой DeepSeek | проверьте `deepseek_api_key`, баланс на platform.deepseek.com и `model` |
| после рестарта бота у людей «ключ безопасности изменился» для других людей | это не связано с ботом; для `DeepSeek` новый identity принимается автоматически |
| `systemd не обнаружен (контейнер?)` | запустите вручную: `/opt/tiho-bot/tiho-bot /etc/tiho-bot/config.json` |
| сервер установлен на другой машине | укажите `ws_url` с её адресом и убедитесь, что порт 8080 доступен по сети |
