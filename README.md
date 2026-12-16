# messenger-bot

Бот для чата с DeepSeek. Подключается к серверу как клиент `DeepSeek`,
слушает `msg`, вызывает DeepSeek API, отвечает `msg`.

## Релизы

Последний релиз: [v1.0.0](https://github.com/roman-laptev/tiho-bot/releases/latest)
— бинарник `tiho-bot_1.0.0_linux_amd64`, `install.sh`, SHA256-суммы.

Установка (Linux amd64; сервер «Тихий» уже должен работать — см.
[tiho-server](https://github.com/roman-laptev/tiho-server)):

    curl -fLO https://github.com/roman-laptev/tiho-bot/releases/latest/download/install.sh
    chmod +x install.sh
    sudo ./install.sh

Скрипт ставит бинарник, создаёт systemd-юнит и конфиг. Подробно —
[INSTALL.md](INSTALL.md).

## E2E-шифрование

Бот — равноправный участник E2E (libsignal, PQXDH = X3DH + Kyber1024):

- после `auth_ok` публикует свой pre-key bundle (`POST /keys`);
- работает и в 1:1, и в группах: принимает SKDM от участников, хранит их
  sender keys и рассылает свой SKDM (с дедупом на участника, окно 2 с);
- по кадру `key_request` сбрасывает сессию с собеседником и переопубликовывает
  bundle (следующее сообщение установит новую сессию через X3DH);
- `unknown chain id` (SKDM ещё не дошёл) → буфер `pendingGroup` (TTL 16 с,
  ≤16 на отправителя), расшифровка после SKDM или выброс с логом;
  `no sender key state` → `key_request` с кулдауном 3 с;
- ключи хранятся ТОЛЬКО в памяти: при рестарте генерируются новые. Клиент
  распознаёт бота (`DeepSeek`) и принимает новый identity автоматически;
  для людей TOFU-диалог подтверждения сохраняется.

## Конфиг

`config.json` (не коммитится, см. `config.example.json`):

- `ws_url` — WebSocket сервера
- `token` — пароль бота на **вашем** сервере (из `server/users.json`, `client_id: "DeepSeek"`)
- `deepseek_api_key` — ключ DeepSeek API (`sk-...`, с platform.deepseek.com)
- `deepseek_base_url` — `https://api.deepseek.com`
- `model` — модель (`deepseek-flash` — дешёвая/быстрая)
- `system_prompt` — системный промпт
- `memory_messages` — сколько последних сообщений помнить (контекст), по умолчанию 32
- `request_timeout_sec` — таймаут запроса к DeepSeek, по умолчанию 10
- `web_search_enabled` — подмешивать результаты веб-поиска DeepSeek в ответ
  (в примере — `true`)

## Запуск

    cp config.example.json config.json   # вставить sk-... в deepseek_api_key
    go mod tidy
    go run .

Сервер (`../server`) должен быть запущен, Redis — тоже (для offline-буфера).

## Чат «с чистого листа»

Бот хранит историю в памяти (`map[chatId][]message`). Чтобы начать заново —
перезапустите бота (`Ctrl+C`, `go run .`) или отправьте в чат команду `/reset`:
она очищает контекст только этого чата (работает и в 1:1, и в группах).

## Тесты

    go test ./...

10 тестов: `handle_test.go` (обработка кадров, `/reset`, кулдаун
`key_request`, буфер `pendingGroup`) и `signal_test.go` (сессии, TOFU).
