# gh-heatmap backend

Инлайн-бот связки **Telegram ↔ GitHub** для плагина `gh_heatmap`. Ни HTTP, ни токенов: плагин
спрашивает бота через `messages.getInlineBotResults`, бот отвечает одной строкой.

## Протокол

| запрос | ответ |
|---|---|
| `l` | `code <user_code> <verification_uri>` · `err already` · `err ratelimit` · `err github` · `err disabled` — повторный `l` отдаёт ту же пару, пока не истекла |
| `c` | `login <login>` · `pending` · `err none` · `err expired` · `err taken` · `err ratelimit` · `err github` |
| `u <tg_id>` | `login <login>` · `none` — спрашивать может кто угодно; только id пользователей (`> 0`) |
| `d` | `deleted` · `err none` |

`err db` — сбой базы (возможен в любой команде), `err id` — кривой аргумент `u`.

Владение GitHub подтверждается OAuth device flow: код вводится на github.com/login/device, токен
не сохраняется. Логин бот забирает у GitHub (`GET /user` по этому токену), а не из запроса.

Плагин добавляет к каждой команде одноразовый хвост (`c 1732460000123`), а бот читает только первый
аргумент. Это обход кеша инлайн-ответов Telegram: без него повторный `c` мог вернуться из кеша, не
дойдя до бота.

`l` идемпотентен: пока заявка жива и логин тот же, второй вызов не запускает новый device flow —
иначе каждый повтор обесценивал бы только что введённый код и бот вечно отвечал `pending`.
Ссылка отдаётся ровно такой, какую вернул GitHub: страница `login/device` query-параметр с кодом не
подставляет, поэтому код плагин показывает отдельно (и копирует в буфер).

Проверка ника не нужна и невозможна: привязывается ровно тот аккаунт, который ввёл код. После
подтверждения бот получает токен, спрашивает `GET /user` и сохраняет настоящий логин владельца.

Токен на сервере не нужен. Нужен OAuth App с включённым **Device flow** (Settings → Developer
settings → OAuth Apps): его публичный `GITHUB_CLIENT_ID` живёт в `.env` и в плагин не попадает.
Раньше здесь требовался classic PAT для проверки ников — эта проверка удалена вместе с ручным вводом.

## Запуск

```bash
go build -o ghheatmapd ./cmd/ghheatmapd
cp .env.example .env    # и заполнить
./ghheatmapd
```

Либо те же значения руками:

```bash
BOT_TOKEN=123456:AA...        # @BotFather, включить /setinline
DB_PEPPER=<hex 64>            # openssl rand -hex 32; ключ HMAC + AES-GCM, без него бот не стартует
GITHUB_CLIENT_ID=Iv1...       # OAuth App с включённым Device flow
DB_PATH=/var/lib/gh-heatmap/gh-heatmap.db
./ghheatmapd
```

`.env` читается из рабочего каталога (или из `ENV_FILE=/путь/к/файлу`), поддерживает `export`,
кавычки и комментарии `#`. **Реальное окружение главнее файла** — переменные, уже заданные в shell,
не перетираются. Без `GITHUB_CLIENT_ID` бот отвечает `err disabled`, без `DB_PEPPER` не стартует вовсе.

Зависимости: `telego` (Bot API), `modernc.org/sqlite`, стандартный `net/http` для GitHub.

## База

```sql
users(tg_hmac BLOB PRIMARY KEY, login_hmac BLOB, login_enc BLOB, state TEXT,
      device_enc BLOB, user_code_enc BLOB, verify_uri TEXT, poll_interval INTEGER,
      next_poll INTEGER, code_expires INTEGER, verified_at INTEGER)
```

`pending` живёт 15 минут, `verified` — до `/d`. Открытого текста нет: Telegram ID хранится как
HMAC-SHA256, логин и коды device flow — под AES-256-GCM; ключи выводятся из `DB_PEPPER`, смена перца
делает старые записи нечитаемыми. Уникальность логина — частичный индекс по `login_hmac` (`WHERE
length(login_hmac) > 0`): незавершённых заявок сколько угодно, а один GitHub-логин принадлежит только
одной записи. Старая plaintext-схема (`tg_id`, `login`, `login_lower`, `UNIQUE login_lower`)
мигрируется автоматически, открытые строки в файл не пишутся.

## Проверки

```bash
go vet ./... && go test ./...
```

`internal/inline` покрыт тестами на протокол: привязка → pending → подтверждение, занятый логин,
открытый `u` для любого аккаунта, отвязка, истечение заявки, игнорирование старого `l <login>`.
`internal/store` проверяет миграцию старой схемы с `UNIQUE login_lower` на частичный индекс
и что открытых строк в файле базы не остаётся.

## Переезд на Debian-машину

Бот работает на long polling: портов не слушает, входящий трафик не нужен — только исходящий до
`api.telegram.org`, `github.com` и `api.github.com`.

### 1. Сборка под Linux

Готовые статические бинарники лежат в `dist/` (`amd64`, `arm64`). Пересобрать:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"   -o dist/ghheatmapd-linux-amd64 ./cmd/ghheatmapd
```

CGO не нужен: SQLite — `modernc.org/sqlite`, бинарник статический.

### 2. Установка

```bash
sudo useradd -r -s /usr/sbin/nologin -d /opt/gh-heatmap gh-heatmap
sudo install -d -o gh-heatmap -g gh-heatmap /opt/gh-heatmap
sudo install -m 755 dist/ghheatmapd-linux-amd64 /opt/gh-heatmap/ghheatmapd
# .env и база — обязательно вместе с .db, иначе привязки потеряются
sudo cp .env /opt/gh-heatmap/.env
sudo cp gh-heatmap.db gh-heatmap.db-wal gh-heatmap.db-shm /opt/gh-heatmap/ 2>/dev/null
sudo chown -R gh-heatmap:gh-heatmap /opt/gh-heatmap
sudo chmod 600 /opt/gh-heatmap/.env
```

### 3. systemd

```bash
sudo cp deploy/gh-heatmap.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gh-heatmap
journalctl -u gh-heatmap -f
```

`.env` читается самим ботом из рабочей папки, поэтому `EnvironmentFile` в юните не нужен (systemd
не понимает `export` и inline-`#`, наш парсер понимает). Успешный старт:

```
level=INFO msg=config env_file=.env env_keys=3 ...
```
