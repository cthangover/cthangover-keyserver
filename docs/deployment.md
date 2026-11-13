# Развёртывание на Linux

Ниже — один серверный процесс, SQLite на локальном диске и nginx на том же
хосте. Публичный адрес в примерах — `https://mods.example.com`; замените его
во всех файлах. Подготовьте DNS, сертификат для этого имени и доступ с клиента
на TCP 443. Go нужен на машине сборки; готовому серверу он не нужен.

Шаблоны из `deploy/` надо адаптировать и проверить на своей ОС. В рамках
проверки исходников они не устанавливаются и не публикуют сервис.

## 1. Собрать и подготовить ключи

На машине сборки с Go версии из `go.mod` или новее:

```sh
sh scripts/check.sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o keyserver ./cmd/keyserver
CGO_ENABLED=0 go build -trimpath -o keyissuer ./cmd/keyissuer
```

`keyserver` — Linux amd64. `keyissuer` собирается для текущей ОС и остаётся
у владельца. В Windows [build.bat](../build.bat) сразу создаёт Linux-сервер
и Windows EXE. Он использует `GOTOOLCHAIN=auto`, если переменная не задана:
Go скачает версию из `go.mod` с проверкой через базу контрольных сумм.
Явные `GOTOOLCHAIN` и `KEYSERVER_GO` сохраняются. В скриптах и CI вызывайте
`build.bat --no-pause` (или задайте `KEYSERVER_NO_PAUSE=1`); прямой запуск из
Проводника оставляет окно открытым после успеха и ошибки.
Для Linux ARM64 замените `GOARCH=amd64` на `arm64`.

На доверенном компьютере владельца, вне публичного сервера:

```sh
umask 077
./keyissuer init --out keys --audience my-private-catalog
./keyissuer issue --issuer keys/issuer.json --user alice --sections product_story \
  --expires 2027-12-31T23:59:59Z --out private/alice.token
```

Без `--expires` право постоянно до отзыва. Папка `keys` должна быть новой.
Передайте на сервер **только** `keys/server.json` и
`private/alice.token.record.json`. `issuer.json` сохраняйте офлайн с отдельной
резервной копией; `alice.token` передайте лично пользователю. Не публикуйте
даже тестовые master-файлы как часть репозитория.

## 2. Разложить файлы и настроить права

Следующие команды выполняет администратор Linux. Имена `keyserver`, `server.json`
и `alice.token.record.json` здесь обозначают уже доставленные файлы.

```sh
sudo useradd --system --user-group --home-dir /var/lib/cthangover-keyserver \
  --shell /usr/sbin/nologin cthangover-keyserver
sudo install -d -o root -g root -m 0755 /opt/cthangover-keyserver
sudo install -o root -g root -m 0755 keyserver /opt/cthangover-keyserver/keyserver
sudo install -d -o root -g cthangover-keyserver -m 0750 /etc/cthangover-keyserver
sudo install -o root -g cthangover-keyserver -m 0640 server.json /etc/cthangover-keyserver/server.json
sudo install -d -o cthangover-keyserver -g cthangover-keyserver -m 0700 /var/lib/cthangover-keyserver
sudo install -d -o root -g cthangover-keyserver -m 0750 /srv/cthangover-keyserver
sudo install -d -o root -g cthangover-keyserver -m 0750 /srv/cthangover-keyserver/archives
sudo install -d -o cthangover-keyserver -g cthangover-keyserver -m 0700 /srv/cthangover-keyserver/archives/uploads
sudo install -d -o cthangover-keyserver -g cthangover-keyserver -m 0700 /srv/cthangover-keyserver/archives/snapshots
sudo install -d -o cthangover-keyserver -g cthangover-keyserver -m 0700 /srv/cthangover-keyserver/mods
```

Если системный пользователь уже существует, создавать его заново не нужно.
Не помещайте эти каталоги под nginx document root. Бинарник, ключи и архивы
принадлежат администратору; сервис читает их, но не может изменять. Для записи доступны `/var/lib/cthangover-keyserver` (SQLite/WAL/SHM) и
`/srv/cthangover-keyserver/archives/uploads` (исходные сетевые архивы),
`/srv/cthangover-keyserver/archives/snapshots` (неизменяемые снимки релизов) и
`/srv/cthangover-keyserver/mods` (папки раздел/мод/версия для WinSCP и mod_manager).
Обновите unit и nginx из `deploy/`: новые маршруты `/v1/publishing` и
`/v1/uploads`, `/v1/sections` обязательны для публикации из игры. `/v1/uploads` допускает тело
до 201 МиБ (архив до 200 МиБ) и ждёт следующий пакет до 120 с: медленная связь не обрывается,
зависшая продолжается с сохранённого места. Импортированные архивы остаются read-only.
SQLite не размещайте на сетевой файловой системе.

## 3. Импортировать доступ и каталог

Регистрацию можно доставить во временный закрытый каталог, читаемый сервисным
пользователем. В примере это `/var/lib/cthangover-keyserver/import/`:

```sh
sudo install -d -o cthangover-keyserver -g cthangover-keyserver -m 0700 /var/lib/cthangover-keyserver/import
sudo install -o cthangover-keyserver -g cthangover-keyserver -m 0600 alice.token.record.json /var/lib/cthangover-keyserver/import/alice.record.json
sudo -u cthangover-keyserver /opt/cthangover-keyserver/keyserver import \
  --db /var/lib/cthangover-keyserver/keys.db \
  --keys /etc/cthangover-keyserver/server.json \
  --record /var/lib/cthangover-keyserver/import/alice.record.json
```

Подготовьте реальный ZIP/7z мода через экспорт игры. Публикуйте каждый релиз
новым именем; не заменяйте содержимое ранее импортированного пути.

```sh
sudo install -o root -g cthangover-keyserver -m 0640 story-v1.7z /srv/cthangover-keyserver/archives/story-v1.7z
sha256sum story-v1.7z
```

В источнике JSON укажите реальный SHA-256. Сохраните DTO экспорта игры,
поместите его в `sections[].mods` разрешённого раздела `product_story`,
а в `downloads` замените `urls` на `file_ids`. Минимальный источник:

```json
{
  "sections": [{
    "id": "product_story",
    "mods": [{
      "id": "private_story_pack",
      "name": "Private story",
      "version": "1.0.0",
      "categories": ["story"],
      "downloads": [{"version": "1.0.0", "file_ids": ["story-v1"]}]
    }],
    "collections": []
  }],
  "files": [{
    "id": "story-v1",
    "path": "story-v1.7z",
    "name": "story-v1.7z",
    "sha256": "REPLACE_WITH_64_HEX_CHARACTERS"
  }]
}
```

Это шаблон: импорт отклонит условный хеш. ID мода должен совпадать с manifest
в архиве; добавьте `install_sha256` из экспорта, чтобы клиент проверял также
распакованный результат. Широкий раздел открывает все его текущие и будущие
моды; для отдельных продуктов выдавайте узкие разделы.

Доставьте источник как `/var/lib/cthangover-keyserver/import/catalog-source.json`
с владельцем сервиса и mode 0600, затем:

```sh
sudo -u cthangover-keyserver /opt/cthangover-keyserver/keyserver import-catalog \
  --db /var/lib/cthangover-keyserver/keys.db \
  --file /var/lib/cthangover-keyserver/import/catalog-source.json \
  --files-root /srv/cthangover-keyserver/archives
```

Импорт проверяет файлы и заменяет весь каталог одной транзакцией. Отзывы не
сбрасываются повторным импортом регистрации. Перезапуск для новых записей
не нужен. Сохраняйте административный источник и историю релизов отдельно:
SQLite содержит рабочие данные, но не заменяет исходный процесс публикации.

## 4. Установить systemd unit

В [deploy/cthangover-keyserver.service](../deploy/cthangover-keyserver.service)
замените `mods.example.com`, затем:

```sh
sudo install -m 0644 deploy/cthangover-keyserver.service /etc/systemd/system/cthangover-keyserver.service
sudo systemd-analyze verify /etc/systemd/system/cthangover-keyserver.service
sudo systemctl daemon-reload
sudo systemctl enable --now cthangover-keyserver
sudo systemctl status cthangover-keyserver
sudo journalctl -u cthangover-keyserver -n 50 --no-pager
```

Unit использует loopback HTTP за HTTPS-прокси. Запрос напрямую к backend без
доверенных forwarding-заголовков закономерно получает `https_required`.
Флаг `--insecure-local-http` в production не нужен.

## 5. Настроить nginx и TLS

Установите [общие proxy-директивы](../deploy/nginx-proxy.conf.example) как
`/etc/nginx/cthangover-keyserver-proxy.conf`. Адаптируйте
[vhost](../deploy/nginx.conf.example) и подключите его внутри nginx `http {}`.
В нём уже должны существовать действительные файлы сертификата и ключа.

```sh
sudo install -m 0644 deploy/nginx-proxy.conf.example /etc/nginx/cthangover-keyserver-proxy.conf
# Установите адаптированный vhost способом, принятым в вашей ОС.
sudo nginx -t
sudo systemctl reload nginx
```

Прокси перезаписывает `X-Real-IP`/`X-Forwarded-Proto`, пропускает Authorization,
отключает кэш, буферизацию архивов на диск и логи с секретными URL. Error log
этого vhost направлен в `/dev/null`: nginx тоже способен включать request URI
в сообщения об ошибках. Если нужна диагностика запросов, внедрите редактирование
секретов перед записью; не включайте обычный access/debug log на реальных ключах.
WAF/CDN/APM и внешние логи требуют такой же политики.

Пример предполагает, что nginx — публичная точка входа. При добавлении CDN
не доверяйте его входящему `X-Real-IP` без отдельной проверки IP доверенного
посредника. Нельзя проксировать `/private`, `keys`, SQLite или корень архивов
через `root`/`alias`.

**Политика TLS:** unit за прокси не задаёт группы обмена публичного nginx.
Шаблон задаёт TLS 1.3, но не обещает постквантовый обмен. Его настройка зависит
от nginx/OpenSSL и должна быть проверена с целевым клиентом. Вариант прямого
TLS сервера из [руководства](manual.md#запуск) допускает только `X25519MLKEM768`; на некоторых клиентах
Godot/.NET/ОС такой обмен может быть недоступен. HTTP-интеграционные тесты этого
не проверяют. Не отключайте проверку сертификата ради совместимости.

## 6. Проверить снаружи и подключить игру

```sh
curl --fail --silent --show-error https://mods.example.com/v1/catalog
```

Без Bearer ожидается `{"catalog":{"version":1},"mods":[],"collections":[]}`.
Затем проверьте авторизованную установку через интерфейс игры по
[инструкции mod_manager](mod-manager.md). Так не требуется вставлять токен
в командную строку или историю shell. Проверьте, что архив скачивается только
по выданной ссылке, а произвольный `/v1/download/unknown` возвращает 404.

Анонимный health probe получает пустой каталог и считается отказом: 101 отказ
за минуту с одного IP даёт бан. Мониторинг раз в минуту оставляет большой
запас. Запросы игроков с действующими ключами отказами не считаются. Отдельного
`/health` API нет.

## Обновление, отзыв, восстановление

Новый релиз: новый файл и путь → SHA-256 → обновить источник → `import-catalog`.
Старые файлы храните как минимум до истечения последних разрешений. Удаление
записи из каталога не отзывает ранее выданную ссылку; для экстренного закрытия
отзовите соответствующие ключи или остановите сервис.

```sh
sudo -u cthangover-keyserver /opt/cthangover-keyserver/keyserver revoke \
  --db /var/lib/cthangover-keyserver/keys.db --hash HASH_FROM_RECORD
sudo -u cthangover-keyserver /opt/cthangover-keyserver/keyserver unban \
  --db /var/lib/cthangover-keyserver/keys.db --ip 203.0.113.5
```

Отзыв запрещает новые запросы загрузки, включая Range. Уже начатая передача
может продолжаться до write deadline. При утечке токена выдайте новый, импортируйте
его регистрацию, отзовите старый и попросите пользователя заменить ключ в игре.

Для резервной копии проще остановить сервис **и административные записи**,
затем скопировать SQLite вместе с существующими `-wal`/`-shm`, `server.json`,
исходник каталога и неизменяемые архивы в закрытое хранилище. Не копируйте только
основной `.db` во время записи. Для online backup нужен SQLite backup API или
согласованный snapshot. Офлайн `issuer.json` резервируется отдельно.

Восстанавливайте файлы с правильными владельцами и правами до запуска сервиса.
Откат старой БД может отменить более поздние отзывы: сверяйте независимый журнал
административных отзывов и применяйте их до открытия доступа. После восстановления
обязательно проверьте отозванный и действующий ключи. Часы сервера должны быть
синхронизированы, иначе сроки доступа будут неверными.

При ротации создайте новую master-пару офлайн, доставьте только новый серверный
файл, импортируйте новые регистрации с ним. В unit временно укажите
`--keys /etc/cthangover-keyserver/server.json,/etc/cthangover-keyserver/server-new.json`
и перезапустите сервис. Старый серверный ключ удаляйте из доверенных только
после перевыпуска нужных доступов; при его удалении старые токены и ссылки
перестают работать. `issuer.json` в unit никогда не используется.

## Диагностика

| Симптом | Что проверить |
|---|---|
| Пустой каталог | Регистрация импортирована? Совпадают master-пара, audience и раздел? Не истёк/отозван ли ключ? |
| 400 `https_required` | Прокси перезаписывает заголовки? Его TCP peer входит в `--trusted-proxies`? |
| 429 `ip_blocked` | Частота обновлений, общий NAT, ошибочная передача одного IP за всех |
| 503 | Журнал сервиса, права SQLite, свободный диск, блокировки БД или общий предел загрузок |
| 404 загрузки | Обновить каталог; проверить отзыв, срок, путь/размер и доступность архива |
| Ошибка SHA-256 в игре | Файл заменили после импорта либо неверен экспорт; восстановить неизменяемый релиз |
| TLS не подключается | Сертификат/имя, TLS 1.3, поддержка групп обмена на целевой ОС |
| Импорт запрещает прежний путь | Верните старые байты на прежний путь, новый релиз публикуйте отдельно |

Не прикладывайте токены и полные временные URL к публичным отчётам.

## Доступ для авторов

Выпускайте ключ с `--author-id <постоянный-id>` и импортируйте регистрацию.
Повторно используйте тот же ID при продлении и смене master-пары. Ключи без
этого параметра сохраняют прежний доступ для чтения. Для уже импортированных
модов локально выполните `keyserver assign-author --db <db> --id <mod-id>
--author-id <id>`. Подробности — [публикация модов](manual.md#публикация-авторских-модов).
Сохраняйте в резервной копии БД вместе с `mod_owners` и все исторические файлы,
включая `archives/uploads`; старые временные ссылки могут ссылаться на них.

## Автоматический каталог WinSCP

Обновлённый systemd unit использует `--storage-root /srv/cthangover-keyserver/mods`.
Кладите туда раздел/мод/версия с файлами мода или готовым ZIP/7z: сервер индексирует
папки без `import-catalog`. Для разрешений используйте маски `rpg_*`, `novel_?`;
для ключа администратора — `keyissuer issue --admin`. Конкретные команды,
`.owner.json`, `.release.json` и правила безопасной передачи больших папок —
в разделе [хранилища](manual.md#хранилище-модов-и-загрузка-через-winscp).

Не удаляйте исторические snapshots, пока могут действовать выданные ссылки.
Копируйте БД, storage-root и весь files-root. Пример nginx оставляет до 330 секунд
на upstream-ответ/передачу: это покрывает серверный лимит пяти минут на загрузку
архива. Изменение конфигурации и перезапуск существующего сервиса выполняются
администратором; примеры сами ничего не развёртывают.

Категории — произвольные строки, например `"categories": ["RPG", "Weap ons! 世界"]`.
Клиент сохраняет авторский регистр, обрезает пробелы по краям, игнорирует пустые строки и убирает дубли без учёта регистра (`OrdinalIgnoreCase`).
Первое название — основное, пустой массив означает `other`. Неизвестных или неверных названий нет; ограничений длины и количества в клиенте нет.
Фильтр показывает все встречающиеся категории по алфавиту отображаемого названия, `other` последняя, без сворачивания.
Перевод задаётся ключом `mod_category/<название>`; без него показывается первое авторское написание.

Keyserver защищает только границы недоверенного JSON-ввода: массив до 32 строк, до 64 символов Unicode в строке, без управляющих символов.
Превышение этих технических пределов или нестроковый JSON-элемент отклоняются с сообщением о типе/лимите ввода.
Старое поле `category` для новых публикаций и импорта не принимается; формат — только `categories`.
Ошибочный тип поля — ошибка записи; игра пропускает только такую запись каталога, не скрывая остальные моды.

Categories are arbitrary authored strings, e.g. `"categories": ["RPG", "Weap ons! 世界"]`.
The client trims whitespace, ignores empty strings and deduplicates with `OrdinalIgnoreCase`, preserving first spelling and order.
There is no client count/length limit and no unknown-name validation. The first name is primary; an empty list displays as `other`.
All actual categories appear in alphabetical display-name order, with Other last and no collapsed tail.
`mod_category/<name>` supplies a translation; untranslated names retain their first authored spelling.
The server only bounds untrusted JSON input: at most 32 strings, at most 64 Unicode characters per string, without control characters.
Type/limit failures are input errors, not judgments about category names. A catalog record with a JSON type error is skipped individually by the game.
