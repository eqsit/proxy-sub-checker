# Proxy Sub RU

Go-чекер собирает публичные списки на Vyrex и публикует только прокси, через которые Telegram DC 2 ответил на `help.getConfig`. `check_ms` включает открытие транспорта и ответ Telegram. `ping_ms` измеряет отдельный MTProto ping после соединения. Страна определяется по IP прокси на Vyrex с помощью [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite). Для WebProxy checker читает конфигурацию моста из HTML и открывает HTTPS или WebSocket самостоятельно. JavaScript страницы не исполняется.

[Список](https://eqsit.github.io/proxy-sub-checker/) · [JSON](https://raw.githubusercontent.com/eqsit/proxy-sub-checker/refs/heads/feed/proxies.json) · [Плагин](https://github.com/eqsit/proxy-sub-checker/blob/main/proxy_sub.plugin)

`systemd` запускает проверку каждые 5 минут. Лимит составляет 1 000 кандидатов из `sources.txt` за прогон, максимум 12 WebProxy. Работают до восьми MTProto-проверок и двух WebProxy-проверок одновременно. Сборщик берёт MTProto и WebProxy из списка [theakres](https://github.com/theakres/Proxy) и MTProto из списка [Chumbayoumba](https://github.com/Chumbayoumba/free-telegram-proxy-russia-2026). Текущие списки проверяются целиком за один прогон. Ключ дата-центра Telegram хранится локально с правами `0600` и используется для новых соединений. Общий лимит трафика приложения — 800 кБ/с. Отдельный `oneshot` отправляет снимок в ветку `feed` через ключ репозитория. Плагин и веб-страница скрывают записи старше 20 минут. При ошибке загрузки плагин сохраняет предыдущий список. Каждые 24 часа плагин обновляет импорт по настройкам, когда запущен exteraGram. Для фильтра по пингу доступны подборки из 10, 25, 50 или 100 прокси. При успешном обновлении удаляются собственные записи, которые исчезли из полного JSON.

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o checker .
./checker -sources sources.txt -output /tmp/proxy-check.json -limit 16 -workers 2 -sample
```

На сервере файлы приложения лежат в `/opt/proxy-sub-checker`. Для запуска нужны отдельные системные пользователи `proxy-sub-checker` и `proxy-sub-publisher`, ключ в `/etc/proxy-sub-checker/deploy-key` и запись GitHub SSH host key в `/opt/proxy-sub-checker/github-known-hosts`. Юниты находятся в `deploy/`.
