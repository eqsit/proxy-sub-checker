# Proxy Sub RU

Плагин для exteraGram напрямую загружает MTProto и WebProxy из списка [theakres](https://github.com/theakres/Proxy) и MTProto из списка [Chumbayoumba](https://github.com/Chumbayoumba/free-telegram-proxy-russia-2026).

[Скачать плагин](https://raw.githubusercontent.com/eqsit/proxy-sub-checker/main/proxy_sub.plugin)

В настройках доступны фильтры по стране и протоколу. По умолчанию плагин импортирует все записи и обновляет их каждые 3 часа, пока exteraGram запущен. После успешной загрузки обеих лент удаляются добавленные плагином прокси, которые исчезли из обоих списков. При частичной загрузке плагин добавляет доступные записи и откладывает очистку.

## Серверный чекер

Go-чекер на Vyrex приостановлен. Его конфигурация и история публикаций сохранены. Тестовый прогон можно запустить локально.

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o checker .
./checker -sources sources.txt -output /tmp/proxy-check.json -limit 16 -workers 2 -sample
```

На сервере файлы приложения лежат в `/opt/proxy-sub-checker`. Для запуска нужны отдельные системные пользователи `proxy-sub-checker` и `proxy-sub-publisher`, ключ в `/etc/proxy-sub-checker/deploy-key` и запись GitHub SSH host key в `/opt/proxy-sub-checker/github-known-hosts`. Юниты находятся в `deploy/`.
