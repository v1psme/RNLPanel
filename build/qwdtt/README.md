# Сборка клиента qwdtt

Клиент qwdtt для роутеров собирается в CI этого репозитория из апстрима
[SpaceNeuroX/proxy-turn-vk-android](https://github.com/SpaceNeuroX/proxy-turn-vk-android), каталог `go_client`
(лицензия GPL-3.0; исходники — по тегу и коммиту, указанным в `.github/workflows/release.yml` и в описании релиза).

В апстриме у `go_client` нет `go.sum`, поэтому здесь лежат `go.mod`/`go.sum`, полученные `go mod tidy`,
чтобы сборка была воспроизводимой. Кода апстрима мы не меняем.

Обновить версию: поменять `QWDTT_TAG` и `QWDTT_COMMIT` в workflow, заново получить `go.mod`/`go.sum`
(`go mod tidy` в `go_client` нового тега) и проверить совместимость с сервером на amster до релиза.
