#!/bin/sh
# Установка RedNetLine Panel (репозиторий v1psme/RNLPanel, бывш. RNKeenPanel / masterdns-ui) на роутер Keenetic/Netcraze с Entware.
#   curl -4fsSL https://github.com/v1psme/RNLPanel/releases/latest/download/install.sh | sh
#   ... | sh -s uninstall     — удалить панель (MasterDNS и его настройки остаются)
set -e
REPO="${REPO:-v1psme/RNLPanel}"
BIN=/opt/sbin/masterdns-ui
INIT=/opt/etc/init.d/S98masterdns-ui
PORT=2223

[ -d /opt/etc/init.d ] || { echo "Нужен Entware (/opt). Установите его на роутер и повторите."; exit 1; }

if [ "$1" = uninstall ]; then
    [ -x $INIT ] && $INIT stop || true
    rm -f $INIT $BIN
    echo "Панель удалена. MasterDNS (/opt/sbin/masterdns-client, /opt/etc/masterdns) не тронут."
    exit 0
fi

ARCH=$(opkg print-architecture 2>/dev/null | awk '$1=="arch" && $2!="all" {print $2}' | head -1)
case "$ARCH" in
    aarch64*) A=arm64 ;;
    mipsel*)  A=mipsle ;;
    mips*)    A=mips ;;
    armv7*)   A=arm ;;
    *) case "$(uname -m)" in aarch64) A=arm64 ;; armv7*) A=arm ;; *) echo "Неизвестная архитектура: ${ARCH:-$(uname -m)}"; exit 1 ;; esac ;;
esac

# Без DNS на роутере curl скажет только «Could not resolve host» — проверяем заранее и объясняем.
rc=0; curl -4 -s -o /dev/null --max-time 20 https://github.com || rc=$?
if [ "$rc" = 6 ]; then
    echo "Роутер не может найти адрес github.com — на нём не работает DNS."
    echo "Проверьте в веб-интерфейсе Keenetic: «Интернет» → подключение к провайдеру → DNS-серверы"
    echo "(или «Сетевые правила» → «Интернет-фильтр» / DNS-прокси). Быстрая временная правка:"
    echo "  echo 'nameserver 8.8.8.8' >> /etc/resolv.conf"
    echo "и запустите установку ещё раз."
    exit 1
elif [ "$rc" != 0 ] && [ "$rc" != 22 ]; then
    echo "Нет доступа к github.com (curl, код $rc). Проверьте интернет на роутере и повторите."
    exit 1
fi

URL=https://github.com/$REPO/releases/latest/download
TMP=/opt/tmp/masterdns-ui.$$; mkdir -p /opt/tmp
echo "Скачиваю панель для $A..."
# Сразу после выхода релиза файлы ещё догружаются на GitHub — при несовпадении пробуем снова (до 4 раз, раз в 20 с).
ok=0
for try in 1 2 3 4; do
    if curl -4fsSL -o $TMP "$URL/masterdns-ui-linux-$A"; then
        if command -v sha256sum >/dev/null 2>&1; then GOT=$(sha256sum $TMP | awk '{print $1}')
        elif command -v openssl >/dev/null 2>&1; then GOT=$(openssl dgst -sha256 $TMP | awk '{print $NF}')
        else echo "Нет sha256sum — проверить файл нечем. Установите: opkg install coreutils-sha256sum"; rm -f $TMP; exit 1; fi
        SUM=$(curl -4fsSL "$URL/SHA256SUMS" | awk -v f="masterdns-ui-linux-$A" '$2==f || $2=="*"f {print $1}')
        if [ -n "$SUM" ] && [ "$GOT" = "$SUM" ]; then ok=1; break; fi
        echo "Контрольная сумма пока не совпала (релиз мог ещё загружаться) — повтор через 20 с ($try/4)"
    else
        echo "Не удалось скачать — повтор через 20 с ($try/4)"
    fi
    [ $try -lt 4 ] && sleep 20
done
[ $ok = 1 ] || { echo "Не удалось скачать панель с проверенной контрольной суммой — не устанавливаю"; rm -f $TMP; exit 1; }
chmod 755 $TMP
$TMP -version >/dev/null 2>&1 || { echo "Бинарник не запускается на этом роутере"; rm -f $TMP; exit 1; }
[ -x $INIT ] && $INIT stop >/dev/null 2>&1 || true
mv $TMP $BIN

cat > $INIT <<'EOS'
#!/bin/sh
# Веб-панель MasterDNS: http://<IP роутера>:2223
BIN=/opt/sbin/masterdns-ui; LOG=/opt/var/log/masterdns-ui.log; PIDF=/var/run/masterdns-ui-loop.pid
loop() { while :; do $BIN >>$LOG 2>&1; tail -n 200 $LOG > $LOG.t 2>/dev/null && mv $LOG.t $LOG; sleep 5; done; }
case "$1" in
  start)   [ -f $PIDF ] && kill -0 $(cat $PIDF) 2>/dev/null && { echo "masterdns-ui running"; exit 0; }
           sleep 3; ( loop ) </dev/null >/dev/null 2>&1 & echo $! > $PIDF; echo "masterdns-ui started" ;;
  stop)    [ -f $PIDF ] && kill $(cat $PIDF) 2>/dev/null; rm -f $PIDF; killall masterdns-ui 2>/dev/null; echo "masterdns-ui stopped" ;;
  restart) $0 stop; sleep 1; $0 start ;;
  status)  pidof masterdns-ui >/dev/null && echo "alive $(pidof masterdns-ui)" || echo dead ;;
esac
EOS
chmod 755 $INIT
mkdir -p /opt/var/log
$INIT start </dev/null >/dev/null 2>&1
IP=$(ip -4 addr show br0 2>/dev/null | awk '/inet /{sub(/\/.*/,"",$2); print $2; exit}')
echo "Готово: $($BIN -version). Откройте http://${IP:-<IP роутера>}:$PORT"
if grep -q '"requireLogin":true' /opt/etc/masterdns/ui.json 2>/dev/null; then
    echo "Вход — логин и пароль администратора роутера."
else
    echo "Панель открывается без пароля из домашней сети. Вход по паролю включается в «Настройки панели»."
fi
if [ ! -x /opt/sbin/masterdns-client ]; then
    echo "В панели: «Установить MasterDNS», затем вставьте ссылку из личного кабинета."
elif [ ! -s /opt/etc/masterdns/client_config.toml ]; then
    echo "В панели: вставьте ссылку из личного кабинета."
fi
