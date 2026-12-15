#!/bin/sh
# rn-watchdog-version: 3
# proxy-watchdog v2 — сторож Proxy-соединений Keenetic (ProxyN, SOCKS5/HTTP).
#
# Keenetic считает Proxy-соединение «подключённым», пока отвечает порт upstream (обычно локальный
# xray/sing-box/клиент на 127.0.0.1), даже если канал за ним мёртв. Политика тогда не переходит на
# следующий резерв. Сторож проверяет выход через каждый прокси и выключает/включает соединение.
#
# Раз в минуту (cron), для каждого ProxyN:
#  - выключен вручную (down без нашей метки) — не трогаем;
#  - нет интернета напрямую (ya.ru / vk.com) — пропуск, прокси не виноваты;
#  - проверка: GET generate_204 через прокси (cloudflare, затем gstatic), до 15 с, все прокси параллельно;
#  - FAIL_MAX неудач подряд — interface ProxyN down + метка; OK_MIN удач подряд у выключенного нами — up.
# Не выключает прокси, если в какой-то политике он единственный включённый канал (иначе клиенты без интернета).
# Прокси MasterDNS (upstream :18000) пропускается, если запущена masterdns-ui (будущее имя — rnkeenpanel) — за ним следит она.
# Исключения: /opt/etc/proxy-watchdog.conf, строка SKIP="Proxy0 Proxy5"
#
# Установка: /opt/sbin/proxy-watchdog.sh + cron "* * * * *"
# Ручная проверка: proxy-watchdog.sh -v        DRYRUN=1 — без действий (только журнал)

# Только IPv4: IPv6 самого роутера может уходить в Proxy-интерфейс (t2s, 48.1 03.12.2026) и виснуть.
curl() { command curl -4 "$@"; }
FAIL_MAX=${FAIL_MAX:-3}
OK_MIN=${OK_MIN:-2}
DRYRUN=${DRYRUN:-0}
LOGF=/opt/var/log/proxy-watchdog.log
STATE=/opt/var/run/proxy-watchdog      # метки «выключено нами» переживают перезапуск сторожа
TMP=/tmp/proxy-watchdog
VERBOSE=0; [ "$1" = "-v" ] && VERBOSE=1
SKIP=""; [ -f /opt/etc/proxy-watchdog.conf ] && . /opt/etc/proxy-watchdog.conf
mkdir -p "$STATE" "$TMP"

# один экземпляр
LOCK=$TMP/lock
mkdir "$LOCK" 2>/dev/null || { [ $(( $(date +%s) - $(stat -c %Y "$LOCK" 2>/dev/null || echo 0) )) -gt 300 ] && rm -rf "$LOCK"; exit 0; }
trap 'rm -rf "$LOCK"' EXIT

log() {   # $1 = err|notice|info, $2 = текст
    echo "$(date '+%Y-%m-%d %H:%M:%S') $2" >>"$LOGF"
    [ "$1" != info ] && logger -t proxy-watchdog -p "daemon.$1" "$2" 2>/dev/null
    [ "$VERBOSE" = 1 ] && echo "$2"
    tail -n 500 "$LOGF" >"$LOGF.tmp" 2>/dev/null && mv "$LOGF.tmp" "$LOGF"
}
online() {
    for u in https://ya.ru https://vk.com; do curl --noproxy '*' -s -m 8 -o /dev/null "$u" && return 0; done
    return 1
}
probe() {   # $1 = socks5|http, $2 = host:port → код 0, если выход есть
    case $1 in http) X="-x http://$2" ;; *) X="--socks5-hostname $2" ;; esac
    for u in http://cp.cloudflare.com/generate_204 http://www.gstatic.com/generate_204; do
        c=$(curl $X -s -m 15 -o /dev/null -w '%{http_code}' "$u" 2>/dev/null)
        [ "$c" = 204 ] || [ "$c" = 200 ] && return 0
    done
    return 1
}

RC=$(ndmc -c "show running-config" 2>/dev/null | sed 's/\x1b\[K//g')
# sole_in_policy ProxyN → 0, если есть политика, где кроме него нет ни одного включённого канала
sole_in_policy() {
    echo "$RC" | awk -v X="$1" '
        /^interface [A-Za-z0-9\/]+$/ { i=$2; st[i]="up"; next }
        i && ($1=="up" || $1=="down") && NF==1 { st[i]=$1 }
        /^!/ { i="" }
        /^ip policy / { p=$3; n[p]=0; has[p]=0 }
        p && /^ +permit global / { if ($3==X) has[p]=1; else m[p]=m[p]" "$3 }
        /^!/ { p="" }
        END { for (q in has) if (has[q]) { k=split(m[q],a," "); o=0
                for (j=1;j<=k;j++) if (st[a[j]]!="down") o++
                if (o==0) { print q; exit } } }' | grep -q .
}

# ProxyN: имя, протокол, upstream, up/down, описание
LIST=$(echo "$RC" | awk '
    /^interface Proxy[0-9]+$/ { n=$2; p="socks5"; u=""; s="up"; d=""; next }
    n && $1=="description" { $1=""; d=substr($0,2); gsub(/"/,"",d) }
    n && $1=="proxy" && $2=="protocol" { p=$3 }
    n && $1=="proxy" && $2=="upstream" { u=$3":"$4 }
    n && ($1=="up" || $1=="down") && NF==1 { s=$1 }
    n && /^!/ { if (u!="") print n, p, u, s, d; n="" }')
[ -n "$LIST" ] || { [ "$VERBOSE" = 1 ] && echo "Proxy-соединений нет"; exit 0; }

MDUI=0; { pidof masterdns-ui >/dev/null || pidof rnkeenpanel >/dev/null; } && MDUI=1
online || { [ "$VERBOSE" = 1 ] && echo "нет интернета напрямую — пропуск"; exit 0; }

# параллельные проверки (wait — в той же подоболочке, что и запуск)
echo "$LIST" | { while read -r n p u s d; do
    case " $SKIP " in *" $n "*) continue ;; esac
    [ "$MDUI" = 1 ] && [ "${u##*:}" = 18000 ] && continue
    [ "$s" = down ] && [ ! -f "$STATE/$n.down" ] && continue
    ( probe "$p" "$u" && echo ok > "$TMP/$n.res" || echo fail > "$TMP/$n.res" ) &
done; wait; }

echo "$LIST" | while read -r n p u s d; do
    [ -f "$TMP/$n.res" ] || continue
    r=$(cat "$TMP/$n.res"); rm -f "$TMP/$n.res"
    name="$n${d:+ «$d»}"
    if [ "$r" = ok ]; then
        echo 0 > "$TMP/$n.fails"
        oks=$(( $(cat "$TMP/$n.oks" 2>/dev/null || echo 0) + 1 )); echo $oks > "$TMP/$n.oks"
        [ "$VERBOSE" = 1 ] && echo "$name ($u): OK"
        if [ "$s" = down ] && [ -f "$STATE/$n.down" ] && [ $oks -ge $OK_MIN ]; then
            if [ "$DRYRUN" = 1 ]; then log info "$name: DRYRUN — включил бы (канал снова работает)"
            else ndmc -c "interface $n up" >/dev/null 2>&1 && rm -f "$STATE/$n.down" && log notice "$name: канал снова работает — включено"; fi
        fi
    else
        echo 0 > "$TMP/$n.oks"
        f=$(( $(cat "$TMP/$n.fails" 2>/dev/null || echo 0) + 1 )); echo $f > "$TMP/$n.fails"
        [ "$VERBOSE" = 1 ] && echo "$name ($u): нет выхода ($f подряд)"
        if [ "$s" = up ] && [ $f -ge $FAIL_MAX ] && sole_in_policy "$n"; then
            [ $f -eq $FAIL_MAX ] && log err "$name: нет выхода через $u ($f проверок подряд), но это единственный включённый канал политики — не выключаю"
        elif [ "$s" = up ] && [ $f -ge $FAIL_MAX ]; then
            if [ "$DRYRUN" = 1 ]; then
                [ $f -eq $FAIL_MAX ] && log info "$name: DRYRUN — выключил бы ($f проверок подряд без выхода через $u)"
            else
                ndmc -c "interface $n down" >/dev/null 2>&1 && date +%s > "$STATE/$n.down" && \
                    log err "$name: нет выхода через $u ($f проверок подряд) — выключено, политика перейдёт на следующий канал"
            fi
        fi
    fi
done
exit 0
