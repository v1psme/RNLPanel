#!/bin/sh
# rn-watchdog-version: 4
# XKeen Policy Watchdog — проверяет целостность политики xkeen
# Запуск: */10 * * * * /opt/sbin/xkeen-watchdog.sh
# v3: адрес VLESS и в плоском формате (Xray 26.12+ убрал settings.vnext), и в прежнем.
# v4: xray -test с XRAY_LOCATION_ASSET (как S05xkeen) — иначе правила geosite: не проверяются.
#
# Политика ищется по ОПИСАНИЮ, а не по имени: Keenetic может вернуть ей
# авто-имя PolicyN (бывает после перезагрузки), а сам XKeen
# сопоставляет политику именно по description (регистр не важен).

#
# KeeneticOS 5.2: RCI на :79 требует токен (заголовок X-Ndma-Tkn). Берём его
# из xkeen.json (rci_token) — тот же, что использует XKeen 2.1. Без токена
# (5.1.x) запрос идёт как раньше.

# Только IPv4: IPv6 самого роутера может уходить в Proxy-интерфейс и виснуть.
curl() { command curl -4 "$@"; }
POLICY_DESC="xkeen"
API_URL="127.0.0.1:79/rci/show/ip/policy"
XKEEN_JSON="/opt/etc/xkeen/xkeen.json"
HOOK="/opt/etc/ndm/netfilter.d/proxy.sh"
INIT="/opt/etc/init.d/S05xkeen"
LOG="/opt/var/log/xkeen-watchdog.log"

log() { echo "$(date '+%F %T') $1" >> "$LOG"; }

RCI_TOKEN=$(jq -r '.xkeen.rci_token // empty' "$XKEEN_JSON" 2>/dev/null)

# Тело ответа RCI; код возврата != 0, если RCI недоступен или отказал (401/403)
rci_get() {
    if [ -n "$RCI_TOKEN" ]; then
        curl --noproxy '*' -m 5 -fsS -H "X-Ndma-Tkn: $RCI_TOKEN" "$1" 2>/dev/null
    else
        curl --noproxy '*' -m 5 -fsS "$1" 2>/dev/null
    fi
}

# Имя политики, у которой description == POLICY_DESC (регистр не важен)
find_policy() {
    echo "$1" | jq -r --arg d "$POLICY_DESC" \
        '[to_entries[] | select(.value.description | ascii_downcase == ($d | ascii_downcase)) | .key] | first // empty' 2>/dev/null
}

# 0. Проверяем активный адрес края, на который ходит xray (vless address в 04_outbounds.json).
# Идёт ПЕРВЫМ: пп. 3/4 (init start) и 8 запускают xray — он должен подняться уже с живым адресом.
# Проверка — прямой GET без xray на хост/путь из того же outbound: 400 = ответил Xray сервера.
# Не отвечает 2 проверки подряд — берём первый живой из cdn_edges.txt (или из DNS), прописываем,
# перезапуск XKeen. Хост не определён из конфига — блок пропускается, ничего не меняется.
EDGES="/opt/etc/xray/cdn_edges.txt"
OUTB="/opt/etc/xray/configs/04_outbounds.json"
# Хост и путь — из первого vless outbound: tls serverName, иначе xhttp/ws host.
CDN_HOST=""; CDN_PATH="/"
if [ -s "$OUTB" ]; then
    CDN_HOST=$(jq -r '[.outbounds[] | select(.protocol=="vless")][0].streamSettings
        | (.tlsSettings.serverName // .xhttpSettings.host // .wsSettings.headers.Host // .wsSettings.host // empty)' "$OUTB" 2>/dev/null)
    CDN_PATH=$(jq -r '[.outbounds[] | select(.protocol=="vless")][0].streamSettings
        | (.xhttpSettings.path // .wsSettings.path // "/")' "$OUTB" 2>/dev/null)
    case "$CDN_PATH" in */) ;; *) CDN_PATH="$CDN_PATH/" ;; esac
fi
edge_ok() {   # $1 = IP или имя
    case "$1" in
        *[!0-9.]*) c=$(curl --noproxy '*' -s -m 8 -o /dev/null -w '%{http_code}' "https://$CDN_HOST$CDN_PATH") ;;
        *)         c=$(curl --noproxy '*' -s -m 8 -o /dev/null -w '%{http_code}' --resolve "$CDN_HOST:443:$1" "https://$CDN_HOST$CDN_PATH") ;;
    esac
    [ "$c" = 400 ]
}
# IP, которые сейчас отдаёт DNS для хоста (у разных резолверов бывают разные ответы).
# Запасной путь, когда весь список мёртв.
dns_edges() {
    for s in 77.88.8.8 8.8.8.8; do
        nslookup "$CDN_HOST" "$s" 2>/dev/null | sed -n '/^Name:/,$p' | grep -oE '([0-9]+\.){3}[0-9]+'
    done | awk '!seen[$0]++'
}
EDGE_STATE=""
XRAY_UP=""; pidof xray >/dev/null 2>&1 && XRAY_UP=1
CDN_SKIP=/tmp/xkeen-watchdog.nohost
if [ -s "$EDGES" ] && [ -s "$OUTB" ] && [ -z "$CDN_HOST" ]; then
    [ -f "$CDN_SKIP" ] || { log "CDN: хост не определён из $OUTB — проверка адреса края пропущена"; : > "$CDN_SKIP"; }
fi
[ -n "$CDN_HOST" ] && rm -f "$CDN_SKIP"
if [ -s "$EDGES" ] && [ -s "$OUTB" ] && [ -n "$CDN_HOST" ]; then
    ACTIVE=$(jq -r '[.outbounds[] | select(.protocol=="vless")][0].settings | (.address // .vnext[0].address) // empty' "$OUTB" 2>/dev/null)
    if [ -n "$ACTIVE" ] && ! edge_ok "$ACTIVE"; then
        sleep 20
        if ! edge_ok "$ACTIVE"; then
            NEW=""
            for e in $(grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' "$EDGES"); do
                [ "$e" = "$ACTIVE" ] && continue
                edge_ok "$e" && { NEW="$e"; break; }
            done
            if [ -z "$NEW" ]; then
                for e in $(dns_edges); do
                    [ "$e" = "$ACTIVE" ] && continue
                    if edge_ok "$e"; then
                        NEW="$e"
                        grep -qx "$e" "$EDGES" || { echo "$e" >> "$EDGES"; log "CDN: $e (из DNS) добавлен в $EDGES"; }
                        break
                    fi
                done
            fi
            if [ -n "$NEW" ]; then
                cp -a "$OUTB" "$OUTB.prev"
                if jq --arg a "$ACTIVE" --arg n "$NEW" \
                     '(.outbounds[] | select(.protocol=="vless" and ((.settings.address // .settings.vnext[0].address) == $a)) | .settings) |= (if has("address") then .address = $n else .vnext[0].address = $n end)' \
                     "$OUTB.prev" > "$OUTB.tmp" && mv "$OUTB.tmp" "$OUTB" \
                   && XRAY_LOCATION_ASSET=/opt/etc/xray/dat /opt/sbin/xray -test -confdir /opt/etc/xray/configs >/dev/null 2>&1; then
                    if [ -n "$XRAY_UP" ]; then
                        log "CDN: адрес $ACTIVE не отвечает — переключаю на $NEW, перезапуск XKeen"
                        xkeen -restart >/dev/null 2>&1
                    else
                        log "CDN: адрес $ACTIVE не отвечает — переключаю на $NEW (xray не запущен — запустят пп. 3/4/8)"
                    fi
                    EDGE_STATE="switched $ACTIVE->$NEW"
                else
                    cp -a "$OUTB.prev" "$OUTB"; rm -f "$OUTB.tmp"
                    log "ERROR: CDN: не смог прописать $NEW (xray -test) — оставлен $ACTIVE"
                fi
            else
                log "ERROR: CDN: $ACTIVE не отвечает, ни один адрес из $EDGES и из DNS ($(dns_edges | tr '\n' ' ')) не отвечает — ничего не меняю"
                EDGE_STATE="all-dead"
            fi
        fi
    fi
    # Край жив — проверяем всю цепочку через SOCKS xray (только запись в лог)
    if [ -z "$EDGE_STATE" ] && [ -n "$XRAY_UP" ]; then
        SOCKS=$(jq -r '[.inbounds[] | select(.protocol=="socks") | .port][0] // empty' /opt/etc/xray/configs/03_inbounds.json 2>/dev/null)
        if [ -n "$SOCKS" ] && [ -z "$(curl -s -m 15 --socks5-hostname 127.0.0.1:$SOCKS https://api.ipify.org 2>/dev/null)" ] \
           && [ -z "$(curl -s -m 15 --socks5-hostname 127.0.0.1:$SOCKS https://api.ipify.org 2>/dev/null)" ]; then
            log "ERROR: CDN $ACTIVE отвечает, но через XKeen трафик не идёт (сбой дальше по цепочке)"
            EDGE_STATE="chain-dead"
        fi
    fi
fi

# 1. Ищем политику по описанию.
# Пустой ответ RCI — это НЕ «политики нет»: создав её, получим дубль и две
# марки в хуке. Поэтому при отказе RCI политику не трогаем.
if ! POLICY_JSON=$(rci_get "$API_URL") || ! echo "$POLICY_JSON" | jq -e 'type == "object"' >/dev/null 2>&1; then
    log "ERROR: RCI недоступен или отказал (токен ${RCI_TOKEN:+задан}) — проверки политики пропущены"
    POLICY_JSON=""
fi
NAME_POLICY=$(find_policy "$POLICY_JSON")

if [ -n "$POLICY_JSON" ] && [ -z "$NAME_POLICY" ]; then
    log "ERROR: политика с описанием '$POLICY_DESC' не найдена!"
    log "  Доступные: $(echo "$POLICY_JSON" | jq -r 'to_entries[] | "\(.key)=\(.value.description)"' 2>/dev/null | tr '\n' ' ')"
    ndmc -c "ip policy $POLICY_DESC" 2>/dev/null
    ndmc -c "ip policy $POLICY_DESC description $POLICY_DESC" 2>/dev/null
    NAME_POLICY="$POLICY_DESC"
    POLICY_JSON=$(rci_get "$API_URL")
    log "  Политика создана заново как '$NAME_POLICY'"
fi

# 2. Проверяем описание политики (на случай ручной правки)
DESC=$(echo "$POLICY_JSON" | jq -r --arg p "$NAME_POLICY" '.[$p].description // empty')
if [ -n "$NAME_POLICY" ] && [ "$DESC" != "$POLICY_DESC" ]; then
    log "ERROR: описание политики '$NAME_POLICY' = '$DESC' (должно быть '$POLICY_DESC')"
    ndmc -c "ip policy $NAME_POLICY description $POLICY_DESC" 2>/dev/null && log "  Описание исправлено"
fi

# 3. Проверяем что netfilter хук не пустой
if [ ! -s "$HOOK" ]; then
    log "ERROR: netfilter хук пустой или отсутствует"
    [ -x "$INIT" ] && XKEEN_FOREGROUND=1 "$INIT" start 2>&1 && log "  Хук перегенерирован через init"
fi

# 4. Проверяем policy_mark в хуке
POLICY_MARK=$(echo "$POLICY_JSON" | jq -r --arg p "$NAME_POLICY" '.[$p].mark // empty')
HOOK_MARK=$(grep "^policy_mark=" "$HOOK" 2>/dev/null | grep -o "0x[0-9a-f]\+")

if [ -n "$POLICY_MARK" ] && [ "$HOOK_MARK" != "0x$POLICY_MARK" ]; then
    log "ERROR: mark не совпадает! API: 0x$POLICY_MARK, Hook: $HOOK_MARK"
    [ -x "$INIT" ] && XKEEN_FOREGROUND=1 "$INIT" start 2>&1 && log "  Хук перегенерирован"
fi

# 5. (проверка «Xray жив» — в конце, п. 8: адрес края сначала чинится в п. 0,
#    иначе xray с мёртвым адресом поднимается и сразу бесполезен)

# 6. Проверяем resolv.conf (Keenetic перезаписывает его при изменениях сети)
if ! grep -q "8.8.8.8" /etc/resolv.conf 2>/dev/null; then
    log "ERROR: resolv.conf сброшен (нет внешнего DNS) — восстанавливаю"
    cat > /etc/resolv.conf << 'RESOLV_EOF'
nameserver 8.8.8.8
nameserver 77.88.8.8
nameserver 127.0.0.1
options timeout:5 attempts:3
RESOLV_EOF
    log "  resolv.conf восстановлен"
fi

# 8. Проверяем что Xray жив (адрес CDN уже исправлен в п. 0)
# Не «$INIT start»: из cron он молча не срабатывает (S05xkeen start выходит, не дойдя до запуска).
# Запуск — «xkeen -start», ждём до 90 с (softfloat на MIPS стартует
# медленно), результат — в журнал и в syslog Keenetic. Не чаще раза в 20 мин.
if ! pidof xray >/dev/null 2>&1; then
    STAMP=/tmp/xkeen-watchdog.restart
    LAST=$(cat "$STAMP" 2>/dev/null); case "$LAST" in ''|*[!0-9]*) LAST=0 ;; esac
    NOW=$(date +%s)
    if [ $((NOW - LAST)) -lt 1200 ]; then
        log "ERROR: Xray не запущен, перезапуск был $(( (NOW - LAST) / 60 )) мин назад — жду"
    else
        echo "$NOW" > "$STAMP"
        log "ERROR: Xray не запущен — перезапускаю (xkeen -start)"
        logger -t xkeen-watchdog -p daemon.err "xray не запущен — перезапуск xkeen" 2>/dev/null
        XK=$(command -v xkeen || echo /opt/sbin/xkeen)
        "$XK" -start </dev/null >/dev/null 2>&1
        i=0; while [ $i -lt 18 ] && ! pidof xray >/dev/null 2>&1; do sleep 5; i=$((i+1)); done
        if pidof xray >/dev/null 2>&1; then
            log "  Xray запущен (pid $(pidof xray), через $((i*5)) с)"
            logger -t xkeen-watchdog -p daemon.notice "xray перезапущен" 2>/dev/null
        else
            log "  ОШИБКА: xkeen -start не поднял xray за 90 с"
            logger -t xkeen-watchdog -p daemon.err "xkeen -start не поднял xray" 2>/dev/null
        fi
    fi
fi

# Тихий выход если всё OK
[ "$1" = "-v" ] && [ -n "$NAME_POLICY" ] && log "OK: policy=$NAME_POLICY mark=0x$POLICY_MARK hook=$HOOK_MARK xray=$(pidof xray) cdn=${ACTIVE:--}${EDGE_STATE:+ $EDGE_STATE}"
exit 0
