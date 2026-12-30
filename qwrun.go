// qwdtt на роутере: клиент (rn-qwdtt) + WireGuard-интерфейс Keenetic, который панель создаёт сама.
//
// Клиент в режиме vpn слушает 127.0.0.1:9102, входит в VK Teams (-vk-auth teams), а сервер qwdtt при
// подключении выдаёт ему настройки WireGuard — клиент кладёт их в wg-turn.conf в рабочем каталоге.
// Панель следит за этим файлом и по нему создаёт/обновляет WireguardN (точка входа 127.0.0.1:9102).
// Ссылка — с сайта подписки (выбранная нода) или введённая вручную. Пароль — в run.env (0600), в журнал
// не попадает; блок с конфигом WireGuard, который клиент печатает, вырезается до записи в журнал.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	qwPort = 9102
	qwSvc  = "/opt/etc/init.d/S95rn-qwdtt"
	qwLog  = "/opt/var/log/rn-qwdtt.log"
)

var qwDir = func() string { return rnDir + "/qwdtt" }

type qwState struct {
	Enabled bool   `json:"enabled"`
	Node    string `json:"node,omitempty"`    // код ноды с сайта ("" — первая доступная)
	Workers int    `json:"workers,omitempty"` // 0 — как в ссылке
	Iface   string `json:"iface,omitempty"`   // WireguardN, созданный панелью
	ConfSum string `json:"confSum,omitempty"` // sha256 применённого wg-turn.conf
	Err     string `json:"err,omitempty"`
	Peer    string `json:"peer,omitempty"`
	Name    string `json:"name,omitempty"`

	// настройки (как «Параметры выхода» в AWGM); пусто — как в ссылке / по умолчанию
	PeerOver    string `json:"peerOver,omitempty"`
	PassOver    string `json:"passOver,omitempty"` // секрет
	Captcha     string `json:"captcha,omitempty"`  // auto | rjs | wv
	AutoRestart bool   `json:"autoRestart"`
	RestartH    int    `json:"restartH,omitempty"` // 0 — только при сбое
	Obfs        string `json:"obfs,omitempty"`     // audio | video | unified
	DeviceOver  string `json:"deviceOver,omitempty"`
	AuthOver    string `json:"authOver,omitempty"` // teams | anonymous | account
	GoDNS       string `json:"goDns,omitempty"`
	TurnTr      string `json:"turnTr,omitempty"` // udp | tcp
	started     time.Time
	restarted   time.Time
}

var (
	qwMu sync.Mutex
	qw   qwState
	qwLd bool
)

func qwLoad() {
	if qwLd {
		return
	}
	qwLd = true
	if b, err := os.ReadFile(qwDir() + "/state.json"); err == nil {
		json.Unmarshal(b, &qw)
	}
}

func qwSave() {
	b, _ := json.MarshalIndent(qw, "", " ")
	writeSecret(qwDir()+"/state.json", b)
}

// qwSource — ссылка qwdtt: ручная или с сайта (выбранная нода, закреплённая сайтом, иначе первая доступная).
func qwSource(node string) (QWDTTLink, string, error) {
	if isManual("qwdtt") {
		mlMu.Lock()
		m := loadManual()
		mlMu.Unlock()
		if m.QWDTT == "" {
			return QWDTTLink{}, "", errors.New("ручная ссылка qwdtt не введена")
		}
		q, err := parseQWDTTLink(m.QWDTT)
		return q, "", err
	}
	devMu.Lock()
	c := devState.cfg
	devMu.Unlock()
	if c == nil || c.QWDTT == nil {
		return QWDTTLink{}, "", errors.New("нет данных qwdtt: привяжите роутер к подписке или введите ссылку вручную")
	}
	if !c.QWDTT.Enabled {
		return QWDTTLink{}, "", errors.New("qwdtt выключен на сайте")
	}
	want := node
	if c.QWDTT.LockedNode != nil && *c.QWDTT.LockedNode != "" {
		want = *c.QWDTT.LockedNode
	}
	for _, n := range c.QWDTT.Nodes {
		if n.Blocked || n.Link == "" || (want != "" && n.Code != want) {
			continue
		}
		q, err := parseQWDTTLink(n.Link)
		if err != nil {
			return q, "", err
		}
		return q, n.Code, nil
	}
	return QWDTTLink{}, "", errors.New("нет доступной ноды qwdtt")
}

// shq — строка в одинарных кавычках для sh.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func qwDeviceID() string {
	devMu.Lock()
	id := dev.ID
	devMu.Unlock()
	if len(id) > 12 {
		id = id[:12]
	}
	return "rn-" + id
}

// qwEnv — run.env для init-скрипта (ссылка + настройки пользователя).
func qwEnv(q QWDTTLink, st qwState) string {
	workers := st.Workers
	if st.PeerOver != "" {
		q.Peer = st.PeerOver
	}
	if st.PassOver != "" {
		q.Pass = st.PassOver
	}
	peer := q.Peer
	if _, _, err := splitHostPortLoose(peer); err != nil {
		peer += ":56000" // в ссылке сайта порт пока не указан
	}
	n := workers
	if n <= 0 {
		n, _ = strconv.Atoi(q.Workers)
	}
	if n <= 0 || n > 64 {
		n = 9
	}
	auth := "teams"
	vk := ""
	if q.Auth == "" && len(q.VK) > 0 { // старые ссылки с хешами звонков VK
		auth, vk = "anonymous", strings.Join(q.VK, ",")
	} else if q.Auth != "" {
		auth = q.Auth
	}
	if st.AuthOver != "" {
		auth = st.AuthOver
	}
	devid := firstNonEmpty(st.DeviceOver, qwDeviceID())
	return "PEER=" + shq(peer) + "\nPASS=" + shq(q.Pass) + "\nN=" + strconv.Itoa(n) + "\nAUTH=" + shq(auth) +
		"\nVK=" + shq(vk) + "\nDEVID=" + shq(devid) + "\nLISTEN=" + shq("127.0.0.1:"+strconv.Itoa(qwPort)) +
		"\nCAP=" + shq(firstNonEmpty(st.Captcha, "auto")) + "\nOBFS=" + shq(firstNonEmpty(st.Obfs, "audio")) +
		"\nGODNS=" + shq(firstNonEmpty(st.GoDNS, "yandex")) + "\nTT=" + shq(st.TurnTr) + "\nPWENV=" + qwPassEnv(qwSpec.installed()) + "\n"
}

// qwPassEnv — клиент 1.5.1-rn2+ берёт пароль из QWDTT_PASSWORD (не виден в ps); старым — флагом.
func qwPassEnv(ver string) string {
	if semverNewer(ver, "1.5.1-rn1") {
		return "1"
	}
	return ""
}

func splitHostPortLoose(s string) (string, string, error) {
	i := strings.LastIndex(s, ":")
	if i <= 0 || i == len(s)-1 {
		return "", "", errors.New("нет порта")
	}
	if _, err := strconv.Atoi(s[i+1:]); err != nil {
		return "", "", errors.New("нет порта")
	}
	return s[:i], s[i+1:], nil
}

const qwSvcScript = `#!/bin/sh
# qwdtt для RedNetLine Panel: клиент в режиме vpn, WireGuard в Keenetic создаёт панель. Цикл с перезапуском.
BIN=/opt/sbin/rn-qwdtt; DIR=/opt/etc/rnkeenpanel/qwdtt; LOG=/opt/var/log/rn-qwdtt.log; PIDF=/var/run/rn-qwdtt-loop.pid
# Падает сразу после запуска — пауза растёт: 10 с, 20, 40 … до 10 мин (47.1: падение каждые 10 с без конца
# перезапускало WireGuard, ndm съедал процессор, роутер переставал отвечать). Проработал минуту — счёт сначала.
loop() {
  F=0
  while :; do
    . $DIR/run.env
    mkdir -p $DIR/run; cd $DIR/run
    T0=$(date +%s)
    ( sleep 60; rm -f $DIR/run/crashloop ) &
    PW="$PASS"; [ -n "$PWENV" ] && { export QWDTT_PASSWORD="$PASS"; PW=; }
    if [ -n "$VK" ]; then
      $BIN -peer "$PEER" ${PW:+-password "$PW"} -n "$N" -vk-auth "$AUTH" -vk "$VK" -listen "$LISTEN" -device-id "$DEVID" -captcha-mode "$CAP" -obfs "$OBFS" -go-dns "$GODNS" ${TT:+-turn-transport "$TT"} 2>&1 | sed '/╔/,/╚/d' >>$LOG
    else
      $BIN -peer "$PEER" ${PW:+-password "$PW"} -n "$N" -vk-auth "$AUTH" -teams-cache $DIR/teams.json -listen "$LISTEN" -device-id "$DEVID" -captcha-mode "$CAP" -obfs "$OBFS" -go-dns "$GODNS" ${TT:+-turn-transport "$TT"} 2>&1 | sed '/╔/,/╚/d' >>$LOG
    fi
    T=$(( $(date +%s) - T0 ))
    if [ $T -lt 60 ]; then F=$((F+1)); else F=0; fi
    D=10; i=1
    while [ $i -lt $F ] && [ $D -lt 600 ]; do D=$((D*2)); i=$((i+1)); done
    [ $D -gt 600 ] && D=600
    if [ $F -ge 3 ]; then echo "$F $D $(date +%s)" > $DIR/run/crashloop; else rm -f $DIR/run/crashloop; fi
    logger -t rn-qwdtt "exited after $T s, restart in $D s"
    sleep $D
  done
}
case "$1" in
  start)   [ -f $PIDF ] && kill -0 $(cat $PIDF) 2>/dev/null && exit 0
           [ -x $BIN ] && [ -f $DIR/run.env ] && [ -f $DIR/enabled ] || { echo "not configured"; exit 0; }
           ( loop ) </dev/null >/dev/null 2>&1 & echo $! > $PIDF ;;
  stop)    [ -f $PIDF ] && kill $(cat $PIDF) 2>/dev/null; rm -f $PIDF $DIR/run/crashloop; killall rn-qwdtt 2>/dev/null ;;
  restart) $0 stop; sleep 2; $0 start ;;
  status)  pidof rn-qwdtt >/dev/null && echo alive || echo dead ;;
esac
`

func qwService(action string) error {
	if err := os.WriteFile(qwSvc, []byte(qwSvcScript), 0755); err != nil {
		return err
	}
	_, err := runShort(30*time.Second, qwSvc, action)
	return err
}

// qwStart — включить qwdtt: записать параметры, запустить клиент; WireGuard создастся, когда придёт конфиг.
func qwStart(node string, workers int) (string, error) {
	if qwSpec.installed() == "" {
		return "", errors.New("клиент qwdtt не установлен — «Установить qwdtt»")
	}
	if err := lowMemory(); err != nil {
		return "", err
	}
	q, code, err := qwSource(node)
	if err != nil {
		return "", err
	}
	qwMu.Lock()
	qwLoad()
	if node != "" || code != "" {
		qw.Node = firstNonEmpty(node, code)
	}
	if workers >= 0 {
		qw.Workers = workers
	}
	qw.Enabled, qw.Err, qw.Peer, qw.Name = true, "", q.Peer, q.Name
	os.MkdirAll(qwDir()+"/run", 0700)
	qw.started = time.Now()
	if err := writeSecret(qwDir()+"/run.env", []byte(qwEnv(q, qw))); err != nil {
		qwMu.Unlock()
		return "", err
	}
	os.WriteFile(qwDir()+"/enabled", []byte("1\n"), 0600)
	syncDir(qwDir())
	qwSave()
	iface := qw.Iface
	qwMu.Unlock()
	if err := qwService("restart"); err != nil {
		return "", err
	}
	setWGUp(iface, true)
	go qwApplyConf(true)
	msg := "qwdtt запущен (" + firstNonEmpty(q.Name, q.Peer) + ")."
	if iface == "" {
		msg += " WireGuard в Keenetic создастся, когда сервер выдаст настройки (обычно 5–20 с)."
	}
	return msg, nil
}

// qwCrashLoop — «клиент падает сразу после запуска», если так (файл пишет цикл init-скрипта).
func qwCrashLoop() string {
	b, err := os.ReadFile(qwDir() + "/run/crashloop")
	if err != nil {
		return ""
	}
	var n, d int
	var at int64
	if k, _ := fmt.Sscan(string(b), &n, &d, &at); k < 2 || n < 1 {
		return ""
	}
	return fmt.Sprintf("клиент падает сразу после запуска (%d раз подряд) — следующая попытка через %s. Подробности — в журнале qwdtt и системном журнале роутера; если не проходит, перезагрузите роутер.", n, (time.Duration(d) * time.Second).String())
}

func qwStop() (string, error) {
	qwMu.Lock()
	qwLoad()
	qw.Enabled = false
	os.Remove(qwDir() + "/enabled")
	syncDir(qwDir())
	qwSave()
	iface := qw.Iface
	qwMu.Unlock()
	qwService("stop")
	setWGUp(iface, false)
	return "qwdtt остановлен" + map[bool]string{true: ", " + iface + " выключен.", false: "."}[iface != ""], nil
}

// qwRemove — остановить и удалить созданный панелью WireGuard (из политик он уйдёт вместе с интерфейсом).
func qwRemove() (string, error) {
	qwStop()
	qwMu.Lock()
	iface := qw.Iface
	qw.Iface, qw.ConfSum = "", ""
	qwSave()
	qwMu.Unlock()
	dropWG(iface)
	os.RemoveAll(qwDir() + "/run")
	os.Remove(qwDir() + "/run.env")
	return "qwdtt выключен, WireGuard " + firstNonEmpty(iface, "") + " удалён.", nil
}

// qwApplyConf — если клиент выдал новый wg-turn.conf, создать/обновить WireGuard. wait — подождать его появления.
var (
	qwApplyMu    sync.Mutex
	qwApplyFails int
	qwApplyNext  time.Time // после неудачи фоновая проверка ждёт: 30 с, 1, 2, 4 … до 10 мин
)

func qwApplyConf(wait bool) {
	if !qwApplyMu.TryLock() { // уже применяется (запуск и фоновая проверка не должны идти параллельно)
		return
	}
	defer qwApplyMu.Unlock()
	if !wait && time.Now().Before(qwApplyNext) {
		return
	}
	p := qwDir() + "/run/wg-turn.conf"
	tries := 1
	if wait {
		tries = 24
	}
	for i := 0; i < tries; i++ {
		if i > 0 {
			time.Sleep(5 * time.Second)
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			continue
		}
		sum := sha256.Sum256(b)
		h := hex.EncodeToString(sum[:])
		qwMu.Lock()
		if !qw.Enabled || (h == qw.ConfSum && qw.Iface != "" && !wait) {
			// WireGuard уже настроен этим конфигом — старая ошибка (например, от первой неудачной попытки) неактуальна
			if qw.Enabled && qw.Err != "" && h == qw.ConfSum && qw.Iface != "" {
				qw.Err = ""
				qwSave()
			}
			qwMu.Unlock()
			return
		}
		iface, name := qw.Iface, firstNonEmpty(qw.Name, qw.Node, "qwdtt")
		qwMu.Unlock()
		c, err := parseWGConf(string(b))
		if err != nil {
			qwSetErr("настройки WireGuard от сервера: " + err.Error())
			return
		}
		got, err := ensureWG(iface, wgDescPfx+"qwdtt "+mhDescSafe(name), c, qwPort)
		qwMu.Lock()
		if err != nil {
			qw.Err = err.Error()
			qwApplyFails++
			d := 30 * time.Second << min(qwApplyFails-1, 5)
			if d > 10*time.Minute {
				d = 10 * time.Minute
			}
			qwApplyNext = time.Now().Add(d)
		} else {
			qw.Iface, qw.ConfSum, qw.Err = got, h, ""
			qwApplyFails, qwApplyNext = 0, time.Time{}
		}
		qwSave()
		qwMu.Unlock()
		if err == nil && got != iface {
			mhClearWdMark(got)
			autoAddToPolicy(got)
			log.Printf("qwdtt: WireGuard %s ready", got)
		}
		return
	}
}

func qwSetErr(e string) {
	qwMu.Lock()
	qw.Err = e
	qwSave()
	qwMu.Unlock()
}

func mhDescSafe(s string) string { return strings.TrimPrefix(mhDesc(s), mhDescPfx) }

// qwLoop — следит за конфигом клиента (сервер может выдать новые ключи после переподключения).
func qwLoop() {
	time.Sleep(25 * time.Second)
	qwMu.Lock()
	qwLoad()
	en := qw.Enabled
	qwMu.Unlock()
	if en && pidOf("rn-qwdtt") == "" {
		qwService("start")
	}
	for i := 0; ; i++ {
		qwApplyConf(false)
		qwAutoRestart()
		if i%6 == 5 {
			qwAuthLoopCheck()
		}
		time.Sleep(10 * time.Second)
	}
}

// qwAutoRestart — автопереподключение: по интервалу или при сбое (нет рукопожатия дольше 3 минут,
// клиент не работает). Не чаще раза в 5 минут.
func qwAutoRestart() {
	qwMu.Lock()
	s := qw
	qwMu.Unlock()
	// лимит устройств: место освободят в личном кабинете (или сайт при новой привязке) — пробуем снова
	// раз в 10 минут, даже если автопереподключение выключено
	if s.Enabled && time.Since(s.restarted) >= 10*time.Minute && time.Since(s.started) >= 2*time.Minute && qwLimit(tailFile(qwLog, 64<<10)) {
		log.Printf("qwdtt: device limit on the server — retrying")
		qwMarkLog()
		qwMu.Lock()
		qw.restarted, qw.started = time.Now(), time.Now()
		qwMu.Unlock()
		qwService("restart")
		go qwApplyConf(true)
		return
	}
	if !s.Enabled || !s.AutoRestart || time.Since(s.restarted) < 5*time.Minute || time.Since(s.started) < 2*time.Minute {
		return
	}
	if qwCrashLoop() != "" { // клиент падает сразу — перезапуск ничего не даст, а паузу цикла сбросит
		return
	}
	why := ""
	switch {
	case s.RestartH > 0 && time.Since(s.started) > time.Duration(s.RestartH)*time.Hour:
		why = fmt.Sprintf("по интервалу %d ч", s.RestartH)
	case pidOf("rn-qwdtt") == "":
		why = "клиент не работает"
	case s.Iface != "":
		if st := wgStats(s.Iface); st != nil {
			if hs, ok := st["handshake"].(int); ok && (hs == 0 || hs > 180) {
				why = "нет рукопожатия WireGuard больше 3 минут"
			}
		}
	}
	if why == "" {
		return
	}
	// много отказов авторизации VK в журнале — сбросить сохранённые креды VK Teams, клиент получит новые
	if n := qwAuthFails(tailFile(qwLog, 64<<10)); n >= 20 {
		os.Remove(qwDir() + "/teams.json")
		why += fmt.Sprintf("; %d отказов авторизации VK — креды VK Teams сброшены", n)
	}
	log.Printf("qwdtt: auto restart (%s)", why)
	qwMu.Lock()
	qw.restarted, qw.started = time.Now(), time.Now()
	qwMu.Unlock()
	qwService("restart")
	go qwApplyConf(true)
}

var qwAuthBackoff = 10 * time.Minute

// qwMarkLog — отметка в журнале клиента: старые отказы до неё не считаются.
func qwMarkLog() {
	if f, err := os.OpenFile(qwLog, os.O_APPEND|os.O_WRONLY, 0644); err == nil {
		f.WriteString(time.Now().Format("2006/01/02 15:04:05") + " [PANEL-RESTART] перезапуск панелью\n")
		f.Close()
	}
}

// qwAuthFails — сколько отказов авторизации TURN (401) в журнале после последнего поднятого потока.
// Клиент пишет «TURN Allocate: Allocate error response (error 401: Unauthorized)»; «Ошибка авторизации
// TURN» — только первые отказы на каждых кредах.
// qwLimit — сервер qwdtt отказал: лимит устройств подписки занят (обычно — прежним роутером после замены).
// Считается только после последнего успешного подключения или перезапуска панелью.
func qwLimit(text string) bool {
	for _, mark := range []string{"[READY]", "[PANEL-RESTART]"} {
		if i := strings.LastIndex(text, mark); i >= 0 {
			text = text[i:]
		}
	}
	t := strings.ToLower(text)
	return strings.Contains(t, "лимит устройств") || strings.Contains(t, "device limit")
}

const qwLimitMsg = "Сервер qwdtt не пускает этот роутер: достигнут лимит устройств подписки — место занимает прежнее устройство (например, заменённый роутер). " +
	"Нажмите «Сбросить устройства qwdtt» или отвяжите старое устройство в личном кабинете RedNetLine — панель переподключит qwdtt сама в течение 10 минут."

func qwAuthFails(text string) int {
	for _, mark := range []string{"[READY]", "[PANEL-RESTART]"} {
		if i := strings.LastIndex(text, mark); i >= 0 {
			text = text[i:]
		}
	}
	n := 0
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "error 401") || strings.Contains(l, "401: Unauthorized") || strings.Contains(l, "Ошибка авторизации TURN") {
			n++
		}
	}
	return n
}

// qwAuthLoopCheck — цикл 401 без единого рабочего потока: сбросить креды VK Teams и перезапустить клиент.
// Не зависит от «автопереподключения» (по умолчанию выключено, 14.12 так висели 10 роутеров).
func qwAuthLoopCheck() {
	qwMu.Lock()
	s := qw
	qwMu.Unlock()
	if !s.Enabled || time.Since(s.restarted) < 10*time.Minute || time.Since(s.started) < 2*time.Minute || pidOf("rn-qwdtt") == "" {
		return
	}
	if time.Since(s.restarted) < qwAuthBackoff {
		return
	}
	n := qwAuthFails(tailFile(qwLog, 64<<10))
	if n < 50 {
		qwAuthBackoff = 10 * time.Minute // поток поднялся / отказов нет — пауза снова короткая
		return
	}
	// следующий такой перезапуск — через вдвое больший интервал (до 6 ч): если клиент не поднимается
	// по другой причине (нет сети), не стираем креды VK каждые 10 минут
	if qwAuthBackoff < 6*time.Hour {
		qwAuthBackoff *= 2
	}
	qwMarkLog()
	os.Remove(qwDir() + "/teams.json")
	log.Printf("qwdtt: auto restart (%d отказов авторизации VK без рабочих потоков — креды VK Teams сброшены)", n)
	qwMu.Lock()
	qw.restarted, qw.started = time.Now(), time.Now()
	qwMu.Unlock()
	qwService("restart")
	go qwApplyConf(true)
}

// qwRestart — перезапуск клиента из панели (кнопка / API), креды VK Teams сохраняются.
func qwRestart() (string, error) {
	qwMu.Lock()
	qwLoad()
	en := qw.Enabled
	if en {
		qw.restarted, qw.started = time.Now(), time.Now()
	}
	qwMu.Unlock()
	if !en {
		return "", errors.New("qwdtt не запущен")
	}
	if err := qwService("restart"); err != nil {
		return "", err
	}
	go qwApplyConf(true)
	return "qwdtt перезапущен.", nil
}

// qwRunStatus — для карточки qwdtt.
func qwRunStatus() resp {
	qwMu.Lock()
	qwLoad()
	s := qw
	qwMu.Unlock()
	limit := ""
	if s.Enabled && qwLimit(tailFile(qwLog, 64<<10)) {
		limit = qwLimitMsg
	}
	r := resp{"enabled": s.Enabled, "running": pidOf("rn-qwdtt") != "", "crash": map[bool]string{true: qwCrashLoop()}[s.Enabled], "limit": limit, "node": s.Node, "name": s.Name, "peer": s.Peer,
		"workers": s.Workers, "iface": s.Iface, "err": s.Err, "port": qwPort, "deviceId": firstNonEmpty(s.DeviceOver, qwDeviceID()),
		"settings": resp{"peer": s.PeerOver, "passSet": s.PassOver != "", "captcha": firstNonEmpty(s.Captcha, "auto"),
			"autoRestart": s.AutoRestart, "restartH": s.RestartH, "obfs": firstNonEmpty(s.Obfs, "audio"), "deviceId": s.DeviceOver,
			"auth": s.AuthOver, "goDns": firstNonEmpty(s.GoDNS, "yandex"), "turnTr": s.TurnTr, "workers": s.Workers,
			"defDeviceId": qwDeviceID()}}
	if s.Iface != "" {
		if st := wgStats(s.Iface); st != nil {
			r["wg"] = st
		}
	}
	if q, _, err := qwSource(s.Node); err == nil {
		r["linkWorkers"], r["linkPeer"], r["linkAuth"] = q.Workers, q.Peer, firstNonEmpty(q.Auth, "teams")
	} else {
		r["sourceErr"] = err.Error()
	}
	return r
}

type qwInput struct {
	Action, Node                                             string
	Workers                                                  *int
	Peer, Pass, Captcha, Obfs, DeviceID, Auth, GoDNS, TurnTr *string
	AutoRestart                                              *bool
	RestartH                                                 *int
	ClearPass                                                bool
	Size                                                     int
}

var (
	qwHostPortRe = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$`)
	qwDevRe      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	qwDNSRe      = regexp.MustCompile(`^(yandex|cloudflare|google|doh-yandex|doh-cloudflare|doh-google|operator|custom:[0-9a-fA-F.:]+|doh:https://\S+)$`)
)

// qwSaveSettings — сохранить «Параметры выхода»; работающий клиент перезапускается с новыми параметрами.
func qwSaveSettings(in qwInput) (string, error) {
	pick := func(p *string, allowed ...string) (string, bool, error) {
		if p == nil {
			return "", false, nil
		}
		v := strings.TrimSpace(*p)
		if v == "" || len(allowed) == 0 {
			return v, true, nil
		}
		for _, a := range allowed {
			if v == a {
				return v, true, nil
			}
		}
		return "", false, fmt.Errorf("недопустимое значение «%s»", v)
	}
	qwMu.Lock()
	qwLoad()
	n := qw
	qwMu.Unlock()
	if v, ok, _ := pick(in.Peer); ok {
		if v != "" && !qwHostPortRe.MatchString(v) {
			return "", errors.New("адрес сервера — хост или хост:порт")
		}
		n.PeerOver = v
	}
	if in.ClearPass {
		n.PassOver = ""
	} else if in.Pass != nil && *in.Pass != "" {
		if len(*in.Pass) > 200 || strings.ContainsAny(*in.Pass, "\r\n") {
			return "", errors.New("пароль слишком длинный или с переводом строки")
		}
		n.PassOver = *in.Pass
	}
	var err error
	set := func(dst *string, p *string, allowed ...string) {
		if err != nil {
			return
		}
		if v, ok, e := pick(p, allowed...); e != nil {
			err = e
		} else if ok {
			*dst = v
		}
	}
	set(&n.Captcha, in.Captcha, "auto", "rjs", "wv")
	set(&n.Obfs, in.Obfs, "audio", "video", "unified")
	set(&n.AuthOver, in.Auth, "teams", "anonymous", "account")
	set(&n.TurnTr, in.TurnTr, "udp", "tcp")
	if err != nil {
		return "", err
	}
	if v, ok, _ := pick(in.DeviceID); ok {
		if v != "" && !qwDevRe.MatchString(v) {
			return "", errors.New("ID устройства — латиница, цифры, . _ -")
		}
		n.DeviceOver = v
	}
	if v, ok, _ := pick(in.GoDNS); ok {
		if v != "" && !qwDNSRe.MatchString(v) {
			return "", errors.New("DNS для VK: yandex, cloudflare, google, doh-…, operator, custom:IP или doh:URL")
		}
		n.GoDNS = v
	}
	if in.Workers != nil {
		if *in.Workers < 0 || *in.Workers > 64 {
			return "", errors.New("потоков — от 1 до 64")
		}
		n.Workers = *in.Workers
	}
	if in.AutoRestart != nil {
		n.AutoRestart = *in.AutoRestart
	}
	if in.RestartH != nil {
		if *in.RestartH < 0 || *in.RestartH > 168 {
			return "", errors.New("интервал — от 0 до 168 ч")
		}
		n.RestartH = *in.RestartH
	}
	qwMu.Lock()
	n.started, n.restarted = qw.started, qw.restarted
	same := qw
	same.AutoRestart, same.RestartH = n.AutoRestart, n.RestartH // их читает панель, клиенту перезапуск не нужен
	qw = n
	qwSave()
	en := qw.Enabled && same != n
	qwMu.Unlock()
	if !en && n.Enabled {
		return "Сохранено.", nil
	}
	if en {
		msg, err := qwStart(n.Node, -1)
		if err != nil {
			return "", err
		}
		return "Сохранено. " + msg, nil
	}
	return "Сохранено — применится при запуске.", nil
}

func handleQWRun(in qwInput) (any, error) {
	w := -1
	if in.Workers != nil {
		w = *in.Workers
	}
	switch in.Action {
	case "save":
		return qwSaveSettings(in)
	case "test":
		qwMu.Lock()
		iface := qw.Iface
		qwMu.Unlock()
		if iface == "" {
			return nil, errors.New("WireGuard qwdtt ещё не создан — запустите qwdtt")
		}
		return wgTest("nwg"+strings.TrimPrefix(iface, "Wireguard"), in.Size), nil
	case "start":
		return qwStart(in.Node, w)
	case "stop":
		return qwStop()
	case "restart":
		return qwRestart()
	case "remove":
		return qwRemove()
	case "reset-devices":
		return qwResetDevices()
	}
	return "", fmt.Errorf("неизвестное действие")
}

// runShort — запустить команду (init-скрипт) без перехвата вывода: скрипт оставляет фоновый цикл.
func runShort(d time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	return "", cmd.Run()
}

// lowMemory — отказ запускать канал, когда у роутера почти нет свободной памяти (клиент на Go + WireGuard
// добавят ещё 15–25 МБ, а Keenetic при нехватке перестаёт отвечать).
func lowMemory() error {
	if m := memAvailableMB(); m > 0 && m < 30 {
		return fmt.Errorf("у роутера свободно только %d МБ памяти — запуск может его перегрузить. Перезагрузите роутер или остановите лишнее и повторите", m)
	}
	return nil
}

// qwResetDevices — освободить места устройств qwdtt подписки на сервере (сайт удаляет и тут же заново
// создаёт пользователя узла с тем же паролем и ссылкой), затем переподключить клиент.
var qwSiteReset = func() (int, []byte, error) {
	devMu.Lock()
	tok := dev.Token
	devMu.Unlock()
	if tok == "" {
		return 0, nil, errors.New("роутер не привязан к подписке RedNetLine — отвяжите старое устройство в личном кабинете")
	}
	code, b, _, err := siteCall("POST", "/api/device/qwdtt/reset-devices", tok, "", map[string]any{})
	return code, b, err
}

func qwResetDevices() (string, error) {
	code, b, err := qwSiteReset()
	if err != nil {
		return "", err
	}
	var j struct {
		Reset   int    `json:"reset"`
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	json.Unmarshal(b, &j)
	if code != 200 {
		m := map[string]string{"no_qwdtt": "в подписке нет qwdtt", "qwdtt_disabled": "qwdtt выключен в подписке",
			"subscription_inactive": "подписка не активна", "rate_limited": "сбрасывать можно не чаще 3 раз в час — попробуйте через 10 минут",
			"node_error": "сервер qwdtt не ответил — попробуйте через минуту"}[j.Error]
		return "", errors.New("сброс устройств qwdtt: " + firstNonEmpty(m, j.Message, j.Error, fmt.Sprintf("ответ сайта %d", code)))
	}
	log.Printf("qwdtt: devices reset on the server (%d)", j.Reset)
	qwMu.Lock()
	qwLoad()
	en := qw.Enabled
	if en {
		qw.restarted, qw.started = time.Now(), time.Now()
	}
	qwMu.Unlock()
	msg := "Устройства qwdtt подписки сброшены на сервере."
	if en {
		qwMarkLog()
		qwService("restart")
		go qwApplyConf(true)
		msg += " qwdtt переподключается."
	}
	return msg, nil
}
