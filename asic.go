package main

// Модуль ASIC (rn-asic): отдельная программа из релиза панели, ставится и удаляется по желанию.
// Слушает 127.0.0.1:9300; браузер ходит к нему через панель: /api/asic/<x> → /api/<x> модуля
// (вход в панель и защита от чужих сайтов — как у остальных запросов).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const asicSvc = "/opt/etc/init.d/S96rn-asic"

var asicAddr = "127.0.0.1:9300" // var — для тестов

var asicSpec = clientSpec{Key: "asic", Title: "Модуль ASIC", Bin: "/opt/sbin/rn-asic", Proc: "rn-asic"}

func asicAsset() string { return "rn-asic-linux-" + runtime.GOARCH }

func asicDir() string { return rnDir + "/asic" }

// Служба с циклом перезапуска; часовой пояс — как у панели (Entware сам пояс Keenetic не знает).
const asicSvcTmpl = `#!/bin/sh
# Модуль ASIC для RedNetLine Panel. Цикл с перезапуском.
BIN=/opt/sbin/rn-asic; LOG=/opt/var/log/rn-asic.log; PIDF=/var/run/rn-asic-loop.pid
loop() {
  while :; do
    $BIN -dir @DIR@ -listen @ADDR@ -tz '@TZ@' >>$LOG 2>&1
    sleep 10
  done
}
case "$1" in
  start)   [ -f $PIDF ] && kill -0 $(cat $PIDF) 2>/dev/null && exit 0
           [ -x $BIN ] || { echo "not installed"; exit 0; }
           ( loop ) </dev/null >/dev/null 2>&1 & echo $! > $PIDF ;;
  stop)    [ -f $PIDF ] && kill $(cat $PIDF) 2>/dev/null; rm -f $PIDF; killall rn-asic 2>/dev/null ;;
  restart) $0 stop; sleep 1; $0 start ;;
  status)  pidof rn-asic >/dev/null && echo alive || echo dead ;;
esac
`

func asicScript() string {
	tz := time.Local.String()
	if tz == "Local" || strings.ContainsAny(tz, "'\n") {
		tz = ""
	}
	r := strings.NewReplacer("@DIR@", asicDir(), "@ADDR@", asicAddr, "@TZ@", tz)
	return r.Replace(asicSvcTmpl)
}

func asicService(action string) error {
	if err := os.WriteFile(asicSvc, []byte(asicScript()), 0755); err != nil {
		return err
	}
	_, err := runShort(20*time.Second, asicSvc, action)
	return err
}

func asicInstall() (string, error) {
	msg, err := installClient(asicSpec)
	if err != nil {
		return "", err
	}
	os.MkdirAll(asicDir(), 0700)
	if err := asicService("restart"); err != nil {
		return msg, err
	}
	return msg + " Модуль запущен.", nil
}

// asicRemove — программа, служба и журнал; данные (пароли ASIC, график) — только если purge.
func asicRemove(purge bool) (string, error) {
	if _, err := os.Stat(asicSvc); err == nil {
		runShort(20*time.Second, asicSvc, "stop")
	}
	os.Remove(asicSvc)
	os.Remove(asicSpec.Bin)
	os.Remove(asicSpec.verPath())
	os.Remove("/opt/var/log/rn-asic.log")
	if purge {
		os.RemoveAll(asicDir())
		return "Модуль ASIC удалён вместе с паролями и графиком.", nil
	}
	return "Модуль ASIC удалён (пароли ASIC и график сохранены).", nil
}

// asicBoot — после старта панели: обновить службу (пояс мог смениться) и запустить модуль.
func asicBoot() {
	if asicSpec.installed() == "" {
		return
	}
	if err := asicService("start"); err != nil {
		log.Printf("asic: %v", err)
	}
}

var asicHTTP = &http.Client{Timeout: 200 * time.Second, // применение режима с проверкой — до ~2 мин
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func handleASIC(w http.ResponseWriter, r *http.Request) {
	if asicSpec.installed() == "" {
		jsonOut(w, 200, resp{"notInstalled": true})
		return
	}
	op := strings.TrimPrefix(r.URL.Path, "/api/asic/")
	// чтение — GET, остальное только POST (POST панель пропускает лишь с X-Requested-With: mdui)
	readOnly := map[string]bool{"state": true, "alerts": true, "presets": true, "open": true, "history": true, "modes": true, "energy": true}
	if (r.Method != http.MethodGet && r.Method != http.MethodPost) || (readOnly[op] != (r.Method == http.MethodGet) && !(op == "apply-all" && r.Method == http.MethodGet)) {
		jsonOut(w, 405, resp{"error": "метод не разрешён"})
		return
	}
	q := r.URL.Query()
	if op == "open" {
		// логин и пароль ASIC в адресе — только если вход в панель защищён паролем роутера:
		// иначе любой в домашней сети (гости, «умные» устройства) получил бы пароли ASIC
		nq := url.Values{"ip": {q.Get("ip")}}
		if loginRequired() {
			nq.Set("creds", "1")
		}
		q = nq
	}
	u := "http://" + asicAddr + "/api/" + op
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequest(r.Method, u, io.LimitReader(r.Body, 1<<20))
	if err != nil {
		jsonOut(w, 400, resp{"error": "неверный запрос"})
		return
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := asicHTTP.Do(req)
	if err != nil {
		jsonOut(w, 503, resp{"error": "модуль ASIC не отвечает — он запускается или остановлен", "down": true})
		return
	}
	defer res.Body.Close()
	if loc := res.Header.Get("Location"); loc != "" && res.StatusCode/100 == 3 {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.Redirect(w, r, loc, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(res.StatusCode)
	io.Copy(w, io.LimitReader(res.Body, 4<<20))
}

// asicAlertLoop — раз в минуту забрать уведомления модуля и поставить в очередь событий сайта
// (сайт отправит их в Telegram, если он привязан к подписке). Номер последнего — в файле, чтобы
// после перезапуска панели не слать повторно.
func asicAlertLoop() {
	lastFile := rnDir + "/asic-alerts.last"
	var last int64
	if b, err := os.ReadFile(lastFile); err == nil {
		last, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	for {
		time.Sleep(time.Minute)
		if asicSpec.installed() == "" {
			continue
		}
		res, err := asicHTTP.Get("http://" + asicAddr + "/api/alerts?after=" + strconv.FormatInt(last, 10))
		if err != nil {
			continue
		}
		var out struct {
			Alerts []struct {
				ID        int64  `json:"id"`
				Kind      string `json:"kind"`
				IP        string `json:"ip"`
				Model     string `json:"model"`
				Hashrate  string `json:"hashrate"`
				Threshold string `json:"threshold"`
				Action    string `json:"action"`
				TempC     int    `json:"tempC"`
				TempLimit int    `json:"tempLimit"`
			} `json:"alerts"`
		}
		json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out)
		res.Body.Close()
		for _, a := range out.Alerts {
			if a.ID <= last {
				continue
			}
			last = a.ID
			if !siteAcceptsASICEvent(a.Kind) {
				continue // тип, который сайт пока не принимает (перегрев и т.п.) — только в журнале модуля
			}
			if !siteKnowsASIC() || getSettings().ASICNotifyOff {
				continue // сайт ещё не принимает события ASIC / уведомления выключены (в журнале модуля всё есть)
			}
			if !asicSpamOK(a.IP, a.Kind, time.Now()) {
				continue
			}
			queueASICEvent(a.Kind, asicEvent{IP: a.IP, Model: cleanModel(a.Model), Hashrate: a.Hashrate, Threshold: a.Threshold, Action: a.Action, TempC: a.TempC, TempLimit: a.TempLimit})
		}
		if len(out.Alerts) > 0 {
			writeSecret(lastFile, []byte(strconv.FormatInt(last, 10)+"\n"))
		}
	}
}

// siteKnowsASIC — сайт поддерживает уведомления ASIC (в конфиге есть telegramLinked).
func siteKnowsASIC() bool {
	devMu.Lock()
	defer devMu.Unlock()
	return dev.Token != "" && devState.cfg != nil && devState.cfg.TelegramLinked != nil
}

// ---------- закрепление IP ASIC в Keenetic (постоянная аренда DHCP) ----------

var asicMacRe = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// asicPins — MAC → IP постоянных аренд DHCP из конфигурации Keenetic.
func asicPins() map[string]string {
	out := map[string]string{}
	rc, err := ndm("show running-config")
	if err != nil {
		return out
	}
	for _, l := range strings.Split(rc, "\n") {
		f := strings.Fields(strings.TrimSpace(l))
		// ip dhcp host <mac> <ip>
		if len(f) >= 5 && f[0] == "ip" && f[1] == "dhcp" && f[2] == "host" && asicMacRe.MatchString(strings.ToLower(f[3])) && net.ParseIP(f[4]).To4() != nil {
			out[strings.ToLower(f[3])] = f[4]
		}
	}
	return out
}

// asicPin — закрепить за MAC ASIC его текущий IP. MAC берём у модуля (из ARP роутера), не от браузера.
func asicPin(ip string) (string, error) {
	var s asicState
	if err := asicGet("/api/state?lite=1", &s); err != nil {
		return "", errors.New("модуль ASIC не отвечает")
	}
	mac := ""
	for _, m := range s.Miners {
		if m.IP == ip {
			mac = strings.ToLower(m.MAC)
		}
	}
	p := net.ParseIP(ip).To4()
	if p == nil || !p.IsPrivate() || !asicMacRe.MatchString(mac) {
		return "", errors.New("у этого ASIC не известен MAC — нажмите «Найти ASIC» и повторите")
	}
	if cur, ok := asicPins()[mac]; ok {
		if cur == ip {
			return "IP " + ip + " уже закреплён за этим ASIC.", nil
		}
		return "", fmt.Errorf("за этим ASIC в Keenetic уже закреплён другой адрес (%s) — поменяйте его в веб-интерфейсе роутера", cur)
	}
	if _, err := ndm("ip dhcp host " + mac + " " + p.String()); err != nil {
		return "", fmt.Errorf("Keenetic не принял аренду: %v", err)
	}
	ndm("system configuration save")
	log.Printf("asic: IP %s закреплён за %s в Keenetic", p, mac)
	return "IP " + p.String() + " закреплён за ASIC в Keenetic (постоянная аренда DHCP).", nil
}

// siteAcceptsASICEvent — сайт объявляет принимаемые типы в конфиге (asicEvents); без списка — базовые три.
func siteAcceptsASICEvent(kind string) bool {
	devMu.Lock()
	var list []string
	if devState.cfg != nil {
		list = devState.cfg.ASICEvents
	}
	devMu.Unlock()
	if len(list) == 0 {
		list = []string{"asic_hash_low", "asic_rebooted", "asic_recovered"}
	}
	for _, k := range list {
		if k == kind {
			return true
		}
	}
	return false
}
