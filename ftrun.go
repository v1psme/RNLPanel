// FreeTurn на роутере: клиент (rn-freeturn, провайдер vk — обычные звонки VK) + WireGuard в Keenetic.
//
// Звонки VK и веб-сессия VK (куки) — личные данные абонента: вводятся в панели и хранятся только на роутере
// (rnDir/freeturn, 0600), на сайт и в подписку не уходят. С сайта берутся локации: сервер (peer), параметры
// клиента из ссылки freeturn:// и ключи WireGuard. Панель сама создаёт WireguardN с точкой входа
// 127.0.0.1:9101 — это порт, который слушает клиент.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ftPort = 9101
	ftSvc  = "/opt/etc/init.d/S95rn-freeturn"
	ftLog  = "/opt/var/log/rn-freeturn.log"
)

var ftDir = func() string { return rnDir + "/freeturn" }

type ftState struct {
	Enabled  bool     `json:"enabled"`
	Location string   `json:"location,omitempty"` // код локации ("" — первая доступная)
	Links    []string `json:"links,omitempty"`    // ссылки на звонки VK — секрет абонента
	Iface    string   `json:"iface,omitempty"`
	WGSum    string   `json:"wgSum,omitempty"`
	Err      string   `json:"err,omitempty"`
	Name     string   `json:"name,omitempty"`
	Peer     string   `json:"peer,omitempty"`
	// настройки
	Streams     int    `json:"streams,omitempty"`   // 0 — из ссылки
	SPC         int    `json:"spc,omitempty"`       // потоков на один кеш кредов
	Transport   string `json:"transport,omitempty"` // tcp | udp
	Platform    string `json:"platform,omitempty"`  // desktop | mobile
	DNSMode     string `json:"dnsMode,omitempty"`   // auto | plain | doh
	AutoRestart bool   `json:"autoRestart"`
	RestartH    int    `json:"restartH,omitempty"`
	CookiesAt   string `json:"cookiesAt,omitempty"`
	started     time.Time
	restarted   time.Time
}

var (
	ftMu sync.Mutex
	ft   ftState
	ftLd bool
)

func ftLoad() {
	if ftLd {
		return
	}
	ftLd = true
	if b, err := os.ReadFile(ftDir() + "/state.json"); err == nil {
		json.Unmarshal(b, &ft)
	}
}

func ftSave() {
	b, _ := json.MarshalIndent(ft, "", " ")
	writeSecret(ftDir()+"/state.json", b)
}

func ftCookiesPath() string { return ftDir() + "/vk_session.txt" }

// ftLoc — выбранная локация с сайта: имя, peer, параметры ссылки, ключи WireGuard.
type ftLoc struct {
	Code, Name, Peer, CID string
	Link                  FreeTurnLink
	WG                    WGConf
}

func ftSource(code string) (ftLoc, error) {
	devMu.Lock()
	c := devState.cfg
	devMu.Unlock()
	if c == nil || c.FreeTurn == nil {
		return ftLoc{}, errors.New("нет данных FreeTurn: привяжите роутер к подписке")
	}
	if !c.FreeTurn.Enabled {
		return ftLoc{}, errors.New("FreeTurn выключен на сайте")
	}
	for _, l := range c.FreeTurn.Locations {
		if code != "" && l.Code != code {
			continue
		}
		if l.WG == nil {
			continue
		}
		loc := ftLoc{Code: l.Code, Name: l.NameRu, Peer: l.Peer, CID: l.ClientID}
		if l.Link != "" {
			if fl, err := decodeFreeTurnLink(l.Link); err == nil {
				loc.Link = fl
				loc.Peer = firstNonEmpty(loc.Peer, fl.Peer)
				loc.CID = firstNonEmpty(loc.CID, fl.CID)
			}
		}
		w := WGConf{PrivateKey: l.WG.PrivateKey, Address: strings.Split(l.WG.Address, "/")[0], PublicKey: l.WG.PeerPublicKey, MTU: l.WG.MTU}
		if l.WG.PresharedKey != nil {
			w.PresharedKey = *l.WG.PresharedKey
		}
		if l.WG.Keepalive != nil {
			w.Keepalive = *l.WG.Keepalive
		}
		// та же проверка, что и для конфига qwdtt
		wc, err := parseWGConf(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nMTU = %d\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nPersistentKeepalive = %d\n",
			w.PrivateKey, w.Address, w.MTU, w.PublicKey, w.PresharedKey, w.Keepalive))
		if err != nil {
			return ftLoc{}, fmt.Errorf("ключи WireGuard локации %s: %v", l.Code, err)
		}
		loc.WG = wc
		if loc.Peer == "" {
			return ftLoc{}, fmt.Errorf("у локации %s нет адреса сервера", l.Code)
		}
		return loc, nil
	}
	return ftLoc{}, errors.New("нет доступной локации FreeTurn")
}

// decodeFreeTurnLink — freeturn://<base64url JSON> без проверки обязательных полей.
func decodeFreeTurnLink(l string) (FreeTurnLink, error) {
	var f FreeTurnLink
	b64 := strings.TrimRight(strings.TrimPrefix(strings.TrimSpace(l), "freeturn://"), "=")
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(b64)
	}
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(raw, &f)
}

var vkCallRe = regexp.MustCompile(`^https://(vk\.com|vk\.ru|m\.vk\.com|m\.vk\.ru)/call/join/[A-Za-z0-9_-]{10,}$`)

// ftParseLinks — ссылки на звонки VK из текста (по одной в строке или через запятую).
func ftParseLinks(text string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, l := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == ',' || r == ' ' || r == '\r' || r == '\t' }) {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if u, err := url.Parse(l); err == nil && u.RawQuery != "" {
			l = strings.SplitN(l, "?", 2)[0]
		}
		l = strings.TrimRight(l, "/")
		if !vkCallRe.MatchString(l) {
			return nil, fmt.Errorf("«%s» — это не ссылка на звонок VK (нужна вида https://vk.com/call/join/…)", shorten(l, 40))
		}
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	if len(out) > 20 {
		return nil, errors.New("не больше 20 ссылок")
	}
	return out, nil
}

func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

var cookieNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// ftParseCookies — строка «Cookie:» из браузера или vk_session.json. Возвращает нормализованный текст и
// число кук; remixsid обязателен (без него VK не считает сессию входом).
func ftParseCookies(text string) (string, int, error) {
	t := strings.TrimSpace(text)
	if strings.HasPrefix(t, "{") {
		var j struct {
			Cookies string `json:"cookies"`
		}
		if json.Unmarshal([]byte(t), &j) != nil || j.Cookies == "" {
			return "", 0, errors.New("файл сессии не распознан: нужен vk_session.json с полем cookies")
		}
		t = j.Cookies
	}
	t = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(t, "Cookie:"), "cookie:"))
	var parts []string
	has := false
	for _, p := range strings.Split(t, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !cookieNameRe.MatchString(k) || v == "" || strings.ContainsAny(v, "\r\n") {
			continue
		}
		if strings.HasPrefix(k, "remixsid") {
			has = true
		}
		parts = append(parts, k+"="+v)
	}
	if len(parts) == 0 {
		return "", 0, errors.New("куки не распознаны — скопируйте значение заголовка Cookie целиком")
	}
	_ = has // какие куки нужны login.vk.ru, решает сам VK — проверяем запросом ftProbeVK
	if len(parts) < 2 {
		return "", 0, errors.New("кук слишком мало — скопируйте строку Cookie целиком")
	}
	return strings.Join(parts, "; "), len(parts), nil
}

func ftEnv(loc ftLoc, st ftState) string {
	n := st.Streams
	if n <= 0 {
		n = loc.Link.N
	}
	if n <= 0 || n > 64 {
		n = 12
	}
	spc := st.SPC
	if spc <= 0 {
		spc = loc.Link.SPC
	}
	tr := firstNonEmpty(st.Transport, loc.Link.Transport, "tcp")
	dns := firstNonEmpty(st.DNSMode, loc.Link.DNS, "auto")
	plat := firstNonEmpty(st.Platform, "desktop")
	e := "PEER=" + shq(loc.Peer) + "\nLISTEN=" + shq("127.0.0.1:"+strconv.Itoa(ftPort)) + "\nLINKS=" + shq(strings.Join(st.Links, ",")) +
		"\nN=" + strconv.Itoa(n) + "\nTT=" + shq(tr) + "\nDNS=" + shq(dns) + "\nPLAT=" + shq(plat) + "\nCID=" + shq(loc.CID) + "\nSPC="
	if spc > 0 {
		e += strconv.Itoa(spc)
	}
	return e + "\n"
}

const ftSvcScript = `#!/bin/sh
# FreeTurn для RedNetLine Panel: обычные звонки VK + сессия VK абонента; WireGuard в Keenetic создаёт панель.
BIN=/opt/sbin/rn-freeturn; DIR=/opt/etc/rnkeenpanel/freeturn; LOG=/opt/var/log/rn-freeturn.log; PIDF=/var/run/rn-freeturn-loop.pid
loop() {
  while :; do
    . $DIR/run.env
    cd $DIR
    $BIN -provider vk -peer "$PEER" -listen "$LISTEN" -links "$LINKS" -n "$N" -transport "$TT" -mode udp -dns-mode "$DNS" -platform "$PLAT" ${CID:+-client-id "$CID"} ${SPC:+-streams-per-cred "$SPC"} -vk-cookies-file $DIR/vk_session.txt 2>&1 | sed '/remixsid\|Cookie:/d' >>$LOG
    if tail -n 8 $LOG | grep -q VK_SESSION_EXPIRED; then
      logger -t rn-freeturn "VK session rejected, stopping until cookies are updated"
      echo "$(date '+%Y/%m/%d %H:%M:%S') [RN] сессия VK отклонена — FreeTurn остановлен до обновления кук" >>$LOG
      rm -f $DIR/enabled $PIDF; exit 0
    fi
    logger -t rn-freeturn "exited, restart in 10 s"
    sleep 10
  done
}
case "$1" in
  start)   [ -f $PIDF ] && kill -0 $(cat $PIDF) 2>/dev/null && exit 0
           [ -x $BIN ] && [ -f $DIR/run.env ] && [ -f $DIR/enabled ] && [ -s $DIR/vk_session.txt ] || { echo "not configured"; exit 0; }
           ( loop ) </dev/null >/dev/null 2>&1 & echo $! > $PIDF ;;
  stop)    [ -f $PIDF ] && kill $(cat $PIDF) 2>/dev/null; rm -f $PIDF; killall rn-freeturn 2>/dev/null ;;
  restart) $0 stop; sleep 2; $0 start ;;
  status)  pidof rn-freeturn >/dev/null && echo alive || echo dead ;;
esac
`

func ftService(action string) error {
	if err := os.WriteFile(ftSvc, []byte(ftSvcScript), 0755); err != nil {
		return err
	}
	_, err := runShort(30*time.Second, ftSvc, action)
	return err
}

func ftStart(loc string) (string, error) {
	if ftSpec.installed() == "" {
		return "", errors.New("клиент FreeTurn не установлен — «Установить»")
	}
	if err := lowMemory(); err != nil {
		return "", err
	}
	ftMu.Lock()
	ftLoad()
	if loc != "" {
		ft.Location = loc
	}
	st := ft
	ftMu.Unlock()
	if _, err := os.Stat(ftCookiesPath()); err != nil {
		return "", errors.New("нет сессии VK — откройте «Настройки» и вставьте куки VK")
	}
	if len(st.Links) == 0 {
		return "", errors.New("нет ссылок на звонки VK — откройте «Настройки» и вставьте ссылки")
	}
	l, err := ftSource(st.Location)
	if err != nil {
		return "", err
	}
	iface, err := ensureWG(st.Iface, wgDescPfx+"FreeTurn "+mhDescSafe(firstNonEmpty(l.Name, l.Code)), l.WG, ftPort)
	ftMu.Lock()
	defer ftMu.Unlock()
	if err != nil {
		ft.Err = err.Error()
		ftSave()
		return "", err
	}
	newIface := iface != ft.Iface
	ft.Iface, ft.Location, ft.Name, ft.Peer, ft.Enabled, ft.Err = iface, l.Code, l.Name, l.Peer, true, ""
	ft.started = time.Now()
	if err := writeSecret(ftDir()+"/run.env", []byte(ftEnv(l, ft))); err != nil {
		return "", err
	}
	os.WriteFile(ftDir()+"/enabled", []byte("1\n"), 0600)
	syncDir(ftDir())
	ftSave()
	if newIface {
		mhClearWdMark(iface)
		go autoAddToPolicy(iface)
	}
	if err := ftService("restart"); err != nil {
		return "", err
	}
	log.Printf("freeturn: started (%s, %s)", l.Code, iface)
	return fmt.Sprintf("FreeTurn запущен (%s), WireGuard %s.", firstNonEmpty(l.Name, l.Code), iface), nil
}

func ftStop() (string, error) {
	ftMu.Lock()
	ftLoad()
	ft.Enabled = false
	os.Remove(ftDir() + "/enabled")
	syncDir(ftDir())
	ftSave()
	iface := ft.Iface
	ftMu.Unlock()
	ftService("stop")
	setWGUp(iface, false)
	return "FreeTurn остановлен" + map[bool]string{true: ", " + iface + " выключен.", false: "."}[iface != ""], nil
}

func ftRemove() (string, error) {
	ftStop()
	ftMu.Lock()
	iface := ft.Iface
	ft.Iface = ""
	ftSave()
	ftMu.Unlock()
	dropWG(iface)
	os.Remove(ftDir() + "/run.env")
	return "FreeTurn выключен, WireGuard " + iface + " удалён.", nil
}

type ftInput struct {
	Action, Location             string
	Links, Cookies               *string
	ClearCookies                 bool
	Streams, SPC, RestartH       *int
	Transport, Platform, DNSMode *string
	AutoRestart                  *bool
	Size                         int
}

func ftSaveSettings(in ftInput) (string, error) {
	ftMu.Lock()
	ftLoad()
	n := ft
	ftMu.Unlock()
	var notes []string
	if in.Links != nil {
		l, err := ftParseLinks(*in.Links)
		if err != nil {
			return "", err
		}
		if len(l) > 0 || strings.TrimSpace(*in.Links) == "-" {
			n.Links = l
			notes = append(notes, fmt.Sprintf("ссылок на звонки: %d", len(l)))
		}
	}
	if in.ClearCookies {
		os.Remove(ftCookiesPath())
		n.CookiesAt = ""
		notes = append(notes, "сессия VK удалена")
	} else if in.Cookies != nil && strings.TrimSpace(*in.Cookies) != "" {
		c, cnt, err := ftParseCookies(*in.Cookies)
		if err != nil {
			return "", err
		}
		ok, info := ftProbeVK(c)
		if !ok {
			return "", errors.New("VK не принял эти куки (" + info + "). Возьмите строку Cookie из запроса к login.vk.ru — см. инструкцию; куки не сохранены")
		}
		if err := writeSecret(ftCookiesPath(), []byte(c+"\n")); err != nil {
			return "", err
		}
		n.CookiesAt = time.Now().Format("02.01.2006 15:04")
		n.Err = ""
		notes = append(notes, fmt.Sprintf("VK принял сессию, она сохранена (кук: %d)", cnt))
	}
	pick := func(p *string, allowed ...string) (string, bool, error) {
		if p == nil {
			return "", false, nil
		}
		v := strings.TrimSpace(*p)
		if v == "" {
			return "", true, nil
		}
		for _, a := range allowed {
			if v == a {
				return v, true, nil
			}
		}
		return "", false, fmt.Errorf("недопустимое значение «%s»", v)
	}
	for _, x := range []struct {
		dst *string
		p   *string
		a   []string
	}{{&n.Transport, in.Transport, []string{"tcp", "udp"}}, {&n.Platform, in.Platform, []string{"desktop", "mobile"}}, {&n.DNSMode, in.DNSMode, []string{"auto", "plain", "doh"}}} {
		if v, ok, err := pick(x.p, x.a...); err != nil {
			return "", err
		} else if ok {
			*x.dst = v
		}
	}
	if in.Streams != nil {
		if *in.Streams < 0 || *in.Streams > 64 {
			return "", errors.New("потоков — от 1 до 64")
		}
		n.Streams = *in.Streams
	}
	if in.SPC != nil {
		if *in.SPC < 0 || *in.SPC > 50 {
			return "", errors.New("потоков на кеш — от 1 до 50")
		}
		n.SPC = *in.SPC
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
	ftMu.Lock()
	n.started, n.restarted = ft.started, ft.restarted
	ft = n
	ftSave()
	en := ft.Enabled
	ftMu.Unlock()
	msg := "Сохранено"
	if len(notes) > 0 {
		msg += ": " + strings.Join(notes, ", ")
	}
	msg += "."
	if en {
		m, err := ftStart("")
		if err != nil {
			return "", err
		}
		msg += " " + m
	}
	return msg, nil
}

// ftCheckSession — VK отклонил сессию: клиент остановлен скриптом, панель показывает причину.
func ftCheckSession() {
	ftMu.Lock()
	en := ft.Enabled
	ftMu.Unlock()
	if !en {
		return
	}
	if _, err := os.Stat(ftDir() + "/enabled"); err == nil {
		return
	}
	for _, l := range lastLines(ftLog, 12) {
		if strings.Contains(l, "VK_SESSION_EXPIRED") || strings.Contains(l, "сессия VK отклонена") {
			ftMu.Lock()
			ft.Enabled = false
			ft.Err = "VK отклонил сессию — скопируйте куки из запроса web_token к login.vk.ru (см. «Настройки» → инструкция) и вставьте заново, затем «Запустить»."
			ftSave()
			iface := ft.Iface
			ftMu.Unlock()
			setWGUp(iface, false)
			log.Printf("freeturn: VK session rejected, stopped")
			return
		}
	}
}

func ftAutoRestart() {
	ftCheckSession()
	ftMu.Lock()
	s := ft
	ftMu.Unlock()
	if !s.Enabled || !s.AutoRestart || time.Since(s.restarted) < 5*time.Minute || time.Since(s.started) < 2*time.Minute {
		return
	}
	why := ""
	switch {
	case s.RestartH > 0 && time.Since(s.started) > time.Duration(s.RestartH)*time.Hour:
		why = fmt.Sprintf("по интервалу %d ч", s.RestartH)
	case pidOf("rn-freeturn") == "":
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
	if _, err := os.Stat(ftDir() + "/enabled"); err != nil {
		return // остановлен скриптом (например, сессия VK отклонена) — не перезапускаем
	}
	log.Printf("freeturn: auto restart (%s)", why)
	ftMu.Lock()
	ft.restarted, ft.started = time.Now(), time.Now()
	ftMu.Unlock()
	ftService("restart")
}

func ftLoop() {
	time.Sleep(30 * time.Second)
	ftMu.Lock()
	ftLoad()
	en := ft.Enabled
	ftMu.Unlock()
	if en && pidOf("rn-freeturn") == "" {
		ftService("start")
	}
	for {
		ftAutoRestart()
		time.Sleep(15 * time.Second)
	}
}

func ftRunStatus() resp {
	ftMu.Lock()
	ftLoad()
	s := ft
	ftMu.Unlock()
	_, cerr := os.Stat(ftCookiesPath())
	r := resp{"enabled": s.Enabled, "running": pidOf("rn-freeturn") != "", "location": s.Location, "name": s.Name, "peer": s.Peer,
		"iface": s.Iface, "err": s.Err, "port": ftPort, "links": len(s.Links), "cookies": cerr == nil, "cookiesAt": s.CookiesAt,
		"settings": resp{"streams": s.Streams, "spc": s.SPC, "transport": s.Transport, "platform": firstNonEmpty(s.Platform, "desktop"),
			"dnsMode": s.DNSMode, "autoRestart": s.AutoRestart, "restartH": s.RestartH}}
	var masked []string
	for _, l := range s.Links {
		i := strings.LastIndex(l, "/")
		masked = append(masked, l[:i+1]+shorten(l[i+1:], 6))
	}
	r["linksMasked"] = masked
	if s.Iface != "" {
		if st := wgStats(s.Iface); st != nil {
			r["wg"] = st
		}
	}
	if l, err := ftSource(s.Location); err == nil {
		r["linkStreams"], r["linkTransport"], r["linkSPC"] = l.Link.N, l.Link.Transport, l.Link.SPC
	} else {
		r["sourceErr"] = err.Error()
	}
	return r
}

func handleFTRun(in ftInput) (any, error) {
	switch in.Action {
	case "start":
		return ftStart(in.Location)
	case "stop":
		return ftStop()
	case "remove":
		return ftRemove()
	case "save":
		return ftSaveSettings(in)
	case "test":
		ftMu.Lock()
		iface := ft.Iface
		ftMu.Unlock()
		if iface == "" {
			return nil, errors.New("WireGuard FreeTurn ещё не создан — запустите FreeTurn")
		}
		return wgTest("nwg"+strings.TrimPrefix(iface, "Wireguard"), in.Size), nil
	}
	return nil, errors.New("неизвестное действие")
}

// ftProbeVK — один запрос web_token к login.vk.ru (как делает клиент FreeTurn): принимает ли VK эти куки.
// Токен из ответа не сохраняется и не показывается.
func ftProbeVK(cookies string) (bool, string) {
	req, err := http.NewRequest("POST", "https://login.vk.ru/?act=web_token", strings.NewReader("version=1&app_id=6287487"))
	if err != nil {
		return false, err.Error()
	}
	req.Header.Set("Origin", "https://vk.ru")
	req.Header.Set("Referer", "https://vk.ru/")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookies)
	c := &http.Client{Timeout: 15 * time.Second, Transport: transport4}
	resp, err := c.Do(req)
	if err != nil {
		return false, "VK недоступен: " + shortErr(err)
	}
	defer resp.Body.Close()
	var out struct {
		Type      string `json:"type"`
		ErrorInfo string `json:"error_info"`
		Data      struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return false, fmt.Sprintf("неожиданный ответ VK, HTTP %d", resp.StatusCode)
	}
	if out.Type == "okay" && out.Data.AccessToken != "" {
		return true, "ok"
	}
	return false, firstNonEmpty(out.ErrorInfo, out.Type, "отказ")
}
