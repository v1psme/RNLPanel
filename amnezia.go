// Amnezia VPN: AmneziaWG-подключение Keenetic из подписки RedNetLine.
//
// Сайт отдаёт в /api/device/config блок "amnezia": конфиг активной версии (и, если настроен, резервный —
// те же ключи, другая точка входа) в виде wg-quick текста с параметрами обфускации (Jc, Jmin, Jmax,
// S1–S4, H1–H4, I1–I5 …). Панель сама создаёт и обновляет WireguardN «RN Amnezia …» штатными
// командами Keenetic (как WireGuard для qwdtt), держит его первым в выбранной политике и при потере
// рукопожатия переключается на резервный конфиг. Ключи в журнал не попадают.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type amSite struct {
	Enabled       bool   `json:"enabled"`
	ActiveVersion string `json:"activeVersion"`
	VersionLabel  string `json:"versionLabel"`
	Location      *struct {
		Code   string `json:"code"`
		NameRu string `json:"nameRu"`
		NameEn string `json:"nameEn"`
	} `json:"location"`
	Configs []struct {
		Version string `json:"version"`
		Label   string `json:"label"`
		Backup  bool   `json:"backup"`
		Conf    string `json:"conf"`
	} `json:"configs"`
}

// amState — rnDir/amnezia.json (0600).
type amState struct {
	Off     bool   `json:"off,omitempty"` // пользователь выключил канал
	Iface   string `json:"iface,omitempty"`
	ConfSum string `json:"confSum,omitempty"`
	Backup  bool   `json:"backup,omitempty"` // сейчас стоит резервный конфиг
	Err     string `json:"err,omitempty"`
	Warn    string `json:"warn,omitempty"`
	Since   int64  `json:"since,omitempty"` // когда применён текущий конфиг (unix)
	Need    string `json:"need,omitempty"`
	// подключение с тем же сервером и адресом, созданное до панели: не дублируем, предлагаем передать панели
	Found     string   `json:"found,omitempty"`
	FoundDesc string   `json:"foundDesc,omitempty"`
	Adopt     string   `json:"adopt,omitempty"`    // пользователь согласился передать его панели
	Old       string   `json:"old,omitempty"`      // другие ручные подключения к тому же серверу (старые версии)   // какую версию AmneziaWG выбрать в личном кабинете
	Policy    string   `json:"policy,omitempty"`   // устарело (одна политика) — переносится в Policies
	Policies  []string `json:"policies,omitempty"` // политики, где канал держится первым
	PolSet    bool     `json:"polSet,omitempty"`   // пользователь выбирал сам (иначе берутся политики, где канал уже стоит)
	// проверка связи: канал считается сломанным, только если сайт открывается через основное подключение
	NotifyOff bool   `json:"notifyOff,omitempty"` // не сообщать о поломке на сайт
	Flips     int    `json:"flips,omitempty"`     // переходов основной↔резервный подряд без рукопожатия
	Down      bool   `json:"down,omitempty"`      // о поломке уже сообщено
	Check     string `json:"check,omitempty"`     // итог последней проверки
	CheckAt   int64  `json:"checkAt,omitempty"`
}

var (
	amMu   sync.Mutex
	am     amState
	amLd   bool
	amWake = make(chan struct{}, 1)
)

func amPath() string { return rnDir + "/amnezia.json" }

func amLoad() {
	if amLd {
		return
	}
	amLd = true
	if b, err := os.ReadFile(amPath()); err == nil {
		json.Unmarshal(b, &am)
	}
}

func amSave() {
	b, _ := json.MarshalIndent(am, "", " ")
	writeSecret(amPath(), b)
}

// ---------- разбор конфига ----------

type awgConf struct {
	WGConf
	Endpoint              string
	ASC                   string // аргументы «wireguard asc …» для новейшей прошивки, "" — без обфускации
	Level                 int    // какая версия AmneziaWG нужна: 0 — обычный WireGuard, 1 — 1.x, 2 — 2.0, 3 — 3.x
	ascBase, ascV2, ascV3 []string
	Unknown               []string // параметры [Interface], которые панель не знает
}

var (
	awgNumRe   = regexp.MustCompile(`^\d{1,10}$`)
	awgRangeRe = regexp.MustCompile(`^\d{1,10}(-\d{1,10})?$`)
	awgHostRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
)

// awgExtras — параметры AmneziaWG 3.x в порядке, в котором их принимает Keenetic после i5.
// pair — у параметра начало и конец диапазона (в конфиге «a-b» или ключи …Start/…End).
var awgExtras = []struct {
	key  string
	pair bool
}{
	{"contentpaddingaddition", true},
	{"rekeyaftertime", true},
	{"rekeytimeout", true},
	{"rejectaftertime", true},
	{"keepalivetimeout", true},
	{"maxhandshakeattempts", true},
	{"randomtrailers", false},
	{"disablecookies", false},
}

func awgNorm(k string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(k) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func awgQuote(v string) (string, error) {
	if strings.ContainsAny(v, "\"\\\n\r") || len(v) > 8192 {
		return "", errors.New("недопустимый символ")
	}
	return `"` + v + `"`, nil
}

func parseAWGConf(text string) (awgConf, error) {
	var a awgConf
	wc, err := parseWGConf(text)
	if err != nil {
		return a, err
	}
	a.WGConf = wc
	iface := map[string]string{}
	sec := ""
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "[") {
			sec = strings.ToLower(strings.Trim(l, "[]"))
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		k, v = awgNorm(k), strings.TrimSpace(v)
		switch sec {
		case "interface":
			iface[k] = v
		case "peer":
			if k == "endpoint" && a.Endpoint == "" {
				a.Endpoint = v
			}
			if k == "persistentkeepalive" { // в AmneziaWG 3.1 — диапазон «15-25»: Keenetic принимает одно число
				lo, _, _ := strings.Cut(v, "-")
				if n, err := strconv.Atoi(strings.TrimSpace(lo)); err == nil && n > 0 && n <= 120 {
					a.Keepalive = n
				}
			}
		}
	}
	host, port, err := net.SplitHostPort(a.Endpoint)
	if p, e := strconv.Atoi(port); err != nil || e != nil || p < 1 || p > 65535 || (net.ParseIP(host) == nil && !awgHostRe.MatchString(host)) {
		return a, errors.New("в конфиге нет точки входа (Endpoint host:port)")
	}
	if net.ParseIP(host) != nil && net.ParseIP(host).To4() == nil {
		return a, errors.New("точка входа IPv6 не поддерживается")
	}
	pn, _ := strconv.Atoi(port)
	a.Endpoint = net.JoinHostPort(host, strconv.Itoa(pn))
	known := map[string]bool{"privatekey": true, "address": true, "mtu": true, "dns": true, "listenport": true}
	if _, ok := iface["jc"]; !ok {
		a.Unknown = awgUnknown(iface, known)
		return a, nil // обычный WireGuard
	}
	// уровень конфига: 1 — AmneziaWG 1.x (Jc…H4 числами), 2 — 2.0 (S3/S4, H диапазонами, I1–I5), 3 — 3.x
	a.Level = 1
	var base, v2, v3 []string
	num := func(dst *[]string, k string, re *regexp.Regexp, def string) error {
		known[k] = true
		v, ok := iface[k]
		if !ok {
			v = def
		}
		if !re.MatchString(v) {
			return fmt.Errorf("параметр %s: «%s»", strings.ToUpper(k[:1])+k[1:], v)
		}
		*dst = append(*dst, v)
		return nil
	}
	for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2"} {
		if err := num(&base, k, awgNumRe, "0"); err != nil {
			return a, err
		}
	}
	for _, k := range []string{"h1", "h2", "h3", "h4"} {
		if err := num(&base, k, awgRangeRe, map[string]string{"h1": "1", "h2": "2", "h3": "3", "h4": "4"}[k]); err != nil {
			return a, err
		}
		if strings.Contains(iface[k], "-") {
			a.Level = 2
		}
	}
	for _, k := range []string{"s3", "s4"} {
		if _, ok := iface[k]; ok {
			a.Level = 2
		}
		if err := num(&v2, k, awgNumRe, "0"); err != nil {
			return a, err
		}
	}
	for _, k := range []string{"i1", "i2", "i3", "i4", "i5"} {
		known[k] = true
		if iface[k] != "" {
			a.Level = 2
		}
		q, err := awgQuote(iface[k])
		if err != nil {
			return a, fmt.Errorf("параметр %s: %v", strings.ToUpper(k), err)
		}
		v2 = append(v2, q)
	}
	// AmneziaWG 3.x (Keenetic 5.2): ключ защиты заголовков и диапазоны таймеров
	hk := ""
	for _, k := range []string{"headerprotectionkey", "hpk"} {
		known[k] = true
		if v := iface[k]; v != "" {
			hk = v
		}
	}
	extra := hk != ""
	for _, e := range awgExtras {
		for _, s := range []string{"", "start", "end"} {
			if _, ok := iface[e.key+s]; ok {
				extra = true
			}
		}
	}
	if extra {
		a.Level = 3
		if !wgKeyRe.MatchString(hk) {
			return a, errors.New("в конфиге AmneziaWG 3 нет ключа защиты заголовков (HeaderProtectionKey)")
		}
		v3 = append(v3, hk)
		for _, e := range awgExtras {
			known[e.key], known[e.key+"start"], known[e.key+"end"] = true, true, true
			st, en := iface[e.key+"start"], iface[e.key+"end"]
			_, has := iface[e.key]
			if v := iface[e.key]; has {
				st, en, _ = strings.Cut(v, "-")
				if en == "" {
					en = st
				}
			}
			if !e.pair {
				switch strings.ToLower(st) {
				case "on", "true", "yes":
					st = "1"
				case "off", "false", "no":
					st = "0"
				case "":
					if !has {
						// панель RedNetLine пишет RandomTrailers только когда он включён на сервере,
						// DisableCookies не пишет вовсе: нет строки — выключено
						st = "0"
					}
				}
			}
			vals := []string{st}
			if e.pair {
				vals = append(vals, en)
			}
			for _, v := range vals {
				if !awgNumRe.MatchString(v) {
					return a, fmt.Errorf("в конфиге AmneziaWG 3 нет параметра %s", e.key)
				}
				v3 = append(v3, v)
			}
		}
	}
	a.ascBase, a.ascV2, a.ascV3 = base, v2, v3
	a.ASC = a.ascFor(3)
	a.Unknown = awgUnknown(iface, known)
	return a, nil
}

// ascFor — аргументы «wireguard asc» для прошивки уровня lvl (см. awgFirmwareLevel). Пусто — прошивка
// этот конфиг не потянет.
func (a awgConf) ascFor(lvl int) string {
	if a.Level == 0 || lvl < a.Level {
		return ""
	}
	args := append([]string{}, a.ascBase...)
	if lvl >= 2 {
		args = append(args, a.ascV2...) // прошивка 5.1+ ждёт все 16 значений; для 1.x — нули и пустые I
	}
	if a.Level >= 3 {
		args = append(args, a.ascV3...)
	}
	return strings.Join(args, " ")
}

func awgUnknown(iface map[string]string, known map[string]bool) []string {
	var u []string
	for k := range iface {
		if !known[k] {
			u = append(u, k)
		}
	}
	return u
}

// ---------- прошивка ----------

// awgFirmwareLevel — какую версию AmneziaWG понимает KeeneticOS (release вида 5.02.B.2.0-2):
// 0 — нет команды asc (до 4.2), 1 — AmneziaWG 1.x (4.2 – 5.0.x), 2 — 2.0 (5.1 Alpha 3+), 3 — 3.1 (5.2 Alpha 11+).
// -1 — версию разобрать не удалось (панель пробует, ответ Keenetic покажет ошибку).
func awgFirmwareLevel(release string) int {
	p := strings.Split(strings.TrimSpace(release), ".")
	if len(p) < 4 {
		return -1
	}
	maj, e1 := strconv.Atoi(p[0])
	mnr, e2 := strconv.Atoi(p[1])
	p[2] = strings.ToUpper(p[2])
	ch, okc := map[string]int{"A": 0, "B": 1, "C": 2}[p[2]]
	n, e3 := strconv.Atoi(p[3])
	if e1 != nil || e2 != nil || e3 != nil || !okc {
		return -1
	}
	v := [4]int{maj, mnr, ch, n}
	less := func(o [4]int) bool {
		for i := range v {
			if v[i] != o[i] {
				return v[i] < o[i]
			}
		}
		return false
	}
	switch {
	case less([4]int{4, 2, 0, 0}):
		return 0
	case less([4]int{5, 1, 0, 3}):
		return 1
	case less([4]int{5, 2, 0, 11}):
		return 2
	}
	return 3
}

var (
	amFwMu      sync.Mutex
	amFwOK      bool // версия прочитана; при неудаче (ndm занят при загрузке) читается снова
	amFw        string
	amFwLvl     = -1
	amFwRelease string
)

func amFirmware() (string, int) {
	amFwMu.Lock()
	defer amFwMu.Unlock()
	if !amFwOK {
		r := ndmField("show version", "release")
		if lvl := awgFirmwareLevel(r); lvl >= 0 {
			t := ndmField("show version", "title")
			if t == "" {
				t = r
			}
			amFw, amFwLvl, amFwRelease, amFwOK = t, lvl, r, true
		}
	}
	return amFw, amFwLvl
}

var awgLevelName = map[int]string{1: "1.5", 2: "2.0", 3: "3.1"}
var awgLevelFw = map[int]string{1: "4.2", 2: "5.1", 3: "5.2 (канал разработчика)"}

// ---------- работа канала ----------

func amSource() (*amSite, bool) {
	devMu.Lock()
	defer devMu.Unlock()
	if dev.Token == "" || devState.cfg == nil {
		return nil, false
	}
	return devState.cfg.Amnezia, true
}

func amDesc(s *amSite, backup bool) string {
	d := "Amnezia"
	if s.Location != nil {
		d += " " + firstNonEmpty(s.Location.NameRu, s.Location.NameEn, s.Location.Code)
	}
	if s.VersionLabel != "" {
		d += " " + s.VersionLabel
	}
	if backup {
		d += " резерв"
	}
	return wgDescPfx + mhDescSafe(d)
}

// amPick — текст конфига: основной или резервный (если резервного нет — основной).
func amPick(s *amSite, backup bool) (string, bool) {
	t, b, _ := amPickV(s, backup)
	return t, b
}

// amPickV — то же и версия AmneziaWG, которую указал сайт для этого конфига.
func amPickV(s *amSite, backup bool) (string, bool, string) {
	var main, bk, mv, bv string
	for _, c := range s.Configs {
		if c.Backup && bk == "" {
			bk, bv = c.Conf, c.Version
		} else if !c.Backup && main == "" {
			main, mv = c.Conf, c.Version
		}
	}
	if mv == "" {
		mv = s.ActiveVersion
	}
	if bv == "" {
		bv = s.ActiveVersion
	}
	if backup && bk != "" {
		return bk, true, bv
	}
	if main == "" {
		return bk, bk != "", bv
	}
	return main, false, mv
}

// awgSiteLevel — уровень по версии с сайта («1.5», «2.0», «3.0»/«3.1»); 0 — не указана.
func awgSiteLevel(v string) int {
	switch {
	case strings.HasPrefix(v, "1."):
		return 1
	case strings.HasPrefix(v, "2."):
		return 2
	case strings.HasPrefix(v, "3."):
		return 3
	}
	return 0
}

func amHasBackup(s *amSite) bool {
	for _, c := range s.Configs {
		if c.Backup {
			return true
		}
	}
	return false
}

// amPinFirst — канал первым в своих политиках. Пока пользователь сам не выбирал, своими считаются
// политики, где канал уже стоит (например, подключение, созданное до панели).
// amPrevWGs — ручные подключения WireGuard к тому же серверу (тот же ключ сервера или тот же адрес
// без порта): так выглядит прежнее подключение другой версии AmneziaWG, которое заменяет канал.
func amPrevWGs(wgs []ndmWG, c awgConf) []string {
	host := func(ep string) string {
		if h, _, err := net.SplitHostPort(ep); err == nil {
			return strings.ToLower(h)
		}
		return strings.ToLower(ep)
	}
	var out []string
	for _, w := range wgs {
		if strings.HasPrefix(w.Desc, wgDescPfx) {
			continue
		}
		if slices.Contains(w.Peers, c.PublicKey) || (w.Endpoint != "" && c.Endpoint != "" && host(w.Endpoint) == host(c.Endpoint)) {
			out = append(out, w.Name)
		}
	}
	return out
}

// amPinFirst — держать канал первым в выбранных политиках. Пока политики не выбраны, берутся те, где
// канал уже стоит, а если его там нет — те, где стоит прежнее ручное подключение к тому же серверу (prev).
func amPinFirst(iface string, prev ...string) {
	if iface == "" {
		return
	}
	rc, err := ndm("show running-config")
	if err != nil {
		return
	}
	pols, _ := parsePolicies(rc)
	amMu.Lock()
	if am.Policy != "" && len(am.Policies) == 0 { // старое состояние
		am.Policies, am.Policy, am.PolSet = []string{am.Policy}, "", true
		amSave()
	}
	if !am.PolSet && len(am.Policies) == 0 {
		for _, x := range pols {
			if !x.Protected && slices.Contains(x.Permits, iface) {
				am.Policies = append(am.Policies, x.Name)
			}
		}
		if len(am.Policies) > 0 {
			log.Printf("amnezia: %s already in policies %v — keeping it first there", iface, am.Policies)
			amSave()
		} else {
			for _, x := range pols {
				if !x.Protected && slices.ContainsFunc(prev, func(o string) bool { return slices.Contains(x.Permits, o) }) {
					am.Policies = append(am.Policies, x.Name)
				}
			}
			if len(am.Policies) > 0 {
				log.Printf("amnezia: %s takes the policies of the previous connection %v: %v", iface, prev, am.Policies)
				amSave()
			}
		}
	}
	want := append([]string(nil), am.Policies...)
	amMu.Unlock()
	changed := false
	for _, x := range pols {
		if x.Protected || !slices.Contains(want, x.Name) || (len(x.Permits) > 0 && x.Permits[0] == iface) {
			continue
		}
		if _, err := ndm("ip policy " + x.Name + " permit global " + iface + " order 0"); err == nil {
			changed = true
			log.Printf("amnezia: %s first in policy %s", iface, x.Name)
		}
	}
	if changed {
		ndm("system configuration save")
	}
}

var amHandshakeLimit = 180 // секунд без рукопожатия до перехода на другой конфиг

// amStep — привести канал к тому, что задано сайтом. Вызывается раз в 30 с и по amWake.
func amStep() {
	amMu.Lock()
	amLoad()
	st := am
	amMu.Unlock()
	src, paired := amSource()
	if !paired && !st.Off {
		// токен отозван (401) или роутер отвязан: работаем на последних настройках, подключение не трогаем
		if st.Iface != "" {
			amHealth(st.Iface)
		}
		return
	}
	want := paired && src != nil && src.Enabled && !st.Off && len(src.Configs) > 0
	if !want {
		if st.Iface != "" {
			if !dropWG(st.Iface) {
				return // Keenetic не ответил — попробую в следующий раз, состояние не теряю
			}
			amMu.Lock()
			am.Iface, am.ConfSum, am.Backup, am.Err, am.Warn, am.Since, am.Flips = "", "", false, "", "", 0, 0
			amSave()
			amMu.Unlock()
			log.Printf("amnezia: channel removed")
		}
		return
	}
	rc, err := ndm("show running-config")
	if err != nil {
		return // Keenetic занят: по пустому ответу нельзя решать, что подключения нет
	}
	wgs := parseWGs(rc)
	if st.Iface != "" {
		i := slices.IndexFunc(wgs, func(w ndmWG) bool { return w.Name == st.Iface })
		if i < 0 || !strings.HasPrefix(wgs[i].Desc, wgDescPfx) {
			st.Iface, st.ConfSum = "", "" // интерфейс удалили вручную — создать заново
		}
	}
	// нет рукопожатия дольше лимита — переключиться между основным и резервным; при повторных
	// неудачах интервал растёт (3, 6, 12, 24, 30 мин), чтобы не переписывать настройки роутера без конца
	if st.Iface != "" && amHasBackup(src) && st.Since > 0 && time.Now().Unix()-st.Since > amFlipAfter(st.Flips) {
		other, _ := amPick(src, !st.Backup)
		cur, _ := amPick(src, st.Backup)
		if r := wgStats(st.Iface); r != nil && other != cur {
			hs, ok := r["handshake"].(int)
			if !ok || hs <= 0 || hs > amHandshakeLimit {
				st.Backup = !st.Backup
				st.ConfSum = ""
				st.Flips++
				log.Printf("amnezia: no handshake, switching to %s config", map[bool]string{true: "backup", false: "main"}[st.Backup])
			}
		}
	}
	text, isBk, siteVer := amPickV(src, st.Backup)
	desc := amDesc(src, isBk)
	sum := sha256.Sum256([]byte(text + "\n" + desc))
	h := hex.EncodeToString(sum[:])
	if h == st.ConfSum && st.Iface != "" {
		amPinFirst(st.Iface)
		amHealth(st.Iface)
		return
	}
	c, err := parseAWGConf(text)
	if sl := awgSiteLevel(siteVer); err == nil && c.Level > 0 && c.Level < 3 && sl > 0 && sl < 3 {
		c.Level = sl // 2.0 без диапазонов и S3/S4 по тексту не отличить от 1.5 — верим сайту
	}
	if err != nil {
		amMu.Lock()
		am.Err = "конфиг Amnezia с сайта: " + err.Error()
		amSave()
		amMu.Unlock()
		return
	}
	fw, lvl := amFirmware()
	asc := c.ASC
	if c.Level > 0 && lvl >= 0 {
		if lvl != c.Level {
			// ставится только версия, которая совпадает с прошивкой: новее она не поймёт,
			// а старую на роутере, который умеет больше, держать нельзя
			e := ""
			switch {
			case lvl == 0:
				e = fmt.Sprintf("на роутере KeeneticOS %s — AmneziaWG не поддерживается, обновите прошивку до 4.2 или новее", fw)
			case lvl < c.Level:
				e = fmt.Sprintf("в подписке AmneziaWG %s, а KeeneticOS %s понимает только %s — смените версию в личном кабинете подписки на %s (или обновите прошивку до %s)",
					awgLevelName[c.Level], fw, awgLevelName[lvl], awgLevelName[lvl], awgLevelFw[c.Level])
			default:
				e = fmt.Sprintf("в подписке AmneziaWG %s, а роутер (KeeneticOS %s) поддерживает %s — смените версию в личном кабинете подписки на %s",
					awgLevelName[c.Level], fw, awgLevelName[lvl], awgLevelName[lvl])
			}
			amMu.Lock()
			if am.Err != e {
				log.Printf("amnezia: %s", e)
				amEvent("config_error", e)
			}
			am.Err, am.Need = e, awgLevelName[lvl]
			amSave()
			amMu.Unlock()
			return
		}
		asc = c.ascFor(lvl)
	}
	if st.Iface == "" {
		for _, w := range wgs {
			if strings.HasPrefix(w.Desc, wgDescPfx+"Amnezia") && slices.Contains(w.Peers, c.PublicKey) {
				st.Iface = w.Name // наше прежнее подключение (состояние потерялось) — обновить его, а не создавать второе
				log.Printf("amnezia: reusing %s", w.Name)
				break
			}
		}
	}
	if st.Iface == "" {
		{
			found, fdesc, old := "", "", []string{}
			for _, w := range wgs {
				if strings.HasPrefix(w.Desc, wgDescPfx) || !slices.Contains(w.Peers, c.PublicKey) {
					continue
				}
				if w.Address == c.Address && found == "" {
					found, fdesc = w.Name, w.Desc
				} else {
					old = append(old, w.Name)
				}
			}
			amMu.Lock()
			am.Found, am.FoundDesc, am.Old = found, fdesc, strings.Join(old, ", ")
			adopt := found != "" && am.Adopt == found
			amSave()
			amMu.Unlock()
			if found != "" && !adopt {
				return // ждём решения пользователя: второе подключение с теми же ключами помешало бы первому
			}
			if adopt {
				if _, err := ndm("interface " + found + ` description "` + desc + `"`); err != nil {
					amMu.Lock()
					am.Err = "не удалось передать " + found + " панели"
					amSave()
					amMu.Unlock()
					return
				}
				log.Printf("amnezia: adopted %s (%s)", found, fdesc)
				st.Iface = found
				amMu.Lock()
				am.Iface = found // уже наш (описание «RN …»): даже если обновление ниже не пройдёт, второе не создаётся
				amSave()
				amMu.Unlock()
			}
		}
	}
	got, err := ensureWGx(st.Iface, desc, c.WGConf, wgOpt{Endpoint: c.Endpoint, ASC: asc})
	amMu.Lock()
	if err != nil {
		am.Err = err.Error()
	} else {
		am.Iface, am.ConfSum, am.Backup, am.Err, am.Since, am.Need, am.Flips = got, h, isBk, "", time.Now().Unix(), "", st.Flips
		am.Found, am.FoundDesc, am.Adopt = "", "", ""
		am.Warn = ""
		if len(c.Unknown) > 0 {
			am.Warn = "панель не знает параметры конфига: " + strings.Join(c.Unknown, ", ") + " — обновите панель"
		}
	}
	amSave()
	amMu.Unlock()
	if err == nil {
		if got != st.Iface {
			mhClearWdMark(got)
			log.Printf("amnezia: WireGuard %s ready", got)
		}
		amPinFirst(got, amPrevWGs(wgs, c)...)
	}
}

// ---------- проверка связи ----------

var (
	amProbeEvery = 2 * time.Minute
	amLastProbe  time.Time
	amFails      int
	// amProbe — открывается ли сайт RedNetLine: через интерфейс dev ("" — через основное подключение).
	amProbe = func(dev string) error {
		c := &http.Client{Timeout: 15 * time.Second, Transport: transport4}
		if dev != "" {
			c = ifaceClient(dev, 15*time.Second)
		}
		r, err := c.Get(siteBase() + "/")
		if dev != "" {
			defer c.CloseIdleConnections() // свой транспорт на каждую проверку — не оставлять соединения
		}
		if err != nil {
			return err
		}
		io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10))
		r.Body.Close()
		return nil
	}
)

// amHealth — раз в 2 минуты: есть ли рукопожатие и открывается ли сайт через сам канал. Две неудачи подряд
// при рабочем основном подключении — поломка: запись в журнал и событие для сайта (один раз до починки).
func amHealth(iface string) {
	if time.Since(amLastProbe) < amProbeEvery {
		return
	}
	amLastProbe = time.Now()
	why := ""
	if r := wgStats(iface); r == nil {
		why = "интерфейс " + iface + " не отвечает"
	} else if hs, _ := r["handshake"].(int); hs <= 0 || hs > amHandshakeLimit {
		why = "нет рукопожатия с сервером"
	} else if err := amProbe("nwg" + strings.TrimPrefix(iface, "Wireguard")); err != nil {
		why = "сайт RedNetLine не открывается через канал"
	}
	amMu.Lock()
	defer amMu.Unlock()
	before := am
	defer func() { // на флеш — только если что-то изменилось (время проверки не в счёт)
		if am.Check != before.Check || am.Down != before.Down || am.Flips != before.Flips {
			amSave()
		}
	}()
	am.CheckAt = time.Now().Unix()
	if why == "" {
		amFails = 0
		am.Check = "работает: сайт открывается через канал"
		am.Flips = 0
		if am.Down {
			am.Down = false
			log.Printf("amnezia: %s works again", iface)
			if !am.NotifyOff {
				amEvent("client_up", iface+" up")
			}
		}
		return
	}
	amFails++
	if amFails < 2 {
		am.Check = why + " (проверю ещё раз)"
		return
	}
	amMu.Unlock()
	mainErr := amProbe("")
	amMu.Lock()
	if mainErr != nil {
		// нет интернета и на основном подключении — это не поломка канала
		am.Check = why + "; сайт не открывается и через основное подключение — не считаю поломкой канала"
		return
	}
	am.Check = "не работает: " + why + ", а через основное подключение сайт открывается"
	if !am.Down {
		am.Down = true
		log.Printf("amnezia: %s broken: %s (site reachable via main connection)", iface, why)
		if !am.NotifyOff {
			amEvent("client_down", why)
		}
	}
}

// amFlipAfter — через сколько секунд без рукопожатия переходить на другой конфиг после flips переходов.
func amFlipAfter(flips int) int64 {
	d := int64(amHandshakeLimit) << min(flips, 4)
	return min(d, 1800)
}

// amEvent — событие канала для сайта, только если сайт заявил, что принимает client "amnezia".
func amEvent(typ, detail string) {
	devMu.Lock()
	ok := false
	if devState.cfg != nil {
		for _, c := range devState.cfg.EventClients {
			ok = ok || c == "amnezia"
		}
	}
	devMu.Unlock()
	if ok {
		queueEvent(typ, "amnezia", detail)
	}
}

func amLoop() {
	time.Sleep(20 * time.Second)
	for {
		amStep()
		select {
		case <-amWake:
		case <-time.After(30 * time.Second):
		}
	}
}

func amKick() {
	select {
	case amWake <- struct{}{}:
	default:
	}
}

func amStatus() resp {
	amMu.Lock()
	amLoad()
	st := am
	amMu.Unlock()
	src, paired := amSource()
	fw, lvl := amFirmware()
	r := resp{"firmware": fw, "awgMax": awgLevelName[lvl], "paired": paired, "off": st.Off, "iface": st.Iface, "backup": st.Backup, "err": st.Err, "warn": st.Warn,
		"need": st.Need, "found": st.Found, "foundDesc": st.FoundDesc, "old": st.Old, "pinned": st.Policies, "notify": !st.NotifyOff, "down": st.Down, "check": st.Check, "checkAt": st.CheckAt}
	if rc, err := ndm("show running-config"); err == nil {
		pols, _ := parsePolicies(rc)
		var list []resp
		for _, p := range pols {
			if !p.Protected {
				pos := slices.Index(p.Permits, st.Iface) // место канала в политике (0 — первый), -1 — нет
				if st.Iface == "" {
					pos = -1
				}
				list = append(list, resp{"name": p.Name, "desc": p.Desc, "pos": pos, "pinned": slices.Contains(st.Policies, p.Name)})
			}
		}
		r["policies"] = list
	}
	if src != nil {
		r["site"] = true
		r["enabled"] = src.Enabled
		r["version"] = src.VersionLabel
		r["hasBackup"] = amHasBackup(src)
		if src.Location != nil {
			r["location"] = firstNonEmpty(src.Location.NameRu, src.Location.NameEn, src.Location.Code)
		}
	}
	if st.Iface != "" {
		r["wg"] = wgStats(st.Iface)
	}
	return r
}

type amInput struct {
	Action   string   `json:"action"`
	Size     int      `json:"size"`
	Policy   string   `json:"policy"`
	Policies []string `json:"policies"`
	On       bool     `json:"on"`
}

func handleAmnezia(in amInput) (any, error) {
	switch in.Action {
	case "on", "off":
		amMu.Lock()
		amLoad()
		am.Off = in.Action == "off"
		if !am.Off {
			am.Err = ""
		}
		amSave()
		amMu.Unlock()
		amKick()
		if in.Action == "off" {
			return "Amnezia VPN выключен: его WireGuard удаляется из Keenetic.", nil
		}
		return "Amnezia VPN включён: подключение создаётся по конфигу из подписки.", nil
	case "policy", "createPolicy":
		rc, err := ndm("show running-config")
		if err != nil {
			return nil, errors.New("не удалось прочитать конфигурацию Keenetic")
		}
		pols, _ := parsePolicies(rc)
		amMu.Lock()
		amLoad()
		want := append([]string(nil), am.Policies...)
		amMu.Unlock()
		if in.Action == "createPolicy" {
			name := ""
			for _, p := range pols {
				if strings.EqualFold(p.Desc, "amnezia") && !p.Protected {
					name = p.Name // уже есть — взять её
				}
			}
			if name == "" {
				if _, err := policyAction(polInput{Action: "create", Desc: "amnezia"}); err != nil {
					return nil, err
				}
				rc, _ = ndm("show running-config")
				pols, _ = parsePolicies(rc)
				for _, p := range pols {
					if p.Desc == "amnezia" {
						name = p.Name
					}
				}
				if name == "" {
					return nil, errors.New("политика создана, но Keenetic её не показал — обновите страницу")
				}
			}
			if !slices.Contains(want, name) {
				want = append(want, name)
			}
		} else {
			want = nil
			for _, n := range in.Policies {
				ok := false
				for _, p := range pols {
					ok = ok || (p.Name == n && !p.Protected)
				}
				if !ok {
					return nil, fmt.Errorf("политика %s не найдена", n)
				}
				if !slices.Contains(want, n) {
					want = append(want, n)
				}
			}
		}
		amMu.Lock()
		am.Policies, am.Policy, am.PolSet = want, "", true
		amSave()
		iface := am.Iface
		amMu.Unlock()
		if len(want) == 0 {
			return "Amnezia VPN не закреплён ни в одной политике: панель не меняет порядок каналов.", nil
		}
		amPinFirst(iface)
		if in.Action == "createPolicy" {
			return "Политика «amnezia» готова, Amnezia VPN в ней первым. Устройства для неё выберите на вкладке «Политики».", nil
		}
		return fmt.Sprintf("Amnezia VPN держится первым в политиках: %d.", len(want)), nil
	case "notify":
		amMu.Lock()
		amLoad()
		am.NotifyOff = !in.On
		amSave()
		amMu.Unlock()
		return map[bool]string{true: "О поломке Amnezia VPN панель сообщит на сайт RedNetLine.", false: "О поломке Amnezia VPN — только в журнал."}[in.On], nil
	case "adopt":
		amMu.Lock()
		amLoad()
		f := am.Found
		am.Adopt = f
		amSave()
		amMu.Unlock()
		if f == "" {
			return nil, errors.New("подключение, созданное до панели, не найдено")
		}
		amKick()
		return "Подключение " + f + " передано панели: она обновит его по конфигу из подписки и будет им управлять.", nil
	case "apply":
		amMu.Lock()
		amLoad()
		am.ConfSum = ""
		amSave()
		amMu.Unlock()
		amKick()
		return "Конфиг Amnezia применяется заново.", nil
	case "test":
		amMu.Lock()
		amLoad()
		iface := am.Iface
		amMu.Unlock()
		if iface == "" {
			return nil, errors.New("подключение Amnezia ещё не создано")
		}
		return wgTest("nwg"+strings.TrimPrefix(iface, "Wireguard"), in.Size), nil
	}
	return nil, errors.New("неизвестное действие")
}
