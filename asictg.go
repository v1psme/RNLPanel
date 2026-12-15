package main

// ASIC и Telegram (через сайт RedNetLine, бот подписки).
//  • уведомления контроля хеша — события asic_* в /api/device/events (asicAlertLoop в asic.go);
//    локально (журнал модуля) пишутся всегда, в Telegram — если не выключено в настройках;
//    «защита от спама»: не чаще раза в N минут на ASIC и тип (настройка, по умолчанию 5);
//  • доступ к ASIC из подписки (показ в личном кабинете и боте + управление из бота) — только если
//    в настройках включено «Доступ к ASIC из подписки»; при выключении список на сайте очищается:
//    список ASIC — POST /api/device/asics (раз в минуту), команды — GET /api/device/commands
//    (раз в 15 с), результат — POST /api/device/commands/{id}/result. Свободного текста панель
//    не шлёт: сообщения бота собирает сайт из полей.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	spamMu   sync.Mutex
	spamLast = map[string]time.Time{} // ip|type → когда отправили
)

// asicSpamOK — можно ли отправить уведомление (защита от спама на стороне клиента).
func asicSpamOK(ip, typ string, now time.Time) bool {
	min := getSettings().ASICSpamMin
	if min <= 0 {
		min = 5
	}
	k := ip + "|" + typ
	spamMu.Lock()
	defer spamMu.Unlock()
	if t, ok := spamLast[k]; ok && now.Sub(t) < time.Duration(min)*time.Minute {
		return false
	}
	spamLast[k] = now
	return true
}

// ---------- состояние модуля ----------

type asicMiner struct {
	IP      string  `json:"ip"`
	MAC     string  `json:"mac"`
	Model   string  `json:"model"`
	Kind    string  `json:"kind"`
	Online  bool    `json:"online"`
	State   string  `json:"state"`
	HashHs  float64 `json:"hashHs"`
	Algo    string  `json:"algo"`
	TempMax int     `json:"tempMax"`
	ModeID  string  `json:"modeId"`
	Mode    string  `json:"mode"`
	PoolSt  string  `json:"poolState"`
	Pool    string  `json:"pool"`
	Worker  string  `json:"worker"`
	Fans    []int   `json:"fans"`
	DevFee  string  `json:"devfee"`
	Control bool    `json:"control"`
}

type asicWatch struct {
	MinHs  float64 `json:"minHs"`
	Action string  `json:"action"`
	Off    bool    `json:"disabled"`
}

type asicRule struct {
	ID     string   `json:"id"`
	Name   string   `json:"name,omitempty"`
	Days   []int    `json:"days"`
	At     string   `json:"at"`
	IPs    []string `json:"ips"`
	Action string   `json:"action"`
	Off    bool     `json:"disabled,omitempty"`
}

type asicState struct {
	Miners   []asicMiner           `json:"miners"`
	Watch    map[string]*asicWatch `json:"watch"`
	Rules    []asicRule            `json:"rules"`
	Holds    map[string]string     `json:"holds"`
	SchedOff map[string]bool       `json:"schedOff"`
}

// schedStatus — «работа по графику» для ASIC: on | off (выключена) | paused (пауза до …) | none (нет правил).
func (s asicState) schedStatus(ip string) (string, string) {
	has := false
	for _, r := range s.Rules {
		if !r.Off && contains(r.IPs, ip) {
			has = true
		}
	}
	switch {
	case !has:
		return "none", ""
	case s.SchedOff[ip]:
		return "off", ""
	}
	if h := s.Holds[ip]; h != "" {
		if t, err := time.Parse(time.RFC3339, h); err == nil && time.Now().Before(t) {
			return "paused", t.Format("2006-01-02 15:04")
		}
	}
	return "on", ""
}

func contains(a []string, x string) bool {
	for _, v := range a {
		if v == x {
			return true
		}
	}
	return false
}

// item — ASIC в формате сайта вместе с «работой по графику».
func (s asicState) item(m asicMiner) map[string]any {
	it := asicItem(m, s.Watch[m.IP])
	sc, until := s.schedStatus(m.IP)
	it["schedule"] = sc
	if until != "" {
		it["schedulePausedUntil"] = until
	}
	return it
}

func asicGet(path string, out any) error {
	res, err := asicHTTP.Get("http://" + asicAddr + path)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	return json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(out)
}

// asicPost — команда модулю; ошибка — текст модуля.
func asicPost(path string, body any) error {
	b, _ := json.Marshal(body)
	res, err := asicHTTP.Post("http://"+asicAddr+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var out struct {
		Error string `json:"error"`
	}
	json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out)
	if res.StatusCode != 200 {
		if out.Error == "" {
			out.Error = fmt.Sprintf("HTTP %d", res.StatusCode)
		}
		return &modErr{out.Error, res.StatusCode}
	}
	return nil
}

func fmtHashrate(h float64) string {
	for _, u := range []struct {
		n string
		k float64
	}{{"PH", 1e15}, {"TH", 1e12}, {"GH", 1e9}, {"MH", 1e6}, {"kH", 1e3}} {
		if h >= u.k {
			v := h / u.k
			if v >= 100 {
				return fmt.Sprintf("%.0f %s/s", v, u.n)
			}
			return fmt.Sprintf("%.1f %s/s", v, u.n)
		}
	}
	return fmt.Sprintf("%.0f H/s", h)
}

// asicItem — ASIC в формате сайта (список и результат команды).
func asicItem(m asicMiner, w *asicWatch) map[string]any {
	st := "mining"
	switch {
	case !m.Online:
		st = "offline"
	case m.State == "stopped" || m.ModeID == "off" || (m.Kind == "stock" && m.ModeID == "1"):
		st = "stopped"
	}
	it := map[string]any{"ip": m.IP, "model": cleanModel(m.Model), "hashrate": trimTo(fmtHashrate(m.HashHs), 64),
		"threshold": nil, "autoReboot": false, "state": st, "tempC": nil, "pool": nil, "devfee": nil}
	if !m.Online {
		it["hashrate"] = "нет ответа"
	}
	if w != nil && !w.Off && w.MinHs > 0 {
		it["threshold"] = fmtHashrate(w.MinHs)
		it["autoReboot"] = w.Action == "reboot"
	}
	if m.Online && m.TempMax > 0 {
		it["tempC"] = m.TempMax
	}
	if m.PoolSt != "" {
		it["pool"] = m.PoolSt
	}
	if m.DevFee != "" {
		it["devfee"] = m.DevFee
	}
	// активный пул (только схема://хост:порт), воркер (часть логина после «.»), вентиляторы (об/мин)
	it["poolUrl"], it["worker"], it["fans"] = nil, nil, []int{}
	if u := poolHost(m.Pool); u != "" {
		it["poolUrl"] = u
	}
	if w := workerRe.FindString(m.Worker); w != "" && w == m.Worker {
		it["worker"] = w
	}
	if m.Online {
		for _, f := range m.Fans {
			if f >= 0 && f < 100000 && len(it["fans"].([]int)) < 8 {
				it["fans"] = append(it["fans"].([]int), f)
			}
		}
	}
	if t := cleanText(m.Mode, 48); t != "" && m.Online {
		it["mode"] = t
	}
	it["kind"] = m.Kind
	return it
}

var modelBad = regexp.MustCompile(`[^A-Za-z0-9 +()_.\-]+`)

// cleanModel — модель в формате сайта: латиница, цифры, пробел, + ( ) _ . -, до 48 символов.
func cleanModel(s string) string {
	s = strings.TrimSpace(modelBad.ReplaceAllString(s, " "))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 48 {
		s = strings.TrimSpace(s[:48])
	}
	if s == "" {
		return "ASIC"
	}
	return s
}

var textBad = regexp.MustCompile(`[^\p{L}\p{N} .,:;+()/~%«»\-]+`) // набор, который принимает сайт

// cleanText — подпись для сайта (режим, профиль, имя правила): буквы, цифры и немного знаков.
func cleanText(s string, n int) string {
	s = strings.NewReplacer("—", "-", "–", "-", "_", " ").Replace(s)
	s = strings.Join(strings.Fields(textBad.ReplaceAllString(s, " ")), " ")
	if r := []rune(s); len(r) > n {
		s = strings.TrimSpace(string(r[:n]))
	}
	return s
}

func trimTo(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	if s == "" {
		return "—"
	}
	return s
}

// ---------- управление из бота ----------

// asicShareEnabled — показывать ASIC в подписке (кабинет и бот).
func asicShareEnabled() bool {
	return getSettings().ASICShare && asicSpec.installed() != "" && siteKnowsASIC()
}

// asicTgEnabled — управлять ASIC из бота: только вместе с показом и при привязанном Telegram.
func asicTgEnabled() bool {
	return asicShareEnabled() && getSettings().ASICTgControl && telegramLinked()
}

func telegramLinked() bool {
	devMu.Lock()
	defer devMu.Unlock()
	return devState.cfg != nil && devState.cfg.TelegramLinked != nil && *devState.cfg.TelegramLinked
}

func asicTgLoop() {
	time.Sleep(40 * time.Second)
	var lastInv time.Time
	_, err := os.Stat(rnDir + "/asic-shared")
	wasOn := err == nil
	for {
		if !asicShareEnabled() && wasOn && siteKnowsASIC() {
			// доступ отозван — убрать ASIC из подписки (кабинет и бот)
			if _, _, _, err := siteCall("POST", "/api/device/asics", devToken(), "", map[string]any{"asics": []any{}}); err == nil {
				wasOn = false
				lastInv = time.Time{}
				os.Remove(rnDir + "/asic-shared")
				log.Printf("asic: доступ из подписки выключен — список ASIC на сайте очищен")
			}
		}
		if asicShareEnabled() {
			if !wasOn {
				writeSecret(rnDir+"/asic-shared", []byte("1\n"))
			}
			wasOn = true
			if time.Since(lastInv) >= time.Minute {
				if asicSendInventory() == nil {
					lastInv = time.Now()
				}
			}
			if asicTgEnabled() && asicPollCommands() {
				lastInv = time.Time{} // после команды — свежий список
			}
		}
		time.Sleep(15 * time.Second)
	}
}

func devToken() string {
	devMu.Lock()
	defer devMu.Unlock()
	return dev.Token
}

func asicSendInventory() error {
	var s asicState
	if err := asicGet("/api/state?lite=1", &s); err != nil {
		return err
	}
	list := []map[string]any{}
	ctl := asicTgEnabled()
	modes := map[string][]asicMode{}
	for _, m := range s.Miners {
		if len(list) >= 64 {
			break
		}
		it := s.item(m)
		if ctl && m.Control && m.Kind != "other" {
			modes[m.IP] = asicModes(m.IP)
			it["modes"] = modes[m.IP]
		}
		list = append(list, it)
	}
	_, body, _, err := siteCall("POST", "/api/device/asics", devToken(), "", map[string]any{"asics": list, "control": ctl, "rules": siteRules(s, modes)})
	if err != nil {
		log.Printf("asic: список для подписки не отправлен: %v", err)
		return err
	}
	var r struct {
		Accepted int               `json:"accepted"`
		Rejected []json.RawMessage `json:"rejected"`
	}
	if json.Unmarshal(body, &r) == nil {
		if len(r.Rejected) > 0 {
			log.Printf("asic: сайт принял %d ASIC, отклонил %d: %s", r.Accepted, len(r.Rejected), strings.TrimSpace(string(body)))
		} else {
			logOnce(fmt.Sprintf("asic-inv-%d", r.Accepted), "asic: список для подписки принят сайтом (%d ASIC)", r.Accepted)
		}
	}
	return nil
}

type siteCommand struct {
	ID    json.RawMessage `json:"id"`
	Type  string          `json:"type"`
	IP    string          `json:"ip"`
	Value json.RawMessage `json:"value"`
}

// asicPollCommands — выполнить команды бота; true — были команды.
var (
	cmdIDRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	cmdTypes = map[string]bool{"asic_status": true, "asic_reboot": true, "asic_power": true, "asic_threshold": true,
		"asic_schedule": true, "asic_power_all": true, "asic_rule_add": true, "asic_rule_delete": true, "asic_rule_toggle": true,
		"asic_mode": true}
	cmdNoIP   = map[string]bool{"asic_power_all": true, "asic_rule_add": true, "asic_rule_delete": true, "asic_rule_toggle": true}
	cmdMu     sync.Mutex
	cmdDone   = map[string]bool{} // уже выполненные id — сайт может прислать команду повторно
	cmdOrder  []string
	cmdRateIP = map[string]time.Time{} // ip → последняя перезагрузка / вкл-выкл из бота
)

// cmdSeen — команда уже выполнялась (запоминаем последние 200 id).
func cmdSeen(id string) bool {
	cmdMu.Lock()
	defer cmdMu.Unlock()
	if cmdDone[id] {
		return true
	}
	cmdDone[id] = true
	cmdOrder = append(cmdOrder, id)
	if len(cmdOrder) > 200 {
		delete(cmdDone, cmdOrder[0])
		cmdOrder = cmdOrder[1:]
	}
	return false
}

// cmdRateOK — перезагрузка / вкл-выкл одного ASIC из бота не чаще раза в 5 минут.
func cmdRateOK(ip string, now time.Time) bool {
	cmdMu.Lock()
	defer cmdMu.Unlock()
	if t, ok := cmdRateIP[ip]; ok && now.Sub(t) < 5*time.Minute {
		return false
	}
	cmdRateIP[ip] = now
	return true
}

func asicPollCommands() bool {
	_, body, _, err := siteCall("GET", "/api/device/commands", devToken(), "", nil)
	if err != nil {
		return false
	}
	var r struct {
		Commands []siteCommand `json:"commands"`
	}
	if json.Unmarshal(body, &r) != nil || len(r.Commands) == 0 {
		return false
	}
	if len(r.Commands) > 20 {
		r.Commands = r.Commands[:20]
	}
	for _, c := range r.Commands {
		// проверки — до выполнения: без годного id результат не вернуть, и такую команду не выполняем
		id := strings.Trim(string(c.ID), `"`)
		if !cmdIDRe.MatchString(id) || !cmdTypes[c.Type] || (!cmdNoIP[c.Type] && net.ParseIP(c.IP).To4() == nil) {
			log.Printf("asic: команда сайта отброшена (неверный id / тип / ip)")
			continue
		}
		if cmdSeen(id) {
			continue
		}
		if cmdNoIP[c.Type] || c.Type == "asic_schedule" {
			if c.Type == "asic_power_all" {
				go asicPowerAll(id, c) // минуты — результат отправим, когда закончится
				continue
			}
			res := asicRunExt(c)
			asicSendResult(id, c, res)
			continue
		}
		if c.Type == "asic_mode" {
			// смена режима (профиль Vnish, мощность Whatsminer) с проверкой — до ~2 мин: не держим остальные команды
			if !cmdRateOK(c.IP, time.Now()) {
				asicSendResult(id, c, map[string]any{"ok": false, "error": "busy"})
				continue
			}
			go func(id string, c siteCommand) {
				ok, code := asicRunCommand(c)
				res := map[string]any{"ok": ok, "error": nil}
				if !ok {
					res["error"] = code
				}
				asicSendResult(id, c, res)
			}(id, c)
			continue
		}
		var ok bool
		var code string
		if (c.Type == "asic_reboot" || c.Type == "asic_power") && !cmdRateOK(c.IP, time.Now()) {
			ok, code = false, "busy"
		} else {
			ok, code = asicRunCommand(c)
		}
		res := map[string]any{"ok": ok, "error": nil}
		if !ok {
			res["error"] = code
		}
		asicSendResult(id, c, res)
	}
	return true
}

// asicSendResult — отправить сайту результат команды (+ свежая карточка ASIC, если команда про один ASIC).
func asicSendResult(id string, c siteCommand, res map[string]any) {
	var s asicState
	if _, has := res["asic"]; !has {
		res["asic"] = nil
		if c.IP != "" && asicGet("/api/state?lite=1", &s) == nil {
			for _, m := range s.Miners {
				if m.IP == c.IP {
					res["asic"] = s.item(m)
				}
			}
		}
	}
	if _, _, _, err := siteCall("POST", "/api/device/commands/"+id+"/result", devToken(), "", res); err != nil {
		log.Printf("asic: результат команды %s не отправлен: %v", id, err)
	}
	ok, _ := res["ok"].(bool)
	code, _ := res["error"].(string)
	who := c.IP
	if who == "" {
		who = "—"
	}
	event(fmt.Sprintf("Telegram: %s %s — %s", c.Type, who, map[bool]string{true: "выполнено", false: "ошибка " + code}[ok]))
}

// asicRunCommand — выполнить одну команду; при ошибке — код из списка сайта.
func asicRunCommand(c siteCommand) (bool, string) {
	var s asicState
	if err := asicGet("/api/state?lite=1", &s); err != nil {
		return false, "unreachable"
	}
	var m *asicMiner
	for i := range s.Miners {
		if s.Miners[i].IP == c.IP {
			m = &s.Miners[i]
		}
	}
	if m == nil {
		return false, "invalid_value"
	}
	var err error
	switch c.Type {
	case "asic_status":
		return true, ""
	case "asic_reboot":
		if m.Kind == "other" {
			return false, "unsupported"
		}
		err = asicPost("/api/reboot", map[string]any{"ip": c.IP})
	case "asic_power":
		var v string
		if json.Unmarshal(c.Value, &v) != nil || (v != "on" && v != "off") {
			return false, "invalid_value"
		}
		if !m.Control {
			return false, "unsupported"
		}
		err = asicPost("/api/apply", map[string]any{"ip": c.IP, "action": v})
	case "asic_mode":
		// value — id режима из inventory (modes[].id): профиль Vnish, у Whatsminer — on/off/low/normal/high
		var v string
		if json.Unmarshal(c.Value, &v) != nil || !ruleActionRe.MatchString(v) {
			return false, "invalid_value"
		}
		if !m.Control || m.Kind == "other" {
			return false, "unsupported"
		}
		known := false
		for _, md := range asicModes(c.IP) {
			known = known || md.ID == v
		}
		if !known {
			return false, "invalid_value"
		}
		err = asicPost("/api/apply", map[string]any{"ip": c.IP, "action": v})
	case "asic_threshold":
		// присланы только изменённые ключи: нет ключа — не менять; "threshold": null (или 0/"off") — убрать порог
		var v map[string]json.RawMessage
		if json.Unmarshal(c.Value, &v) != nil || len(v) == 0 {
			return false, "invalid_value"
		}
		w := s.Watch[c.IP]
		minHs, action := 0.0, "notify"
		if w != nil && !w.Off {
			minHs, action = w.MinHs, w.Action
		}
		if raw, ok := v["threshold"]; ok {
			var t *string
			if json.Unmarshal(raw, &t) != nil {
				var n float64 // число без кавычек
				if json.Unmarshal(raw, &n) != nil {
					return false, "invalid_value"
				}
				ts := strconv.FormatFloat(n, 'f', -1, 64)
				t = &ts
			}
			if t == nil || strings.TrimSpace(*t) == "" || strings.EqualFold(strings.TrimSpace(*t), "off") || strings.TrimSpace(*t) == "0" {
				if err := asicPost("/api/watch", map[string]any{"ip": c.IP, "minHs": 0, "action": ""}); err != nil {
					return false, asicErrCode(err)
				}
				return true, ""
			}
			h, ok := parseHashrate(*t, m.Algo)
			if !ok {
				return false, "invalid_value"
			}
			minHs = h
		}
		if raw, ok := v["autoReboot"]; ok {
			var ar *bool
			if json.Unmarshal(raw, &ar) != nil {
				return false, "invalid_value"
			}
			if ar != nil {
				if *ar && !m.Control {
					return false, "unsupported"
				}
				action = map[bool]string{true: "reboot", false: "notify"}[*ar]
			}
		}
		if minHs <= 0 {
			return false, "invalid_value" // автоперезагрузка без порога
		}
		err = asicPost("/api/watch", map[string]any{"ip": c.IP, "minHs": minHs, "action": action})
	default:
		return false, "unsupported"
	}
	if err != nil {
		return false, asicErrCode(err)
	}
	return true, ""
}

var hashRe = regexp.MustCompile(`(?i)^\s*([0-9]+(?:[.,][0-9]+)?)\s*([kmgtp]?)h?(?:/s)?\s*$`)

// parseHashrate — «190 TH/s», «190», «15.5 GH/s» → H/s. Без единицы — TH (для Scrypt/Ethash — GH).
func parseHashrate(s, algo string) (float64, bool) {
	m := hashRe.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.Replace(m[1], ",", ".", 1), 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	k := map[string]float64{"k": 1e3, "m": 1e6, "g": 1e9, "t": 1e12, "p": 1e15}[strings.ToLower(m[2])]
	if k == 0 {
		k = 1e12
		if algo == "scrypt" || algo == "ethash" || algo == "x11" || algo == "equihash" {
			k = 1e9
		}
	}
	return v * k, true
}

func asicErrCode(err error) string {
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "не отвечает") || strings.Contains(s, "timeout") || strings.Contains(s, "refused") || strings.Contains(s, "no route"):
		return "unreachable"
	case strings.Contains(s, "нет доступа") || strings.Contains(s, "пароль"):
		return "auth_failed"
	case strings.Contains(s, "ещё применяет") || strings.Contains(s, "отложена"):
		return "busy"
	case strings.Contains(s, "не управляет") || strings.Contains(s, "выключена запись"):
		return "unsupported"
	case strings.Contains(s, "неверн") || strings.Contains(s, "укажите"):
		return "invalid_value"
	}
	return "unreachable"
}

// modErr — модуль ответил ошибкой (не сбой связи): 400 — неверные данные, 409 — занято.
type modErr struct {
	msg  string
	code int
}

func (e *modErr) Error() string { return e.msg }

// ---------- график и «все» из бота ----------

type asicMode struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// asicModes — режимы для правил графика (Vnish — профили из кэша модуля).
func asicModes(ip string) []asicMode {
	var r struct {
		Modes []asicMode `json:"modes"`
	}
	out := []asicMode{}
	if asicGet("/api/modes?ip="+url.QueryEscape(ip), &r) != nil {
		return out
	}
	for _, m := range r.Modes {
		if len(out) >= 32 || !ruleActionRe.MatchString(m.ID) {
			continue
		}
		t := cleanText(m.Title, 48)
		if t == "" {
			t = m.ID
		}
		out = append(out, asicMode{m.ID, t})
	}
	return out
}

// siteRules — правила графика для сайта: подпись режима берём из режимов ASIC.
func siteRules(s asicState, modes map[string][]asicMode) []map[string]any {
	out := []map[string]any{}
	for _, r := range s.Rules {
		if len(out) >= 50 {
			break
		}
		title := ruleTitle(r.Action)
		for _, ip := range r.IPs {
			for _, m := range modes[ip] {
				if m.ID == r.Action {
					title = m.Title
				}
			}
		}
		ips := r.IPs
		if ips == nil {
			ips = []string{}
		}
		out = append(out, map[string]any{"id": r.ID, "name": cleanText(r.Name, 40), "days": r.Days, "at": r.At, "ips": ips,
			"action": r.Action, "actionTitle": title, "enabled": !r.Off})
	}
	return out
}

func ruleTitle(a string) string {
	switch {
	case a == "on":
		return "ВКЛ"
	case a == "off":
		return "ВЫКЛ"
	case a == "low" || a == "normal" || a == "high":
		return "режим " + strings.ToUpper(a[:1]) + a[1:]
	case strings.HasPrefix(a, "th:"):
		return "~" + strings.TrimPrefix(a, "th:") + " TH"
	}
	return "профиль " + cleanText(a, 40)
}

var (
	ruleIDRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,24}$`)
	ruleActionRe = regexp.MustCompile(`^[A-Za-z0-9:_.-]{1,24}$`) // id режима для сайта (влезает в callback_data)
	ruleAtRe     = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
)

// asicRunExt — команды про график: asic_schedule (вкл/выкл работу по графику у ASIC),
// asic_rule_add / asic_rule_delete / asic_rule_toggle. В ответе — правила после изменения.
func asicRunExt(c siteCommand) map[string]any {
	fail := func(code string, err error) map[string]any {
		r := map[string]any{"ok": false, "error": code}
		var me *modErr
		if errors.As(err, &me) {
			r["message"] = cleanText(me.msg, 200) // пояснение модуля (почему правило не принято)
		}
		return r
	}
	var s asicState
	if err := asicGet("/api/state?lite=1", &s); err != nil {
		return fail("unreachable", nil)
	}
	known := map[string]asicMiner{}
	for _, m := range s.Miners {
		known[m.IP] = m
	}
	rules := append([]asicRule(nil), s.Rules...)
	switch c.Type {
	case "asic_schedule":
		var on *bool
		if json.Unmarshal(c.Value, &on) != nil || on == nil {
			return fail("invalid_value", nil)
		}
		m, ok := known[c.IP]
		if !ok {
			return fail("invalid_value", nil)
		}
		if !m.Control || m.Kind == "other" {
			return fail("unsupported", nil)
		}
		if err := asicPost("/api/schedule", map[string]any{"ip": c.IP, "enabled": *on}); err != nil {
			return fail(ruleErrCode(err), err)
		}
		return map[string]any{"ok": true, "error": nil}
	case "asic_rule_add":
		var v struct {
			Name   string   `json:"name"`
			Days   []int    `json:"days"`
			At     string   `json:"at"`
			IPs    []string `json:"ips"`
			Action string   `json:"action"`
		}
		if json.Unmarshal(c.Value, &v) != nil || !ruleAtRe.MatchString(v.At) || !ruleActionRe.MatchString(v.Action) ||
			len(v.Days) == 0 || len(v.Days) > 7 || len(v.IPs) == 0 || len(v.IPs) > 64 || len(rules) >= 50 {
			return fail("invalid_value", nil)
		}
		days := map[int]bool{}
		for _, d := range v.Days {
			if d < 1 || d > 7 || days[d] {
				return fail("invalid_value", nil)
			}
			days[d] = true
		}
		for _, ip := range v.IPs {
			m, ok := known[ip]
			if !ok {
				return fail("invalid_value", nil)
			}
			if !m.Control || m.Kind == "other" {
				return fail("unsupported", nil)
			}
		}
		rules = append(rules, asicRule{Name: cleanText(v.Name, 40), Days: v.Days, At: v.At, IPs: v.IPs, Action: v.Action})
	case "asic_rule_delete", "asic_rule_toggle":
		var v struct {
			ID      string `json:"id"`
			Enabled *bool  `json:"enabled"`
		}
		if json.Unmarshal(c.Value, &v) != nil || !ruleIDRe.MatchString(v.ID) || (c.Type == "asic_rule_toggle" && v.Enabled == nil) {
			return fail("invalid_value", nil)
		}
		i := -1
		for k, r := range rules {
			if r.ID == v.ID {
				i = k
			}
		}
		if i < 0 {
			return fail("invalid_value", nil)
		}
		if c.Type == "asic_rule_delete" {
			rules = append(rules[:i], rules[i+1:]...)
		} else {
			rules[i].Off = !*v.Enabled
		}
	}
	if rules == nil {
		rules = []asicRule{}
	}
	if err := asicPost("/api/rules", map[string]any{"rules": rules}); err != nil {
		return fail(ruleErrCode(err), err)
	}
	if asicGet("/api/state?lite=1", &s) != nil {
		return map[string]any{"ok": true, "error": nil}
	}
	modes := map[string][]asicMode{}
	for _, m := range s.Miners {
		if m.Control && m.Kind != "other" {
			modes[m.IP] = asicModes(m.IP)
		}
	}
	return map[string]any{"ok": true, "error": nil, "rules": siteRules(s, modes)}
}

func ruleErrCode(err error) string {
	var me *modErr
	if errors.As(err, &me) {
		if me.code == 409 {
			return "busy"
		}
		if c := asicErrCode(err); c == "auth_failed" || c == "busy" {
			return c
		}
		return "invalid_value"
	}
	return "unreachable"
}

var allRateMu sync.Mutex
var allRateAt time.Time

// asicPowerAll — «Запустить все» / «Остановить все»: модуль делает это в фоне (минуты),
// ждём итог и отправляем сайту: ok — все ASIC в нужном состоянии; results — по каждому.
func asicPowerAll(id string, c siteCommand) {
	send := func(res map[string]any) {
		res["asic"] = nil
		asicSendResult(id, c, res)
	}
	var v string
	if json.Unmarshal(c.Value, &v) != nil || (v != "on" && v != "off") {
		send(map[string]any{"ok": false, "error": "invalid_value"})
		return
	}
	allRateMu.Lock()
	if time.Since(allRateAt) < 5*time.Minute {
		allRateMu.Unlock()
		send(map[string]any{"ok": false, "error": "busy"})
		return
	}
	allRateAt = time.Now()
	allRateMu.Unlock()
	if err := asicPost("/api/apply-all", map[string]any{"action": v}); err != nil {
		send(map[string]any{"ok": false, "error": ruleErrCode(err)})
		return
	}
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Second)
		var j struct {
			Running bool `json:"running"`
			Results []struct {
				IP    string `json:"ip"`
				OK    bool   `json:"ok"`
				Skip  bool   `json:"skipped"`
				Error string `json:"error"`
			} `json:"results"`
		}
		if asicGet("/api/apply-all", &j) != nil || j.Running {
			continue
		}
		all := true
		list := []map[string]any{}
		for _, r := range j.Results {
			it := map[string]any{"ip": r.IP, "ok": r.OK, "error": nil, "skipped": r.Skip}
			if !r.OK {
				all = false
				it["error"] = asicErrCode(errors.New(r.Error))
			}
			list = append(list, it)
		}
		res := map[string]any{"ok": all, "error": nil, "results": list}
		if !all {
			res["error"] = "partial"
		}
		send(res)
		return
	}
	send(map[string]any{"ok": false, "error": "unreachable"})
}

var workerRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

// poolHost — адрес пула для сайта: схема://хост:порт, без логина и пути (до 80 символов).
func poolHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "stratum+tcp://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || !poolHostRe.MatchString(u.Host) || !poolSchemeRe.MatchString(u.Scheme) {
		return ""
	}
	out := u.Scheme + "://" + u.Host
	if len(out) > 80 {
		return ""
	}
	return out
}

var (
	poolHostRe   = regexp.MustCompile(`^[A-Za-z0-9.-]{1,70}(:[0-9]{1,5})?$`)
	poolSchemeRe = regexp.MustCompile(`^[a-z0-9+]{1,20}$`)
)
