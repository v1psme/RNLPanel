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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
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
	PoolSt  string  `json:"poolState"`
	DevFee  string  `json:"devfee"`
	Control bool    `json:"control"`
}

type asicWatch struct {
	MinHs  float64 `json:"minHs"`
	Action string  `json:"action"`
	Off    bool    `json:"disabled"`
}

type asicState struct {
	Miners []asicMiner           `json:"miners"`
	Watch  map[string]*asicWatch `json:"watch"`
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
	res, err := asicHTTP.Post("http://"+asicAddr+path, "application/json", strings.NewReader(string(b)))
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
		return errors.New(out.Error)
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
	if err := asicGet("/api/state", &s); err != nil {
		return err
	}
	list := []map[string]any{}
	for _, m := range s.Miners {
		if len(list) >= 64 {
			break
		}
		list = append(list, asicItem(m, s.Watch[m.IP]))
	}
	_, body, _, err := siteCall("POST", "/api/device/asics", devToken(), "", map[string]any{"asics": list, "control": asicTgEnabled()})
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
	cmdIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	cmdTypes  = map[string]bool{"asic_status": true, "asic_reboot": true, "asic_power": true, "asic_threshold": true}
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
		if !cmdIDRe.MatchString(id) || !cmdTypes[c.Type] || net.ParseIP(c.IP).To4() == nil {
			log.Printf("asic: команда сайта отброшена (неверный id / тип / ip)")
			continue
		}
		if cmdSeen(id) {
			continue
		}
		var ok bool
		var code string
		if (c.Type == "asic_reboot" || c.Type == "asic_power") && !cmdRateOK(c.IP, time.Now()) {
			ok, code = false, "busy"
		} else {
			ok, code = asicRunCommand(c)
		}
		var item any
		var s asicState
		if asicGet("/api/state", &s) == nil {
			for _, m := range s.Miners {
				if m.IP == c.IP {
					item = asicItem(m, s.Watch[m.IP])
				}
			}
		}
		res := map[string]any{"ok": ok, "error": nil, "asic": item}
		if !ok {
			res["error"] = code
		}
		if _, _, _, err := siteCall("POST", "/api/device/commands/"+id+"/result", devToken(), "", res); err != nil {
			log.Printf("asic: результат команды %s не отправлен: %v", id, err)
		}
		event(fmt.Sprintf("Telegram: %s %s — %s", c.Type, c.IP, map[bool]string{true: "выполнено", false: "ошибка " + code}[ok]))
	}
	return true
}

// asicRunCommand — выполнить одну команду; при ошибке — код из списка сайта.
func asicRunCommand(c siteCommand) (bool, string) {
	var s asicState
	if err := asicGet("/api/state", &s); err != nil {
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
