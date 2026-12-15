package main

// Vnish: веб-API /api/v1. Чтение (info, summary, perf-summary) — без входа; список профилей и смена
// профиля — с ключом, который выдаёт POST /unlock {"pw": пароль}. Пароль по умолчанию — admin.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const vnishDefaultPass = "admin"

var errAuth = errors.New("нет доступа: неверный пароль")

var httpc = &http.Client{Timeout: 8 * time.Second}

type vnishClient struct {
	ip, pass string
	mu       sync.Mutex
	token    string
	failAt   time.Time // пароль не подошёл — не стучимся в /unlock каждый опрос
}

var (
	vnMu      sync.Mutex
	vnClients = map[string]*vnishClient{}
)

func vnish(ip, pass string) *vnishClient {
	vnMu.Lock()
	defer vnMu.Unlock()
	c := vnClients[ip]
	if c == nil || c.pass != pass {
		c = &vnishClient{ip: ip, pass: pass}
		vnClients[ip] = c
	}
	return c
}

func (c *vnishClient) url(p string) string { return "http://" + c.ip + "/api/v1" + p }

func (c *vnishClient) do(method, p string, body any, auth bool, out any) error {
	for try := 0; try < 2; try++ {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, c.url(p), rd)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if auth {
			tok, err := c.unlock(try > 0)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		r, err := httpc.Do(req)
		if err != nil {
			return err
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		r.Body.Close()
		if r.StatusCode == 401 && auth && try == 0 {
			continue // ключ устарел — войти заново
		}
		if r.StatusCode == 401 || r.StatusCode == 403 {
			return errAuth
		}
		if r.StatusCode != 200 {
			return fmt.Errorf("Vnish %s: HTTP %d", p, r.StatusCode)
		}
		if out != nil {
			return json.Unmarshal(b, out)
		}
		return nil
	}
	return errAuth
}

func (c *vnishClient) unlock(force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && !force {
		return c.token, nil
	}
	if !c.failAt.IsZero() && time.Since(c.failAt) < 5*time.Minute {
		return "", errAuth
	}
	b, _ := json.Marshal(map[string]string{"pw": c.pass})
	r, err := httpc.Post(c.url("/unlock"), "application/json", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		c.token = ""
		if r.StatusCode == 401 || r.StatusCode == 403 {
			c.failAt = time.Now()
		}
		return "", errAuth
	}
	c.failAt = time.Time{}
	var t struct{ Token string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&t); err != nil || t.Token == "" {
		return "", errAuth
	}
	c.token = t.Token
	return t.Token, nil
}

type vnInfo struct {
	Miner     string `json:"miner"`
	FwName    string `json:"fw_name"`
	FwVersion string `json:"fw_version"`
}

type vnSummary struct {
	Miner struct {
		MinerStatus struct {
			State string `json:"miner_state"`
		} `json:"miner_status"`
		MinerType  string  `json:"miner_type"`
		HrRealtime float64 `json:"hr_realtime"` // GH/s
		HrNominal  float64 `json:"hr_nominal"`
		ChipTemp   struct {
			Max float64 `json:"max"`
		} `json:"chip_temp"`
		Power   float64 `json:"power_consumption"`
		Cooling struct {
			Fans []struct {
				RPM int `json:"rpm"`
			} `json:"fans"`
		} `json:"cooling"`
		Chains []struct {
			ID      int     `json:"id"`
			Freq    float64 `json:"frequency"`
			Voltage float64 `json:"voltage"` // мВ
			Power   float64 `json:"power_consumption"`
			HR      float64 `json:"hashrate_rt"`
		} `json:"chains"`
		Pools []struct {
			URL    string `json:"url"`
			User   string `json:"user"`
			Status string `json:"status"`
			Type   string `json:"pool_type"`
		} `json:"pools"`
	} `json:"miner"`
}

type vnPerf struct {
	Current struct {
		Name   string `json:"name"`
		Pretty string `json:"pretty"`
		Status string `json:"status"`
	} `json:"current_preset"`
}

// Preset — профиль разгона Vnish («3700 watt ~ 200 TH»).
type Preset struct {
	Name   string `json:"name"`
	Pretty string `json:"pretty"`
	Status string `json:"status"`
}

func vnApplySummary(m *Miner, s vnSummary) {
	m.State = s.Miner.MinerStatus.State
	m.HashHs = s.Miner.HrRealtime * 1e9 // GH/s (hr_measure)
	m.NominalHs = s.Miner.HrNominal * 1e9
	m.TempMax = int(s.Miner.ChipTemp.Max)
	m.PowerW = int(s.Miner.Power)
	m.Fans = nil
	for _, f := range s.Miner.Cooling.Fans {
		m.Fans = append(m.Fans, f.RPM)
	}
	m.Chains = nil
	vsum, vn := 0.0, 0
	for _, c := range s.Miner.Chains {
		m.Chains = append(m.Chains, Chain{ID: c.ID, HashHs: c.HR * 1e9, FreqMHz: int(c.Freq), VoltV: c.Voltage / 1000, PowerW: int(c.Power)})
		if c.Voltage > 0 {
			vsum += c.Voltage
			vn++
		}
	}
	m.BoardV = 0
	if vn > 0 {
		m.BoardV = vsum / float64(vn) / 1000
	}
	m.Pool, m.PoolSt, m.DevFee, m.Worker = "", "offline", "", ""
	for _, p := range s.Miner.Pools {
		switch {
		case p.Type == "DevFee" || p.Type == "Refund":
			if m.DevFee == "" || p.Status == "active" {
				m.DevFee = p.Status
			}
		case p.Status == "active" && m.Pool == "":
			m.Pool, m.PoolSt, m.Worker = p.URL, "active", workerOf(p.User)
		}
	}
	switch m.State {
	case "auto-tuning", "starting", "initializing", "restarting", "tuning":
		m.Tuning = true
	default:
		m.Tuning = false
	}
}

// vnSetMining — остановить / запустить майнинг (как кнопки Stop / Start в веб-интерфейсе Vnish).
func vnSetMining(ip, pass string, on bool) error {
	p := "/mining/stop"
	if on {
		p = "/mining/start"
	}
	return vnish(ip, pass).do("POST", p, nil, true, nil)
}

func vnStatus(m *Miner, pass string) error {
	c := vnish(m.IP, pass)
	var s vnSummary
	if err := c.do("GET", "/summary", nil, false, &s); err != nil {
		return err
	}
	vnApplySummary(m, s)
	if m.Worker == "" && m.Pool != "" { // веб-API Vnish без входа скрывает логин пула — берём из API cgminer (4028)
		if pools, err := cgCmd(m.IP, "pools", 3*time.Second); err == nil {
			if p := cgActivePool(pools); p != nil {
				m.Worker = workerOf(str(p["User"]))
			}
		}
	}
	var p vnPerf
	if err := c.do("GET", "/perf-summary", nil, false, &p); err == nil {
		m.Mode, m.ModeID = p.Current.Pretty, p.Current.Name
		if m.ModeID == "disabled" || m.ModeID == "" {
			m.Mode = "без профиля"
		}
	}
	return nil
}

func vnPresets(ip, pass string) ([]Preset, error) {
	var ps []Preset
	if err := vnish(ip, pass).do("GET", "/autotune/presets", nil, true, &ps); err != nil {
		return nil, err
	}
	out := ps[:0]
	for _, p := range ps {
		if p.Name != "disabled" {
			out = append(out, p)
		}
	}
	return out, nil
}

// vnSetPreset: профиль меняется в настройках разгона (как в веб-интерфейсе Vnish: весь блок overclock
// с новым профилем), затем, если Vnish просит, перезапуск майнинга.
func vnSetPreset(ip, pass, preset string) error {
	c := vnish(ip, pass)
	var st map[string]any
	if err := c.do("GET", "/settings", nil, true, &st); err != nil {
		return err
	}
	miner, _ := st["miner"].(map[string]any)
	oc, _ := miner["overclock"].(map[string]any)
	if oc == nil {
		return errors.New("Vnish не отдал настройки разгона")
	}
	vnSwMu.Lock()
	recent := time.Since(vnLastSwitch[ip]) < 3*time.Minute
	vnSwMu.Unlock()
	if recent {
		return errBusy
	}
	if busy, _ := vnSetupBusy(c); busy {
		return errBusy
	}
	vnSwMu.Lock()
	vnLastSwitch[ip] = time.Now()
	vnSwMu.Unlock()
	oc["preset"] = preset
	var res struct {
		Restart bool `json:"restart_required"`
		Reboot  bool `json:"reboot_required"`
	}
	if err := c.do("POST", "/settings", map[string]any{"miner": map[string]any{"overclock": oc}}, true, &res); err != nil {
		return err
	}
	// обычно Vnish применяет профиль сам, без перезапуска («Switching preset to …» → через ~1,5 мин
	// «Performance settings setup completed»); перезапуск — только если он сам его просит
	if res.Restart || res.Reboot {
		return c.do("POST", "/mining/restart", nil, true, nil)
	}
	return nil
}

// errBusy — Vnish ещё применяет прошлый профиль: новая смена сейчас заставила бы его перезапустить майнинг.
var errBusy = errors.New("Vnish ещё применяет прошлый профиль — смена отложена")

// vnSetupBusy — по журналу статуса: последнее «Switching preset» ещё не завершилось
// («Performance settings setup completed», «Start mining» или «Mining stopped» после него) и было не раньше 15 мин назад.
func vnSetupBusy(c *vnishClient) (bool, error) {
	var raw json.RawMessage
	err := c.do("GET", "/logs/status", nil, true, &raw)
	var log string
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") {
			return false, nil // прошивка без этого журнала — проверить нечем, остаётся локальная пауза
		}
		b, err2 := c.text("/logs/status") // журнал может прийти не JSON-ом
		if err2 != nil {
			return true, err // не прочитали — считаем занятым (лучше отложить, чем сорвать майнинг)
		}
		log = b
	} else if json.Unmarshal(raw, &log) != nil {
		log = string(raw)
	}
	return setupBusy(log), nil
}

func (c *vnishClient) text(p string) (string, error) {
	tok, err := c.unlock(false)
	if err != nil {
		return "", err
	}
	req, _ := http.NewRequest("GET", c.url(p), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	r, err := httpc.Do(req)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "", fmt.Errorf("Vnish %s: HTTP %d", p, r.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	return string(b), nil
}

// setupBusy — по журналу статуса Vnish: последнее «Switching preset» ещё не завершилось
// («Performance settings setup completed», «Start mining» или «Mining stopped» после него).
// Возраст считаем по часам самого журнала (последняя строка со временем), а не по часам роутера:
// пояса ASIC и роутера могут различаться (UTC и МСК).
func setupBusy(log string) bool {
	lines := strings.Split(log, "\n")
	var logNow time.Time
	for i := len(lines) - 1; i >= 0 && i >= len(lines)-400; i-- {
		if t, ok := logStamp(lines[i]); ok {
			logNow = t
			break
		}
	}
	for i := len(lines) - 1; i >= 0 && i >= len(lines)-400; i-- {
		l := lines[i]
		switch {
		case strings.Contains(l, "Performance settings setup completed"), strings.Contains(l, "Start mining"), strings.Contains(l, "Mining stopped"):
			return false
		case strings.Contains(l, "Switching preset"):
			if t, ok := logStamp(l); ok && !logNow.IsZero() && logNow.Sub(t) > 15*time.Minute {
				return false
			}
			return true
		}
	}
	return false
}

func logStamp(l string) (time.Time, bool) {
	if len(l) > 21 && l[0] == '[' {
		if t, err := time.Parse("2006/01/02 15:04:05", l[1:20]); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// vnLastSwitch — когда панель сама меняла профиль: не чаще раза в 3 минуты, даже если журнал не помог.
var (
	vnSwMu       sync.Mutex
	vnLastSwitch = map[string]time.Time{}
)

var (
	psMu    sync.Mutex
	psCache = map[string]struct {
		at   time.Time
		list []Preset
	}{}
)

// presetsCached — профили ASIC с кэшем на 30 минут (набор зависит от модели и версии Vnish).
func presetsCached(ip, pass string) ([]Preset, error) {
	psMu.Lock()
	c, ok := psCache[ip]
	psMu.Unlock()
	if ok && time.Since(c.at) < 30*time.Minute {
		return c.list, nil
	}
	ps, err := vnPresets(ip, pass)
	if err != nil {
		return nil, err
	}
	psMu.Lock()
	psCache[ip] = struct {
		at   time.Time
		list []Preset
	}{time.Now(), ps}
	psMu.Unlock()
	return ps, nil
}

var presetRe = regexp.MustCompile(`(?i)(\d+)\s*watt\s*~\s*(\d+(?:\.\d+)?)\s*TH`)

// presetTH — мощность и хешрейт из названия профиля («3700 watt ~ 200 TH»).
func presetTH(p Preset) (w, th float64, ok bool) {
	m := presetRe.FindStringSubmatch(p.Pretty)
	if m == nil {
		return 0, 0, false
	}
	w, _ = strconv.ParseFloat(m[1], 64)
	th, _ = strconv.ParseFloat(m[2], 64)
	return w, th, true
}

// nearestPreset — профиль с хешрейтом, ближайшим к цели (при равенстве — с меньшей мощностью).
func nearestPreset(ps []Preset, target float64) (Preset, bool) {
	var best Preset
	bd, bw := math.MaxFloat64, math.MaxFloat64
	for _, p := range ps {
		w, th, ok := presetTH(p)
		if !ok {
			continue
		}
		d := math.Abs(th - target)
		if d < bd-1e-9 || (math.Abs(d-bd) < 1e-9 && w < bw) {
			best, bd, bw = p, d, w
		}
	}
	return best, bd != math.MaxFloat64
}

// vnForget — забыть вход (пароль поменяли в «Данных входа» — проверить сразу, без паузы после ошибки).
func vnForget(ip string) {
	vnMu.Lock()
	delete(vnClients, ip)
	vnMu.Unlock()
	psMu.Lock()
	delete(psCache, ip)
	psMu.Unlock()
}
