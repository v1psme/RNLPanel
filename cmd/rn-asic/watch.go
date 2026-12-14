package main

// Контроль хеша: для ASIC задаётся «не менее N» и действие при падении — только уведомление или
// перезагрузка + уведомление. Не срабатывает во время автотюнинга Vnish и разгона Whatsminer.
// Падение засчитывается, если хешрейт ниже порога дольше watchGrace
// (перезапуск майнинга и автотюнинг не должны поднимать тревогу). Не проверяем, пока ASIC выключен
// или спит по команде панели, и watchAfterChange после смены режима панелью.
// Уведомления копятся в очереди; панель забирает их (/api/alerts) и отправляет через сайт в Telegram.

import (
	"errors"
	"fmt"
	"math"
	"time"
)

const (
	startupGrace     = 15 * 60 // с: первые 15 минут работы майнера — запуск
	watchGrace       = 10 * time.Minute
	watchAfterChange = 20 * time.Minute
	rebootCooldown   = time.Hour
)

// Watch — настройка контроля для ASIC (хранится в state.json).
type Watch struct {
	MinHs  float64 `json:"minHs"`           // H/s (если Pct не задан)
	Pct    float64 `json:"pct,omitempty"`   // порог в % от номинала текущего режима / профиля
	TempC  int     `json:"tempC,omitempty"` // тревога перегрева: температура чипов ≥ TempC дольше 2 мин (0 — выкл)
	Action string  `json:"action"`          // notify | reboot
	Off    bool    `json:"disabled,omitempty"`
}

type watchState struct {
	LowSince   time.Time `json:"lowSince"`
	Alerted    bool      `json:"alerted"`
	LastReboot time.Time `json:"lastReboot"`
}

// tempState — перегрев (отдельно от хешрейта).
type tempState struct {
	HotSince time.Time `json:"hotSince"`
	Alerted  bool      `json:"alerted"`
}

// tempDecide — "hot" (дольше 2 мин ≥ порога), "cool" (после тревоги остыл на 5 °C), "".
func tempDecide(limit int, s tempState, m Miner, now time.Time) (tempState, string) {
	if limit <= 0 || !m.Online || m.TempMax <= 0 {
		return tempState{Alerted: s.Alerted && m.Online}, ""
	}
	switch {
	case m.TempMax >= limit:
		if s.HotSince.IsZero() {
			s.HotSince = now
		}
		if !s.Alerted && now.Sub(s.HotSince) >= 2*time.Minute {
			s.Alerted = true
			return s, "hot"
		}
	case m.TempMax <= limit-5:
		s.HotSince = time.Time{}
		if s.Alerted {
			s.Alerted = false
			return s, "cool"
		}
	}
	return s, ""
}

// Alert — уведомление для Telegram. Текст собирает сайт: панель передаёт только эти поля.
type Alert struct {
	ID        int64     `json:"id"`
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"` // asic_hash_low | asic_rebooted | asic_recovered
	IP        string    `json:"ip"`
	Model     string    `json:"model"`
	Hashrate  string    `json:"hashrate"`            // «182 TH/s» или «нет ответа»
	Threshold string    `json:"threshold"`           // «190 TH/s»
	Action    string    `json:"action"`              // reboot | reboot_failed | none
	TempC     int       `json:"tempC,omitempty"`     // для asic_temp_*
	TempLimit int       `json:"tempLimit,omitempty"` // порог перегрева
}

var (
	alerts     []Alert
	alertSeq   int64
	lastChange = map[string]time.Time{} // ip → когда панель меняла режим
)

func pushAlertLocked(kind string, m Miner, have, need, action string) {
	alertSeq++
	if alertSeq < time.Now().UnixMilli() { // id растут и после перезапуска модуля
		alertSeq = time.Now().UnixMilli()
	}
	alerts = append(alerts, Alert{ID: alertSeq, Time: time.Now(), Kind: kind, IP: m.IP, Model: trim64(m.Model), Hashrate: have, Threshold: need, Action: action})
	if len(alerts) > 100 {
		alerts = alerts[len(alerts)-100:]
	}
}

// fmtHs — «182.4 TH/s» в подходящих единицах.
func fmtHs(h float64) string {
	units := []struct {
		n string
		k float64
	}{{"PH", 1e15}, {"TH", 1e12}, {"GH", 1e9}, {"MH", 1e6}, {"kH", 1e3}}
	for _, u := range units {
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

// intentionallyOff — ASIC выключен / спит / остановлен (по графику или вручную) — не тревога.
func intentionallyOff(m Miner) bool {
	switch kindOf(m) {
	case "stock":
		return m.ModeID == "1"
	case "whatsminer":
		return m.ModeID == "off"
	case "vnish":
		return m.State == "stopped" || m.State == "paused"
	}
	return false
}

// watchDecide — что делать с ASIC на этом шаге (чистая функция для тестов).
// Возвращает новое состояние и действие: "" | "alert" | "reboot" | "recovered".
// threshold — порог для ASIC сейчас (H/s); 0 — проверить нельзя (номинал неизвестен).
func (w Watch) threshold(m Miner) float64 {
	if w.Pct > 0 {
		return m.NominalHs * w.Pct / 100
	}
	return w.MinHs
}

func watchDecide(w Watch, s watchState, m Miner, now, changed time.Time) (watchState, string) {
	if w.Off || (w.MinHs <= 0 && w.Pct <= 0) { // контроля хеша нет (может быть только перегрев)
		return watchState{LastReboot: s.LastReboot}, ""
	}
	thr := w.threshold(m)
	if m.Online && thr <= 0 { // порог в % без известного номинала — не гадаем
		s.LowSince = time.Time{}
		return s, ""
	}
	if m.Online && (intentionallyOff(m) || m.Tuning) || now.Sub(changed) < watchAfterChange {
		s.LowSince = time.Time{}
		return s, ""
	}
	low := !m.Online || m.HashHs < thr
	if !low {
		if s.Alerted {
			return watchState{LastReboot: s.LastReboot}, "recovered"
		}
		s.LowSince = time.Time{}
		return s, ""
	}
	if s.LowSince.IsZero() {
		s.LowSince = now
		return s, ""
	}
	if s.Alerted || now.Sub(s.LowSince) < watchGrace {
		return s, ""
	}
	s.Alerted = true
	if w.Action == "reboot" && m.Online && now.Sub(s.LastReboot) >= rebootCooldown {
		s.LastReboot = now
		return s, "reboot"
	}
	return s, "alert"
}

func rebootMiner(m Miner) error {
	if !actLock(m.IP) {
		return errBusy
	}
	defer actUnlock(m.IP)
	c := credFor(m)
	switch kindOf(m) {
	case "vnish":
		return vnish(m.IP, c.Pass).do("POST", "/system/reboot", nil, true, nil)
	case "stock":
		return stockReq(m.IP, "GET", "reboot.cgi", c.User, c.Pass, nil, nil)
	case "whatsminer":
		_, err := wmEncCmd(m.IP, c.Pass, map[string]any{"cmd": "reboot", "respbefore": "true"})
		return err
	}
	return errNoControl
}

// watchTick — после опроса: проверить все ASIC с контролем хеша.
func watchTick(now time.Time) {
	mu.Lock()
	type job struct {
		m      Miner
		w      Watch
		action string
	}
	var jobs []job
	dirty := false
	for ip, w := range st.Watch {
		m := st.Miners[ip]
		if m == nil || w == nil {
			continue
		}
		s := st.WState[ip]
		if s == nil {
			s = &watchState{}
			st.WState[ip] = s
		}
		changed := lastChange[ip]
		if h, ok := st.Holds[ip]; ok && now.Before(h) {
			changed = now // пауза графика — не мешаем ручной работе
		}
		ns, act := watchDecide(*w, *s, *m, now, changed)
		if ns != *s {
			dirty = true
		}
		*s = ns
		if act != "" {
			jobs = append(jobs, job{*m, *w, act})
		}
		ts := st.TState[ip]
		if ts == nil {
			ts = &tempState{}
			st.TState[ip] = ts
		}
		nt, tact := tempDecide(w.TempC, *ts, *m, now)
		if nt != *ts {
			dirty = true
		}
		*ts = nt
		switch tact {
		case "hot":
			event("перегрев: %s %s — %d °C (порог %d °C)", m.IP, m.Model, m.TempMax, w.TempC)
			pushTempAlertLocked("asic_temp_high", *m, w.TempC)
		case "cool":
			event("перегрев прошёл: %s — %d °C", m.IP, m.TempMax)
			pushTempAlertLocked("asic_temp_ok", *m, w.TempC)
		}
	}
	mu.Unlock()
	for _, j := range jobs {
		m, w := j.m, j.w
		have := "нет ответа"
		if m.Online {
			have = fmtHs(m.HashHs)
		}
		need := fmtHs(w.threshold(m))
		if w.Pct > 0 && m.NominalHs <= 0 {
			need = fmtHs(0)
		}
		switch j.action {
		case "recovered":
			event("контроль хеша: %s восстановился — %s (порог %s)", m.IP, have, need)
			mu.Lock()
			pushAlertLocked("asic_recovered", m, have, need, "none")
			mu.Unlock()
		case "alert":
			note := ""
			if w.Action == "reboot" && m.Online {
				note = " (перезагрузка уже была меньше часа назад — повторно не перезагружаю)"
			}
			event("контроль хеша: %s %s — %s дольше %d мин, порог %s%s", m.IP, m.Model, have, int(watchGrace.Minutes()), need, note)
			mu.Lock()
			pushAlertLocked("asic_hash_low", m, have, need, "none")
			mu.Unlock()
		case "reboot":
			err := rebootMiner(m)
			act := "reboot"
			if err != nil {
				act = "reboot_failed"
				event("контроль хеша: %s — %s при пороге %s, перезагрузка не удалась: %s", m.IP, have, need, shortErr(err))
			} else {
				event("контроль хеша: %s — %s при пороге %s, отправлена перезагрузка", m.IP, have, need)
			}
			mu.Lock()
			pushAlertLocked("asic_rebooted", m, have, need, act)
			if err == nil {
				lastChange[m.IP] = time.Now() // дать подняться
			}
			mu.Unlock()
		}
	}
	if dirty || len(jobs) > 0 { // не писать state.json каждую минуту — флеш роутера
		mu.Lock()
		saveLocked()
		mu.Unlock()
	}
}

func validateWatch(w Watch) error {
	if w.Off {
		return nil
	}
	if w.TempC != 0 && (w.TempC < 40 || w.TempC > 120) {
		return errors.New("порог перегрева — от 40 до 120 °C")
	}
	if w.MinHs == 0 && w.Pct == 0 && w.TempC > 0 {
		return nil // только перегрев
	}
	if w.Pct != 0 {
		if !(w.Pct > 0 && w.Pct <= 100) {
			return errors.New("порог в процентах — от 1 до 100")
		}
	} else if w.MinHs <= 0 || math.IsNaN(w.MinHs) || math.IsInf(w.MinHs, 0) {
		return errors.New("укажите порог хешрейта больше нуля")
	}
	if w.Action != "notify" && w.Action != "reboot" {
		return errors.New("действие: уведомление или перезагрузка")
	}
	return nil
}

func trim64(s string) string {
	if r := []rune(s); len(r) > 64 {
		return string(r[:64])
	}
	return s
}

func pushTempAlertLocked(kind string, m Miner, limit int) {
	pushAlertLocked(kind, m, fmtHs(m.HashHs), fmtHs(0), "none")
	alerts[len(alerts)-1].TempC, alerts[len(alerts)-1].TempLimit = m.TempMax, limit
}
