package main

// График: правило = дни недели + время начала + действие для выбранных ASIC.
// Для каждого ASIC действует последнее сработавшее правило. Действие выполняется один раз при смене
// правила (ручные изменения между срабатываниями не откатываются), проверяется и повторяется до 3 раз.

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Rule — правило графика. Action: «th:200» (Vnish — ближайший профиль к 200 TH на каждом ASIC),
// имя профиля Vnish («3700») или «on»/«off» для стока.
type Rule struct {
	ID     string   `json:"id"`
	Name   string   `json:"name,omitempty"`
	Days   []int    `json:"days"` // 1 — понедельник … 7 — воскресенье
	At     string   `json:"at"`   // «18:00»
	IPs    []string `json:"ips"`
	Action string   `json:"action"`
	Off    bool     `json:"disabled,omitempty"`
}

func parseHM(s string) (int, int, error) {
	h, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	hh, e1 := strconv.Atoi(h)
	mm, e2 := strconv.Atoi(m)
	if !ok || e1 != nil || e2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, 0, fmt.Errorf("время «%s» — нужно ЧЧ:ММ", s)
	}
	return hh, mm, nil
}

func isoDay(t time.Time) int {
	d := int(t.Weekday())
	if d == 0 {
		return 7
	}
	return d
}

// lastFire — последнее срабатывание правила не позже now (в пределах недели); ok=false — не было.
func (r Rule) lastFire(now time.Time) (time.Time, bool) {
	hh, mm, err := parseHM(r.At)
	if err != nil || len(r.Days) == 0 {
		return time.Time{}, false
	}
	days := map[int]bool{}
	for _, d := range r.Days {
		days[d] = true
	}
	for back := 0; back <= 7; back++ {
		d := now.AddDate(0, 0, -back)
		t := time.Date(d.Year(), d.Month(), d.Day(), hh, mm, 0, 0, now.Location())
		if days[isoDay(t)] && !t.After(now) {
			return t, true
		}
	}
	return time.Time{}, false
}

// effective — правило, действующее для ip сейчас, и момент его срабатывания.
func effective(rules []Rule, ip string, now time.Time) (Rule, time.Time, bool) {
	var best Rule
	var bt time.Time
	found := false
	for _, r := range rules {
		if r.Off || !contains(r.IPs, ip) {
			continue
		}
		if t, ok := r.lastFire(now); ok && (!found || t.After(bt)) {
			best, bt, found = r, t, true
		}
	}
	return best, bt, found
}

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

func validateRules(rules []Rule, fwOf func(string) string) error {
	for i, r := range rules {
		if len(r.Days) == 0 {
			return fmt.Errorf("правило %d: не выбраны дни", i+1)
		}
		for _, d := range r.Days {
			if d < 1 || d > 7 {
				return fmt.Errorf("правило %d: неверный день", i+1)
			}
		}
		if _, _, err := parseHM(r.At); err != nil {
			return fmt.Errorf("правило %d: %v", i+1, err)
		}
		if len(r.IPs) == 0 {
			return fmt.Errorf("правило %d: не выбраны ASIC", i+1)
		}
		if r.Action == "" {
			return fmt.Errorf("правило %d: не выбран режим", i+1)
		}
		for _, ip := range r.IPs {
			fw := fwOf(ip)
			switch {
			case fw == "":
				return fmt.Errorf("правило %d: ASIC %s не найден", i+1, ip)
			case fw == "vnish" && (r.Action == "on" || r.Action == "off"):
				return fmt.Errorf("правило %d: для Vnish выберите профиль или хешрейт", i+1)
			case fw == "vnish" && strings.HasPrefix(r.Action, "th:"):
				if v, err := strconv.ParseFloat(strings.TrimPrefix(r.Action, "th:"), 64); err != nil || v <= 0 || v > 2000 {
					return fmt.Errorf("правило %d: хешрейт — число TH", i+1)
				}
			case fw == "stock" && r.Action != "on" && r.Action != "off":
				return fmt.Errorf("правило %d: для заводской прошивки — только ВКЛ или ВЫКЛ", i+1)
			case fw == "whatsminer" && !contains([]string{"on", "off", "low", "normal", "high"}, r.Action):
				return fmt.Errorf("правило %d: для Whatsminer — ВКЛ, ВЫКЛ или режим Low / Normal / High", i+1)
			case fw == "other":
				return fmt.Errorf("правило %d: %s — прошивкой «Другая» панель не управляет", i+1, ip)
			}
		}
	}
	return nil
}

// modeMatches — режим ASIC уже совпадает с действием.
func modeMatches(m Miner, action string) bool {
	if kindOf(m) == "whatsminer" { // ModeID: off | low | normal | high
		switch action {
		case "on":
			return m.ModeID != "off" && m.ModeID != ""
		default:
			return m.ModeID == action
		}
	}
	switch {
	case m.FW == "vnish" && action == "off":
		return m.State == "stopped"
	case m.FW == "vnish" && action == "on":
		return m.State != "stopped" && m.State != ""
	case m.FW == "vnish":
		return m.ModeID == action
	case action == "on":
		return m.ModeID == "0" || m.ModeID == "2"
	case action == "off":
		return m.ModeID == "1"
	}
	return false
}

var errNoControl = errors.New("этим ASIC панель не управляет")

// ApplyResult — итог действия «запустить / остановить все» по одному ASIC.
type ApplyResult struct {
	IP    string `json:"ip"`
	OK    bool   `json:"ok"`
	Skip  bool   `json:"skipped,omitempty"` // уже в нужном состоянии
	Error string `json:"error,omitempty"`
}

var (
	allMu  sync.Mutex
	allJob struct {
		Action  string        `json:"action"`
		Running bool          `json:"running"`
		Started time.Time     `json:"started"`
		Done    time.Time     `json:"done"`
		Results []ApplyResult `json:"results"`
	}
)

// startApplyAll — запустить «все → action» в фоне; возвращает число ASIC.
func startApplyAll(action string) (int, error) {
	allMu.Lock()
	defer allMu.Unlock()
	if allJob.Running {
		return 0, errors.New("уже выполняется «" + map[string]string{"on": "запустить", "off": "остановить"}[allJob.Action] + " все» — дождитесь окончания")
	}
	targets := allTargets()
	if action == "off" {
		schedOffAll() // остановили вручную — график не должен включить их снова
	}
	allJob.Action, allJob.Running, allJob.Started, allJob.Done, allJob.Results = action, true, time.Now(), time.Time{}, nil
	go func() {
		res := applyAll(action, targets)
		if action == "on" {
			schedOnAfterAll()
		}
		okN := 0
		for _, x := range res {
			if x.OK {
				okN++
			}
		}
		event("%s все: готово %d из %d", map[string]string{"on": "запустить", "off": "остановить"}[action], okN, len(res))
		allMu.Lock()
		allJob.Running, allJob.Done, allJob.Results = false, time.Now(), res
		allMu.Unlock()
	}()
	return len(targets), nil
}

func allJobState() map[string]any {
	allMu.Lock()
	defer allMu.Unlock()
	return map[string]any{"action": allJob.Action, "running": allJob.Running, "started": allJob.Started, "done": allJob.Done, "results": allJob.Results}
}

func allTargets() []Miner {
	mu.Lock()
	var list []Miner
	for _, m := range st.Miners {
		if m.Online && controllable(*m) {
			list = append(list, *m)
		}
	}
	mu.Unlock()
	sortMiners(list)
	return list
}

// applyAll — включить / выключить все управляемые ASIC в сети (не больше 6 одновременно).
// Vnish — запуск / остановка майнинга, сток — сон, Whatsminer — power_on / power_off.
// «Остановить все» выключает работу по графику у ASIC с правилами (правила остаются) — см. schedOffAll.
func applyAll(action string, list []Miner) []ApplyResult {
	out := make([]ApplyResult, len(list))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, m := range list {
		wg.Add(1)
		go func(i int, m Miner) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = ApplyResult{IP: m.IP}
			if modeMatches(m, action) {
				out[i].OK, out[i].Skip = true, true
				return
			}
			if err := applyAction(m, action); err != nil {
				out[i].Error = shortErr(err)
				event("все → %s: %s — ошибка: %v", actionTitle(m, action), m.IP, err)
				return
			}
			out[i].OK = true
			event("все → %s: %s — ок", actionTitle(m, action), m.IP)
		}(i, m)
	}
	wg.Wait()
	return out
}

// Mode — режим, который можно выбрать в правиле графика для ASIC.
type Mode struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// modesOf — режимы для графика: Vnish — профили, сток — ВКЛ/ВЫКЛ, Whatsminer — ВКЛ/ВЫКЛ и Low/Normal/High.
func modesOf(m Miner) []Mode {
	out := []Mode{}
	if !controllable(m) {
		return out
	}
	switch kindOf(m) {
	case "vnish":
		ps, err := presetsCached(m.IP, credFor(m).Pass)
		if err != nil {
			return out
		}
		for _, p := range ps {
			t := p.Pretty
			if t == "" {
				t = p.Name
			}
			out = append(out, Mode{p.Name, t})
		}
	case "whatsminer":
		for _, a := range []string{"on", "off", "low", "normal", "high"} {
			out = append(out, Mode{a, actionTitle(m, a)})
		}
	default:
		for _, a := range []string{"on", "off"} {
			out = append(out, Mode{a, actionTitle(m, a)})
		}
	}
	return out
}

func sortMiners(list []Miner) {
	sort.Slice(list, func(i, j int) bool { return ipLess(list[i].IP, list[j].IP) })
}

// schedOffAll — выключить «работу по графику» у всех ASIC, для которых есть включённые правила.
// Правила не удаляются: включить обратно — в карточке ASIC (панель или бот).
func schedOffAll() {
	mu.Lock()
	if st.SchedOff == nil {
		st.SchedOff = map[string]bool{}
	}
	if st.SchedByAll == nil {
		st.SchedByAll = map[string]bool{}
	}
	var ips []string
	for _, r := range st.Rules {
		if r.Off {
			continue
		}
		for _, ip := range r.IPs {
			if st.Miners[ip] != nil && !st.SchedOff[ip] {
				st.SchedOff[ip] = true
				st.SchedByAll[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) > 0 {
		saveLocked()
	}
	mu.Unlock()
	if len(ips) > 0 {
		event("остановить все: работа по графику выключена для %s (правила сохранены)", strings.Join(ips, ", "))
	}
}

// schedOnAfterAll — после «Запустить все»: вернуть работу по графику тем ASIC, у которых её выключила
// «Остановить все». Выключенную вручную (панель или бот) не трогаем. Текущее правило применится заново.
func schedOnAfterAll() {
	mu.Lock()
	var ips []string
	for ip := range st.SchedByAll {
		if st.SchedOff[ip] {
			delete(st.SchedOff, ip)
			delete(st.Holds, ip)
			delete(st.Apply, ip)
			ips = append(ips, ip)
		}
		delete(st.SchedByAll, ip)
	}
	if len(ips) > 0 {
		saveLocked()
	}
	mu.Unlock()
	if len(ips) > 0 {
		sort.Slice(ips, func(i, j int) bool { return ipLess(ips[i], ips[j]) })
		event("запустить все: работа по графику снова включена для %s", strings.Join(ips, ", "))
		go schedTick(time.Now())
	}
}
