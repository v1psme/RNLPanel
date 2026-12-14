package main

// График: правило = дни недели + время начала + действие для выбранных ASIC.
// Для каждого ASIC действует последнее сработавшее правило. Действие выполняется один раз при смене
// правила (ручные изменения между срабатываниями не откатываются), проверяется и повторяется до 3 раз.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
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
