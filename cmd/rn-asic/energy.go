package main

// Потребление фермы: кВт·ч по часам за 31 день (из замеров раз в 5 минут; учитываются ASIC,
// которые сообщают мощность). Хранится в памяти; если «сохранять» включено (по умолчанию) —
// ещё и в energy.json раз в час, чтобы месяц переживал перезапуск модуля и роутера.

import (
	"encoding/json"
	"log"
	"os"
	"sync"
	"time"
)

const energyKeep = 31 * 24 // часов

type energyHour struct {
	T   int64   `json:"t"`   // начало часа, unix
	KWh float64 `json:"kwh"` // за час
	Min int     `json:"min"` // минут с замерами (неполный час — после запуска или очистки)
}

var (
	enMu    sync.Mutex
	enHours []energyHour
	enDirty bool
)

func energyPath() string { return *dir + "/energy.json" }

func energyLoad() {
	b, err := os.ReadFile(energyPath())
	if err != nil {
		return
	}
	enMu.Lock()
	json.Unmarshal(b, &enHours)
	enMu.Unlock()
}

func energySaveOn() bool {
	mu.Lock()
	defer mu.Unlock()
	return !st.EnergyNoSave
}

// energyAdd — замер фермы за step (вызывается из histTick).
func energyAdd(now time.Time, watts int, step time.Duration) {
	h := now.Truncate(time.Hour).Unix()
	enMu.Lock()
	rolled := false
	if n := len(enHours); n == 0 || enHours[n-1].T != h {
		enHours = append(enHours, energyHour{T: h})
		rolled = n > 0
		if len(enHours) > energyKeep {
			enHours = enHours[len(enHours)-energyKeep:]
		}
	}
	last := &enHours[len(enHours)-1]
	last.KWh += float64(watts) * step.Hours() / 1000
	last.Min += int(step.Minutes())
	enDirty = true
	enMu.Unlock()
	if rolled && energySaveOn() { // на флеш — раз в час
		energyFlush()
	}
}

func energyFlush() {
	enMu.Lock()
	b, _ := json.Marshal(enHours)
	enDirty = false
	enMu.Unlock()
	if err := writeSecret(energyPath(), b); err != nil {
		log.Printf("energy: %v", err)
	}
	histMu.Lock() // и история замеров (графики в карточках ASIC) — чтобы не пропадала при перезапуске
	h, _ := json.Marshal(hist)
	histMu.Unlock()
	if err := writeSecret(*dir+"/history.json", h); err != nil {
		log.Printf("history: %v", err)
	}
}

// histLoad — история замеров с флеша (старше 48 ч — отбрасываем).
func histLoad() {
	b, err := os.ReadFile(*dir + "/history.json")
	if err != nil {
		return
	}
	var h map[string][]Sample
	if json.Unmarshal(b, &h) != nil {
		return
	}
	from := time.Now().Add(-histLen * histStep).Unix()
	histMu.Lock()
	defer histMu.Unlock()
	for ip, ss := range h {
		var keep []Sample
		for _, x := range ss {
			if x.T > from {
				keep = append(keep, x)
			}
		}
		if len(keep) > 0 {
			hist[ip] = keep
		}
	}
}

// energyClear — очистить потребление (и историю замеров — от неё считается плитка «за 24 ч»).
func energyClear() {
	enMu.Lock()
	enHours = nil
	enMu.Unlock()
	histMu.Lock()
	hist = map[string][]Sample{}
	histLast = time.Time{}
	histMu.Unlock()
	os.Remove(energyPath())
	os.Remove(*dir + "/history.json")
}

// energySeries — точки графика и сумма: 1h — по 5 минут (из замеров), 12h/24h — по часам, 30d — по дням.
func energySeries(rng string, now time.Time) (pts []map[string]any, total float64) {
	pts = []map[string]any{}
	switch rng {
	case "1h":
		from := now.Add(-time.Hour).Unix()
		sum := map[int64]float64{}
		histMu.Lock()
		for _, ss := range hist {
			for _, s := range ss {
				if s.T > from && !s.Off {
					sum[s.T/300*300] += float64(s.PowerW) * histStep.Hours() / 1000
				}
			}
		}
		histMu.Unlock()
		for t := now.Add(-time.Hour).Unix()/300*300 + 300; t <= now.Unix(); t += 300 {
			v, ok := sum[t]
			total += v
			pts = append(pts, map[string]any{"t": t, "kwh": v, "has": ok})
		}
	case "12h", "24h":
		n := map[string]int{"12h": 12, "24h": 24}[rng]
		cur := now.Truncate(time.Hour)
		by := energyByStart(func(t int64) int64 { return t })
		for i := n - 1; i >= 0; i-- {
			t := cur.Add(-time.Duration(i) * time.Hour).Unix()
			v, ok := by[t]
			total += v
			pts = append(pts, map[string]any{"t": t, "kwh": v, "has": ok})
		}
	default: // 30d — по дням в часовом поясе роутера
		day := func(t int64) int64 {
			x := time.Unix(t, 0).In(time.Local)
			return time.Date(x.Year(), x.Month(), x.Day(), 0, 0, 0, 0, time.Local).Unix()
		}
		by := energyByStart(day)
		d0 := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
		for i := 29; i >= 0; i-- {
			t := d0.AddDate(0, 0, -i).Unix()
			v, ok := by[t]
			total += v
			pts = append(pts, map[string]any{"t": t, "kwh": v, "has": ok})
		}
	}
	return
}

func energyByStart(key func(int64) int64) map[int64]float64 {
	out := map[int64]float64{}
	enMu.Lock()
	defer enMu.Unlock()
	for _, h := range enHours {
		out[key(h.T)] += h.KWh
	}
	return out
}

func energySince() int64 {
	enMu.Lock()
	defer enMu.Unlock()
	if len(enHours) == 0 {
		return 0
	}
	return enHours[0].T
}
