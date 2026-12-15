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
	// суммы по замерам (среднее = сумма / N): мощность фермы, хешрейт SHA-256, работающих / всего
	N   int                `json:"n,omitempty"`
	W   float64            `json:"w,omitempty"`
	Hs  float64            `json:"hs,omitempty"`
	On  float64            `json:"on,omitempty"`
	Tot float64            `json:"tot,omitempty"`
	HA  map[string]float64 `json:"ha,omitempty"` // суммы хешрейта по алгоритмам
}

var (
	enMu    sync.Mutex
	enHours []energyHour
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
func energyAdd(now time.Time, f farmSample, step time.Duration) {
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
	last.KWh += float64(f.W) * step.Hours() / 1000
	last.Min += int(step.Minutes())
	last.N++
	last.W += float64(f.W)
	last.Hs += f.Hs
	last.On += float64(f.On)
	last.Tot += float64(f.Tot)
	if len(f.HA) > 0 && last.HA == nil {
		last.HA = map[string]float64{}
	}
	for a, v := range f.HA {
		last.HA[a] += v
	}
	enMu.Unlock()
	if rolled && energySaveOn() { // на флеш: потребление — раз в час, графики ASIC — раз в 6 часов (и при остановке)
		energyWrite()
		if now.Hour()%6 == 0 {
			histWrite()
		}
	}
}

// energyFlush — всё на флеш (остановка модуля, включение сохранения).
func energyFlush() {
	energyWrite()
	histWrite()
}

func energyWrite() {
	enMu.Lock()
	b, _ := json.Marshal(enHours)
	enMu.Unlock()
	if err := writeSecret(energyPath(), b); err != nil {
		log.Printf("energy: %v", err)
	}
}

// histWrite — история замеров (графики в карточках ASIC), чтобы не пропадала при перезапуске.
func histWrite() {
	histMu.Lock()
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
			if t := time.Unix(keep[len(keep)-1].T, 0); t.After(histLast) {
				histLast = t // после перезапуска не писать замер раньше, чем через 5 минут, — не считать время дважды
			}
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

// bucket — сумма часов (или 5-минутных замеров) в одной точке графика.
type bucket struct {
	KWh, W, Hs, On, Tot float64
	N                   int
	HA                  map[string]float64
}

func (b *bucket) add(h energyHour) {
	b.KWh += h.KWh
	b.W += h.W
	b.Hs += h.Hs
	b.On += h.On
	b.Tot += h.Tot
	b.N += h.N
	for a, v := range h.HA {
		if b.HA == nil {
			b.HA = map[string]float64{}
		}
		b.HA[a] += v
	}
}

// point — точка графика: kwh — за точку, остальное — средние.
func (b bucket) point(t int64, has bool) map[string]any {
	p := map[string]any{"t": t, "kwh": b.KWh, "has": has && b.N > 0}
	if b.N > 0 {
		n := float64(b.N)
		p["w"], p["hs"], p["on"], p["tot"] = b.W/n, b.Hs/n, b.On/n, b.Tot/n
		ha := map[string]float64{}
		for a, v := range b.HA {
			ha[a] = v / n
		}
		p["ha"] = ha
	}
	return p
}

// energySeries — точки графика: 1h — по 5 минут (из замеров), 12h/24h — по часам, 30d — по дням.
// total — кВт·ч за период; avg — средние за период (мощность, хешрейт, работающих).
func energySeries(rng string, now time.Time) (pts []map[string]any, total float64, avg map[string]any) {
	pts = []map[string]any{}
	var all bucket
	switch rng {
	case "1h":
		algo := map[string]string{}
		mu.Lock()
		for ip, m := range st.Miners {
			algo[ip] = algoOf(m.Model)
		}
		mu.Unlock()
		from := now.Add(-time.Hour).Unix()
		by := map[int64]*bucket{}
		ticks := map[int64]map[int64]bool{} // разные замеры в одной 5-минутной ячейке
		histMu.Lock()
		for ip, ss := range hist {
			for _, s := range ss {
				if s.T <= from {
					continue
				}
				k := s.T / 300 * 300
				b := by[k]
				if b == nil {
					b = &bucket{}
					by[k] = b
				}
				if ticks[k] == nil {
					ticks[k] = map[int64]bool{}
				}
				ticks[k][s.T] = true
				b.Tot++
				if !s.Off {
					b.KWh += float64(s.PowerW) * histStep.Hours() / 1000
					b.W += float64(s.PowerW)
					b.On++
					a := algo[ip]
					if a == "" {
						a = "sha256"
					}
					if a == "sha256" {
						b.Hs += s.HashHs
					}
					if b.HA == nil {
						b.HA = map[string]float64{}
					}
					b.HA[a] += s.HashHs
				}
			}
		}
		histMu.Unlock()
		for k, b := range by { // средние — на число замеров фермы в ячейке
			b.N = len(ticks[k])
		}
		for t := now.Add(-time.Hour).Unix()/300*300 + 300; t <= now.Unix(); t += 300 {
			b, ok := by[t]
			if !ok {
				b = &bucket{}
			}
			all.add(energyHour{KWh: b.KWh, W: b.W, Hs: b.Hs, On: b.On, Tot: b.Tot, N: b.N, HA: b.HA})
			pts = append(pts, b.point(t, ok))
		}
	case "12h", "24h":
		n := map[string]int{"12h": 12, "24h": 24}[rng]
		cur := now.Truncate(time.Hour)
		by := energyBuckets(func(t int64) int64 { return t })
		for i := n - 1; i >= 0; i-- {
			t := cur.Add(-time.Duration(i) * time.Hour).Unix()
			b, ok := by[t]
			all.add(energyHour{KWh: b.KWh, W: b.W, Hs: b.Hs, On: b.On, Tot: b.Tot, N: b.N, HA: b.HA})
			pts = append(pts, b.point(t, ok))
		}
	default: // 30d — по дням в часовом поясе роутера
		day := func(t int64) int64 {
			x := time.Unix(t, 0).In(time.Local)
			return time.Date(x.Year(), x.Month(), x.Day(), 0, 0, 0, 0, time.Local).Unix()
		}
		by := energyBuckets(day)
		d0 := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
		for i := 29; i >= 0; i-- {
			t := d0.AddDate(0, 0, -i).Unix()
			b, ok := by[t]
			all.add(energyHour{KWh: b.KWh, W: b.W, Hs: b.Hs, On: b.On, Tot: b.Tot, N: b.N, HA: b.HA})
			pts = append(pts, b.point(t, ok))
		}
	}
	total = all.KWh
	avg = all.point(0, true)
	delete(avg, "t")
	delete(avg, "has")
	delete(avg, "kwh")
	return
}

func energyBuckets(key func(int64) int64) map[int64]bucket {
	out := map[int64]bucket{}
	enMu.Lock()
	defer enMu.Unlock()
	for _, h := range enHours {
		b := out[key(h.T)]
		b.add(h)
		out[key(h.T)] = b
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
