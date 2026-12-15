package main

// История показателей за 48 ч — кольцевой буфер в памяти (замер раз в 5 минут), на флеш не пишется:
// после перезапуска модуля начинается заново. Нужна для графика в карточке ASIC (деградация плат,
// эффект профилей и графика).

import (
	"sync"
	"time"
)

const (
	histStep = 5 * time.Minute
	histLen  = 48 * 12 // 48 ч по 5 минут
)

// Sample — один замер.
type Sample struct {
	T      int64   `json:"t"` // unix, с
	HashHs float64 `json:"h"`
	TempC  int     `json:"c,omitempty"`
	PowerW int     `json:"w,omitempty"`
	Off    bool    `json:"off,omitempty"` // не отвечал
}

var (
	histMu   sync.Mutex
	hist     = map[string][]Sample{}
	histLast time.Time
)

// histTick — после опроса: раз в histStep записать замер каждого ASIC.
func histTick(now time.Time, ms []Miner) {
	if f, ok := histRecord(now, ms); ok {
		energyAdd(now, f, histStep) // вне histMu: energyAdd берёт mu, а stateResp — mu, затем histMu
	}
}

// farmSample — ферма в одном замере.
type farmSample struct {
	W, On, Tot int
	Hs         float64            // только SHA-256 (как плитка «Хешрейт»)
	HA         map[string]float64 // хешрейт по алгоритмам, H/s
}

func histRecord(now time.Time, ms []Miner) (farmSample, bool) {
	histMu.Lock()
	defer histMu.Unlock()
	if now.Sub(histLast) < histStep-30*time.Second {
		return farmSample{}, false
	}
	histLast = now
	alive := map[string]bool{}
	f := farmSample{HA: map[string]float64{}}
	for _, m := range ms {
		alive[m.IP] = true
		f.Tot++
		if m.Online {
			f.W += m.PowerW
			f.On++
			a := algoOf(m.Model)
			if a == "" {
				a = "sha256"
			}
			if a == "sha256" {
				f.Hs += m.HashHs
			}
			f.HA[a] += m.HashHs
		}
		s := Sample{T: now.Unix(), HashHs: m.HashHs, TempC: m.TempMax, PowerW: m.PowerW, Off: !m.Online}
		h := append(hist[m.IP], s)
		if len(h) > histLen {
			h = h[len(h)-histLen:]
		}
		hist[m.IP] = h
	}
	for ip := range hist { // убранные из списка ASIC
		if !alive[ip] {
			delete(hist, ip)
		}
	}
	return f, true
}

func histGet(ip string) []Sample {
	histMu.Lock()
	defer histMu.Unlock()
	return append([]Sample(nil), hist[ip]...)
}

// dayStats — за последние 24 ч: средний хешрейт, минуты простоя, кВт·ч (по замерам).
func dayStats(ip string, now time.Time) (avgHs float64, downMin int, kWh float64, n int) {
	for _, s := range histGet(ip) {
		if now.Unix()-s.T > 24*3600 {
			continue
		}
		n++
		if s.Off || s.HashHs == 0 {
			downMin += int(histStep.Minutes())
			continue
		}
		avgHs += s.HashHs
		kWh += float64(s.PowerW) * histStep.Hours() / 1000
	}
	if up := n - downMin/int(histStep.Minutes()); up > 0 {
		avgHs /= float64(up)
	}
	return
}
