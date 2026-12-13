package main

// Сторож клиента MasterDNS: после перезапуска сервера клиент иногда остаётся в мёртвой сессии —
// шлёт запросы, но ни один не подтверждается («Resolver Samples: … Acked 0», 49.1, 13.12).
// Если три замера подряд почти без подтверждений, панель завершает клиент — цикл службы поднимает его
// заново через 10 с (свежее рукопожатие с сервером).

import (
	"io"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var mdSampleRe = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) .*Resolver Samples.*Sent (\d+) pkts \| Acked (\d+) \| Lost \d+ \((\d+(?:\.\d+)?)%\)`)

type mdSample struct {
	At          time.Time
	Sent, Acked int
	LossPct     float64
}

func parseMdSamples(text string) []mdSample {
	var out []mdSample
	for _, l := range strings.Split(text, "\n") {
		m := mdSampleRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		at, err := time.ParseInLocation("2006/01/02 15:04:05", m[1], time.Local)
		if err != nil {
			continue
		}
		s, _ := strconv.Atoi(m[2])
		a, _ := strconv.Atoi(m[3])
		p, _ := strconv.ParseFloat(m[4], 64)
		out = append(out, mdSample{at, s, a, p})
	}
	return out
}

// mdDead — три последних замера после since (и не старше 6 минут) все «мёртвые».
func mdDead(ss []mdSample, since, now time.Time) bool {
	var fresh []mdSample
	for _, s := range ss {
		if s.At.After(since) && now.Sub(s.At) < 6*time.Minute {
			fresh = append(fresh, s)
		}
	}
	if len(fresh) < 3 {
		return false
	}
	for _, s := range fresh[len(fresh)-3:] {
		if s.Sent < 20 || (s.Acked > 0 && s.LossPct < 95) {
			return false
		}
	}
	return true
}

func tailFile(p string, n int64) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > n {
		f.Seek(st.Size()-n, io.SeekStart)
	}
	b, _ := io.ReadAll(io.LimitReader(f, n))
	return string(b)
}

func mdWatchLoop() {
	since := time.Now() // замеры до старта панели не считаем
	for {
		time.Sleep(time.Minute)
		if pidOf("masterdns-client") == "" {
			continue
		}
		now := time.Now()
		if !mdDead(parseMdSamples(tailFile(logPath, 32<<10)), since, now) {
			continue
		}
		log.Printf("masterdns: auto restart (3 замера подряд без ответов сервера — мёртвая сессия)")
		killProc("masterdns-client") // цикл службы перезапустит клиент через 10 с
		since = now.Add(time.Minute) // дать новому клиенту время на свежие замеры
		time.Sleep(10 * time.Minute)
	}
}

func killProc(name string) {
	if pid := pidOf(name); pid != "" {
		if n, err := strconv.Atoi(pid); err == nil {
			if p, err := os.FindProcess(n); err == nil {
				p.Signal(os.Interrupt)
				time.Sleep(3 * time.Second)
				if pidOf(name) == pid {
					p.Kill()
				}
			}
		}
	}
}
