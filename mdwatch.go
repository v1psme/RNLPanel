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
		at, err := time.ParseInLocation("2006/01/02 15:04:05", m[1], time.UTC) // пояс неважен: см. mdLogClock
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
		if age := now.Sub(s.At); s.At.After(since) && age < 6*time.Minute && age > -time.Minute { // из «будущего» — сдвиг неверен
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

var mdStampRe = regexp.MustCompile(`(?m)^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) `)

// mdLogClock — сдвиг часов журнала относительно часов панели. Клиент пишет время в своём поясе
// (на роутерах — UTC), панель живёт по местному (МСК): без поправки замеры кажутся старыми на 3 ч
// и сторож не срабатывал (49.1, 14.12). Последняя строка с временем записана примерно в mtime файла.
func mdLogClock(text string, mtime time.Time) time.Duration {
	all := mdStampRe.FindAllStringSubmatch(text, -1)
	if len(all) == 0 {
		return 0
	}
	last, err := time.ParseInLocation("2006/01/02 15:04:05", all[len(all)-1][1], time.UTC)
	if err != nil {
		return 0
	}
	d := mtime.Sub(last)
	off := d.Round(15 * time.Minute) // пояса кратны 15 мин; задержку записи округление съест
	if r := d - off; r > 2*time.Minute || r < -2*time.Minute {
		return mdClockUnknown // mtime менял кто-то другой (обрезка журнала) — сдвигу не верим
	}
	return off
}

// mdClockUnknown — сдвиг часов журнала не определён: замеры не используем.
const mdClockUnknown = time.Duration(1<<62 - 1)

// mdReadSamples — замеры из хвоста журнала во времени панели.
func mdReadSamples(p string) []mdSample {
	st, err := os.Stat(p)
	if err != nil {
		return nil
	}
	text := tailFile(p, 32<<10)
	off := mdLogClock(text, st.ModTime())
	if off == mdClockUnknown {
		return nil
	}
	ss := parseMdSamples(text)
	for i := range ss {
		ss[i].At = ss[i].At.Add(off)
	}
	return ss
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
		if !mdDead(mdReadSamples(logPath), since, now) {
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
