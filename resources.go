// Ресурсы: сколько памяти и процессора занимают панель и её компоненты, и что осталось у роутера.
//
// Процессор — по /proc/<pid>/stat (utime+stime) между замерами раз в 5 с; 100% = одно ядро целиком.
// Память — VmRSS (что процесс реально держит в ОЗУ); у самой панели дополнительно — данные Go-рантайма.
package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type procSpec struct{ Key, Title, Comm string }

var resProcs = []procSpec{
	{"panel", "Панель (masterdns-ui)", "masterdns-ui"},
	{"masterdns", "MasterDNS", "masterdns-clien"},
	{"mihomo", "Mihomo", "rn-mihomo"},
	{"singbox", "SingBox", "rn-singbox"},
	{"xray", "XKeen (xray)", "xray"},
	{"qwdtt", "qwdtt", "rn-qwdtt"},
	{"freeturn", "FreeTurn", "rn-freeturn"},
	{"asic", "Модуль ASIC", "rn-asic"},
}

type procSample struct {
	pid   string
	ticks uint64
	at    time.Time
	cpu   float64 // % одного ядра за последний интервал
	avg   float64 // сглаженное (за ~минуту)
}

var (
	resMu      sync.Mutex
	resSamples = map[string]*procSample{}
	resStarted = time.Now()
)

const clkTck = 100 // USER_HZ на Linux/Keenetic

// procTicks — utime+stime процесса в тиках.
func procTicks(pid string) (uint64, bool) {
	b, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return 0, false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')') // имя процесса может содержать пробелы
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 13 {
		return 0, false
	}
	u, _ := strconv.ParseUint(f[11], 10, 64)
	st, _ := strconv.ParseUint(f[12], 10, 64)
	return u + st, true
}

func resSample() {
	now := time.Now()
	resMu.Lock()
	defer resMu.Unlock()
	for _, p := range resProcs {
		pid := pidOf(p.Comm)
		if p.Key == "panel" {
			pid = strconv.Itoa(os.Getpid())
		}
		if pid == "" {
			delete(resSamples, p.Key)
			continue
		}
		t, ok := procTicks(pid)
		if !ok {
			continue
		}
		prev := resSamples[p.Key]
		s := &procSample{pid: pid, ticks: t, at: now}
		if prev != nil && prev.pid == pid {
			if dt := now.Sub(prev.at).Seconds(); dt > 0 && t >= prev.ticks {
				s.cpu = float64(t-prev.ticks) / clkTck / dt * 100
			}
			s.avg = prev.avg*0.85 + s.cpu*0.15
		} else {
			s.avg = -1 // ещё нет данных
		}
		resSamples[p.Key] = s
	}
}

func resLoop() {
	for {
		resSample()
		time.Sleep(5 * time.Second)
	}
}

func meminfo() map[string]int {
	b, _ := os.ReadFile("/proc/meminfo")
	m := map[string]int{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			n, _ := strconv.Atoi(f[1])
			m[strings.TrimSuffix(f[0], ":")] = n // кБ
		}
	}
	return m
}

func dirSize(dir string) int64 {
	ents, _ := os.ReadDir(dir)
	var n int64
	for _, e := range ents {
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() {
			n += i.Size()
		}
	}
	return n
}

func fileSize(p string) int64 {
	if st, err := os.Stat(p); err == nil {
		return st.Size()
	}
	return 0
}

// resourcesStatus — для блока «Ресурсы» в настройках.
func resourcesStatus() resp {
	resMu.Lock()
	samples := map[string]procSample{}
	for k, v := range resSamples {
		samples[k] = *v
	}
	resMu.Unlock()
	ncpu := runtime.NumCPU()
	var procs []resp
	for _, p := range resProcs {
		s, ok := samples[p.Key]
		if !ok {
			continue
		}
		r := resp{"key": p.Key, "title": p.Title, "pid": s.pid, "rssMB": rssMB(s.pid), "cpu": round1(s.cpu)}
		if s.avg >= 0 {
			r["cpuAvg"] = round1(s.avg)
		}
		procs = append(procs, r)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	mi := meminfo()
	st := resp{
		"procs": procs, "ncpu": ncpu, "uptimeSec": int64(time.Since(resStarted).Seconds()),
		"go": resp{"heapMB": round1(float64(ms.HeapAlloc) / (1 << 20)), "sysMB": round1(float64(ms.Sys) / (1 << 20)),
			"goroutines": runtime.NumGoroutine(), "gc": ms.NumGC},
		"memTotalMB": mi["MemTotal"] / 1024, "memAvailMB": mi["MemAvailable"] / 1024,
		"binMB":  round1(float64(fileSize(exePath())) / (1 << 20)),
		"logsKB": dirSize("/opt/var/log") >> 10,
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(b)); len(f) >= 3 {
			st["load"] = f[0] + " " + f[1] + " " + f[2]
		}
	}
	var fs syscall.Statfs_t
	if syscall.Statfs("/opt", &fs) == nil {
		st["optFreeMB"] = int64(fs.Bavail) * int64(fs.Bsize) >> 20
		st["optTotalMB"] = int64(fs.Blocks) * int64(fs.Bsize) >> 20
	}
	return st
}

func exePath() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return os.Args[0]
}
