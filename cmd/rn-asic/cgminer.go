package main

// Порт 4028 (API cgminer/bmminer): есть у стока Antminer, Vnish, Whatsminer, Braiins, LuxOS.
// Только чтение: панель им ничего не меняет.

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func cgCmd(ip, cmd string, timeout time.Duration) (map[string]any, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "4028"), timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout + 3*time.Second))
	if _, err := c.Write([]byte(`{"command":"` + cmd + `"}`)); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(c, 1<<20))
	if err != nil && len(b) == 0 {
		return nil, err
	}
	return cgParse(b)
}

// cgParse: ответ заканчивается \0; у старых bmminer бывает «}{» между секциями и мусорные запятые.
func cgParse(b []byte) (map[string]any, error) {
	b = bytes.TrimRight(b, "\x00 \r\n")
	b = bytes.ReplaceAll(b, []byte("}{"), []byte("},{"))
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// cgSection — первый объект секции (VERSION, SUMMARY, ...). idx — номер объекта в массиве.
func cgSection(m map[string]any, name string, idx int) map[string]any {
	a, _ := m[name].([]any)
	if idx < len(a) {
		o, _ := a[idx].(map[string]any)
		return o
	}
	return nil
}

func num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	case json.Number:
		f, _ := x.Float64()
		return f
	}
	return 0
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// cgStatus — общие показатели по 4028 (для «Другой» прошивки и запасной путь для стока без пароля).
func cgStatus(ip string, m *Miner) error {
	st, err := cgCmd(ip, "stats", 4*time.Second)
	if err != nil {
		return err
	}
	var s map[string]any
	for i := 0; i < 3; i++ {
		if o := cgSection(st, "STATS", i); o != nil && (o["GHS 5s"] != nil || o["fan_num"] != nil) {
			s = o
			break
		}
	}
	if s == nil {
		if sum, err := cgCmd(ip, "summary", 4*time.Second); err == nil {
			s = cgSection(sum, "SUMMARY", 0)
		}
	}
	if s == nil {
		return nil
	}
	m.HashHs = num(s["GHS 5s"]) * 1e9
	for _, k := range []string{"MHS 5s", "MHS 1m", "MHS 5m", "MHS av"} { // iPollo: «930.3043M» — строка с единицей
		if m.HashHs == 0 {
			m.HashHs = cgHs(s[k], 1e6)
		}
	}
	m.Uptime = int(num(s["Elapsed"]))
	if pools, err := cgCmd(ip, "pools", 4*time.Second); err == nil {
		if p := cgActivePool(pools); p != nil {
			m.Pool, m.Worker, m.PoolSt = str(p["URL"]), workerOf(str(p["User"])), cgPoolState(p)
		}
	}
	var fans []int
	for i := 1; i <= 8; i++ {
		if v := num(s["fan"+strconv.Itoa(i)]); v > 0 {
			fans = append(fans, int(v))
		}
	}
	m.Fans = fans
	t := 0.0
	for k, v := range s {
		if strings.HasPrefix(k, "temp_chip") || strings.HasPrefix(k, "temp2_") {
			for _, p := range strings.Split(str(v), "-") {
				if f, _ := strconv.ParseFloat(p, 64); f > t && f < 150 {
					t = f
				}
			}
			if f := num(v); f > t && f < 150 {
				t = f
			}
		}
	}
	m.TempMax = int(t)
	return nil
}

// cgHs — хешрейт из поля cgminer: число в единицах unit или строка с приставкой («930.3M», «1.2G»).
func cgHs(v any, unit float64) float64 {
	sv, ok := v.(string)
	if !ok {
		return num(v) * unit
	}
	sv = strings.TrimSpace(sv)
	k := map[byte]float64{'K': 1e3, 'k': 1e3, 'M': 1e6, 'G': 1e9, 'T': 1e12, 'P': 1e15}
	if n := len(sv); n > 0 {
		if mul, ok := k[sv[n-1]]; ok {
			f, err := strconv.ParseFloat(sv[:n-1], 64)
			if err != nil {
				return 0
			}
			return f * mul
		}
	}
	f, _ := strconv.ParseFloat(sv, 64)
	return f * unit
}

// cgActivePool — пул, с которым ASIC сейчас работает (Stratum Active), иначе первый живой, иначе первый.
func cgActivePool(v map[string]any) map[string]any {
	var first, alive map[string]any
	for i := 0; i < 8; i++ {
		p := cgSection(v, "POOLS", i)
		if p == nil {
			break
		}
		if first == nil {
			first = p
		}
		if b, _ := p["Stratum Active"].(bool); b {
			return p
		}
		if alive == nil && strings.EqualFold(str(p["Status"]), "alive") {
			alive = p
		}
	}
	if alive != nil {
		return alive
	}
	return first
}

var workerBad = regexp.MustCompile(`[^A-Za-z0-9_.\-]+`)

// workerOf — имя воркера из логина пула «аккаунт.воркер» (без точки — пусто: аккаунт не показываем).
func workerOf(user string) string {
	i := strings.Index(user, ".")
	if i < 0 {
		return ""
	}
	w := workerBad.ReplaceAllString(strings.TrimSpace(user[i+1:]), "")
	if len(w) > 32 {
		w = w[:32]
	}
	return w
}

// cgPoolState — active (пул живой / в работе) | offline.
func cgPoolState(p map[string]any) string {
	if b, _ := p["Stratum Active"].(bool); b || strings.EqualFold(str(p["Status"]), "alive") {
		return "active"
	}
	return "offline"
}
