package main

// Порт 4028 (API cgminer/bmminer): есть у стока Antminer, Vnish, Whatsminer, Braiins, LuxOS.
// Только чтение: панель им ничего не меняет.

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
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
	if m.HashHs == 0 {
		m.HashHs = num(s["MHS 5s"]) * 1e6
	}
	m.Uptime = int(num(s["Elapsed"]))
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
