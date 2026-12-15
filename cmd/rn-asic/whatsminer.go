package main

// Whatsminer (MicroBT): API на 4028 в формате {"cmd": ...}. Чтение без пароля: summary, get_psu
// (входное напряжение vin, ток iin, мощность pin), status (mineroff, power_mode), get_version.
// Управление (power_off/on, режимы Low/Normal/High) — шифрованный API с паролем admin (wmcrypt.go).

import (
	"encoding/json"
	"io"
	"net"
	"strings"
	"time"
)

func wmCmd(ip string, cmd map[string]any) (map[string]any, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "4028"), 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(7 * time.Second))
	b, _ := json.Marshal(cmd)
	if _, err := c.Write(b); err != nil {
		return nil, err
	}
	out, err := io.ReadAll(io.LimitReader(c, 1<<20))
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return cgParse(out)
}

// wmMsg — поле Msg у ответов API v2 (объект).
func wmMsg(m map[string]any) map[string]any {
	o, _ := m["Msg"].(map[string]any)
	return o
}

func wmApplySummary(m *Miner, sum map[string]any) {
	s := cgSection(sum, "SUMMARY", 0)
	if s == nil {
		s = wmMsg(sum) // API 2.2+ (прошивки 2026…): показатели прямо в Msg
	}
	if s == nil {
		return
	}
	m.HashHs = num(s["HS RT"]) * 1e6 // MH/s
	if m.HashHs == 0 {
		m.HashHs = num(s["MHS 5s"]) * 1e6
	}
	m.NominalHs = num(s["Target MHS"]) * 1e6
	m.PowerW = int(num(s["Power"]))
	m.TempMax = int(num(s["Chip Temp Max"]))
	m.Uptime = int(num(s["Elapsed"]))
	m.Fans = nil
	for _, k := range []string{"Fan Speed In", "Fan Speed Out"} {
		if v := num(s[k]); v > 0 {
			m.Fans = append(m.Fans, int(v))
		}
	}
	// разгон после запуска: Upfreq Complete = 0 или Hash Stable = false
	m.Tuning = (s["Upfreq Complete"] != nil && num(s["Upfreq Complete"]) == 0) || s["Hash Stable"] == false || s["Hash Stable"] == "false"
	if pm := str(s["Power Mode"]); pm != "" {
		m.Mode, m.ModeID = wmModeName(pm), strings.ToLower(pm)
	}
}

func wmModeName(pm string) string {
	switch pm {
	case "Low", "low":
		return "Low (пониженный)"
	case "Normal", "normal":
		return "Normal"
	case "High", "high":
		return "High (повышенный)"
	}
	return pm
}

func wmApplyPSU(m *Miner, psu map[string]any) {
	p := wmMsg(psu)
	if p == nil {
		return
	}
	if v := num(p["vin"]); v > 0 {
		m.InputV = v / 100 // 23300 → 233.00 В
	}
	// мощность — с блока питания: в summary «Power» после выключения ещё долго показывает старое значение
	if pin := num(p["pin"]); pin > 0 {
		m.PowerW = int(pin)
	}
}

func wmStatus(m *Miner) error {
	sum, err := wmCmd(m.IP, map[string]any{"cmd": "summary"})
	if err != nil {
		return err
	}
	wmApplySummary(m, sum)
	if psu, err := wmCmd(m.IP, map[string]any{"cmd": "get_psu"}); err == nil {
		wmApplyPSU(m, psu)
	}
	if st, err := wmCmd(m.IP, map[string]any{"cmd": "status"}); err == nil {
		if s := wmMsg(st); s != nil && str(s["mineroff"]) == "true" {
			m.Mode, m.ModeID, m.State = "Выключен", "off", "stopped"
		}
	}
	if pools, err := wmCmd(m.IP, map[string]any{"cmd": "pools"}); err == nil {
		if p := cgActivePool(pools); p != nil {
			m.Pool, m.Worker, m.PoolSt = str(p["URL"]), workerOf(str(p["User"])), cgPoolState(p)
		}
	}
	return nil
}
