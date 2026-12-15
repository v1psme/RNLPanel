package main

// Поиск ASIC в домашней сети: соседи роутера из ARP-таблицы (+ адреса, добавленные вручную);
// у кого открыт порт 4028 — опознаём прошивку.

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// arpNeighbors — IPv4 соседей из /proc/net/arp (флаг 0x2 — адрес разрешён).
func arpNeighbors(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	return parseARP(f)
}

// arpMACs — ip → MAC (только разрешённые записи).
func arpMACs(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		x := strings.Fields(sc.Text())
		if len(x) >= 4 && x[2] == "0x2" && x[3] != "00:00:00:00:00:00" {
			out[x[0]] = strings.ToLower(x[3])
		}
	}
	return out
}

func parseARP(r io.Reader) []string {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Scan() // заголовок
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[2] != "0x2" || f[3] == "00:00:00:00:00:00" {
			continue
		}
		ip := net.ParseIP(f[0]).To4()
		if ip == nil || !ip.IsPrivate() || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		out = append(out, f[0])
	}
	return out
}

func portOpen(ip, port string, d time.Duration) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, port), d)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// identify — производитель, модель и прошивка ASIC по адресу ("" в FW — не ASIC).
func identify(ip string) (m Miner) {
	m.IP = ip
	// Vnish: /api/v1/info без входа
	if r, err := httpc.Get("http://" + ip + "/api/v1/info"); err == nil {
		var in vnInfo
		if r.StatusCode == 200 {
			json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in)
		}
		r.Body.Close()
		if strings.EqualFold(in.FwName, "vnish") {
			m.FW, m.FWVer, m.Model = "vnish", in.FwVersion, in.Miner
			m.Maker = makerOf(m.Model)
			return
		}
	}
	// Whatsminer: свой формат команд. Старые прошивки — devdetails (Driver bitmicro); новые (API 2.2+,
	// fw 2026…) devdetails отключили (код 132) — узнаём по get_version (api_ver / fw_ver), модель ищем в ответах.
	if v, err := wmCmd(ip, map[string]any{"cmd": "devdetails"}); err == nil {
		if d := cgSection(v, "DEVDETAILS", 0); d != nil && str(d["Driver"]) == "bitmicro" {
			m.FW, m.Maker, m.Model = "stock", "MicroBT", "Whatsminer "+str(d["Model"])
			if gv, err := wmCmd(ip, map[string]any{"cmd": "get_version"}); err == nil {
				if g := wmMsg(gv); g != nil {
					m.FWVer = str(g["fw_ver"])
				}
			}
			return
		}
	}
	if gv, err := wmCmd(ip, map[string]any{"cmd": "get_version"}); err == nil {
		if g := wmMsg(gv); g != nil && str(g["api_ver"]) != "" && str(g["fw_ver"]) != "" {
			m.FW, m.Maker, m.FWVer = "stock", "MicroBT", str(g["fw_ver"])
			m.Model = "Whatsminer"
			if t := wmModelGuess(ip, g); t != "" {
				m.Model = "Whatsminer " + t
			}
			return
		}
	}
	v, err := cgCmd(ip, "version", 3*time.Second)
	if err != nil {
		return
	}
	ver := cgSection(v, "VERSION", 0)
	typ := str(ver["Type"])
	switch {
	case ver == nil:
		return
	case ver["BMMiner"] != nil && strings.Contains(typ, "Antminer"):
		m.FW, m.Model, m.FWVer = "stock", typ, str(ver["CompileTime"])
	case ver["BOSer"] != nil || ver["BOSminer"] != nil || strings.Contains(strings.ToLower(str(ver["Miner"])), "bosminer"):
		m.FW, m.Model, m.FWVer = "other", typ, "Braiins OS"
	case ver["LUXminer"] != nil:
		m.FW, m.Model, m.FWVer = "other", typ, "LuxOS"
	default:
		m.FW, m.Model = "other", typ
		if m.Model == "" { // голый cgminer (iPollo и т.п.): модель — по devdetails
			m.Model = cgDevModel(ip)
		}
		if m.Model == "" {
			m.Model = "ASIC"
		}
	}
	m.Maker = makerOf(m.Model)
	return
}

func makerOf(model string) string {
	l := strings.ToLower(model)
	switch {
	case strings.Contains(l, "antminer"):
		return "Bitmain"
	case strings.Contains(l, "whatsminer"):
		return "MicroBT"
	case strings.Contains(l, "avalon"):
		return "Canaan"
	case strings.Contains(l, "iceriver"):
		return "IceRiver"
	case strings.Contains(l, "ipollo"):
		return "iPollo"
	}
	return ""
}

// scan — проверить кандидатов параллельно (не больше 32 сразу).
func scan(cands []string) []Miner {
	var (
		mu  sync.Mutex
		out []Miner
		wg  sync.WaitGroup
	)
	sem := make(chan struct{}, 32)
	for _, ip := range cands {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if !portOpen(ip, "4028", 1500*time.Millisecond) {
				return
			}
			if m := identify(ip); m.FW != "" {
				mu.Lock()
				out = append(out, m)
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	return out
}

// wmModelGuess — модель Whatsminer на новых прошивках (без devdetails): поле с типом в get_version,
// summary или devs.
func wmModelGuess(ip string, ver map[string]any) string {
	keys := []string{"Model", "model", "miner_type", "minertype", "Miner Type", "type", "Type"}
	pick := func(o map[string]any) string {
		for _, k := range keys {
			if v := strings.TrimSpace(str(o[k])); v != "" && strings.ContainsAny(v, "0123456789") {
				return strings.TrimPrefix(strings.TrimPrefix(v, "Whatsminer "), "WhatsMiner ")
			}
		}
		return ""
	}
	if t := pick(ver); t != "" {
		return t
	}
	for _, c := range []struct{ cmd, sec string }{{"summary", "SUMMARY"}, {"devs", "DEVS"}} {
		if v, err := wmCmd(ip, map[string]any{"cmd": c.cmd}); err == nil {
			if s := cgSection(v, c.sec, 0); s != nil {
				if t := pick(s); t != "" {
					return t
				}
			}
		}
	}
	return ""
}

// cgDevModel — модель у прошивок на голом cgminer: devdetails Driver/Name (iPollo: Driver «iPollo», Name «VX»).
func cgDevModel(ip string) string {
	v, err := cgCmd(ip, "devdetails", 3*time.Second)
	if err != nil {
		return ""
	}
	d := cgSection(v, "DEVDETAILS", 0)
	if d == nil {
		return ""
	}
	drv, name := strings.TrimSpace(str(d["Driver"])), strings.TrimSpace(str(d["Name"]))
	switch {
	case strings.EqualFold(drv, "ipollo"):
		return strings.TrimSpace("iPollo " + name)
	case drv != "" && name != "":
		return drv + " " + name
	}
	return ""
}
