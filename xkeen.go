// XKeen: состояние (только чтение) и замер скорости по кнопке.
//
// Панель ничего не меняет в xkeen: не запускает `xkeen` (ни -start/-restart, ни -status), не трогает
// iptables, ProxyN-соединение xkeenSock5 (его ведёт proxy-watchdog), 04_outbounds.json, cdn_edges.txt
// и resolv.conf (их ведёт xkeen-watchdog). xkeen.json не читается: в нём rci_token.
// Ядро на парке — только xray. Замер идёт через локальный SOCKS-вход (тег "socks", 127.0.0.1:1087,
// на 48.1 — 1080), затем напрямую, по очереди. Трафик ограничен (многие роутеры на LTE с квотой):
// загрузка до 5 МБ или 10 с, отдача 1 МБ; только по кнопке.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	xkeenBin  = "/opt/sbin/xkeen"
	xkeenInfo = "/opt/sbin/.xkeen/01_info"
	xrayBin   = "/opt/sbin/xray"
	xrayConfs = "/opt/etc/xray/configs"

	xkeenIpsetDir = "/opt/etc/xkeen/ipset" // папка GeoIPSET (её отсутствие — повод для XKeen его поставить)
)

// ---------- состояние ----------

var (
	coreVerMu sync.Mutex
	coreVer   = map[string]struct {
		mt time.Time
		v  string
	}{}
)

var coreVerRe = regexp.MustCompile(`v?\d+\.\d+\.\d+[0-9A-Za-z.-]*`)

// coreVersion — версия ядра по выводу `xray version` / `mihomo -v`, кэш по времени изменения файла.
func coreVersion(bin string, args ...string) string {
	st, err := os.Stat(bin)
	if err != nil {
		return ""
	}
	coreVerMu.Lock()
	defer coreVerMu.Unlock()
	if c, ok := coreVer[bin]; ok && c.mt.Equal(st.ModTime()) {
		return c.v
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	first := strings.SplitN(string(out), "\n", 2)[0]
	v := coreVerRe.FindString(first)
	coreVer[bin] = struct {
		mt time.Time
		v  string
	}{st.ModTime(), v}
	return v
}

// xkeenVersion — версия скрипта xkeen из его текста (сам скрипт не запускаем).
var xkeenVerRe = regexp.MustCompile(`(?m)^\s*xkeen_current_version="?([0-9][0-9A-Za-z.\-]*)`)

func xkeenVersion() string {
	files, _ := filepath.Glob(xkeenInfo + "/*.sh")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if m := xkeenVerRe.FindSubmatch(b); m != nil {
			return string(m[1])
		}
	}
	return ""
}

// xrayJSON — склеенные объекты из configs/*.json (только нужные поля).
type xrayInbound struct {
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Listen   string `json:"listen"`
	Port     any    `json:"port"`
}
type xrayOutbound struct {
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Settings struct {
		Address string `json:"address"` // плоский формат VLESS (Xray 26.12+: vnext убран)
		Vnext   []struct {
			Address string `json:"address"`
			Port    any    `json:"port"`
		} `json:"vnext"`
	} `json:"settings"`
	Stream struct {
		Network string `json:"network"`
		TLS     struct {
			ServerName string `json:"serverName"`
		} `json:"tlsSettings"`
		Reality struct {
			ServerName string `json:"serverName"`
		} `json:"realitySettings"`
		XHTTP struct {
			Host string `json:"host"`
		} `json:"xhttpSettings"`
	} `json:"streamSettings"`
}

// XOutbound — активный исходящий (outbounds[0] из 04_outbounds.json); id/ключи не берём.
type XOutbound struct {
	Tag     string `json:"tag"`
	Proto   string `json:"protocol,omitempty"`
	Address string `json:"address,omitempty"`
	Network string `json:"network,omitempty"`
	SNI     string `json:"sni,omitempty"`
	Host    string `json:"host,omitempty"`
}

func readXray() (ins []xrayInbound, outs []xrayOutbound) {
	files, _ := filepath.Glob(xrayConfs + "/0*.json")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var c struct {
			Inbounds  []xrayInbound  `json:"inbounds"`
			Outbounds []xrayOutbound `json:"outbounds"`
		}
		if json.Unmarshal(b, &c) == nil {
			ins = append(ins, c.Inbounds...)
			outs = append(outs, c.Outbounds...)
		}
	}
	return
}

// xraySocks — локальный SOCKS-вход xray ("" — нет).
func xraySocks(ins []xrayInbound) string {
	for _, in := range ins {
		if in.Protocol != "socks" || (in.Tag != "socks" && in.Listen != "127.0.0.1") || (in.Listen != "" && in.Listen != "127.0.0.1" && in.Listen != "localhost") {
			continue
		}
		switch p := in.Port.(type) {
		case float64:
			return "127.0.0.1:" + strconv.Itoa(int(p))
		case string:
			if _, err := strconv.Atoi(p); err == nil {
				return "127.0.0.1:" + p
			}
		}
	}
	return ""
}

// lastLines — последние n непустых строк файла журнала (читаем только хвост).
func lastLines(path string, n int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 32<<10 {
		f.Seek(-32<<10, io.SeekEnd)
	}
	b, _ := io.ReadAll(f)
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(unescapeHexBytes(l)); l != "" {
			if r := []rune(l); len(r) > 300 {
				l = string(r[:300]) + "…"
			}
			out = append(out, l)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

type XKeenStatus struct {
	Installed   bool       `json:"installed"`
	Version     string     `json:"version,omitempty"`
	Core        string     `json:"core,omitempty"`
	CoreVersion string     `json:"coreVersion,omitempty"`
	Running     bool       `json:"running"`
	Outbound    *XOutbound `json:"outbound,omitempty"`
	Socks       string     `json:"socks,omitempty"`
	// доступные версии (только показ): последняя и одобренная для парка
	Latest       string   `json:"latest,omitempty"`
	Pinned       string   `json:"pinned,omitempty"`
	CoreLatest   string   `json:"coreLatest,omitempty"`
	CorePinned   string   `json:"corePinned,omitempty"`
	CoreVersions []string `json:"coreVersions,omitempty"` // версии ядра в зеркале, новые первыми
}

func xkeenStatus() XKeenStatus {
	var s XKeenStatus
	if _, err := os.Stat(xkeenBin); err != nil {
		return s
	}
	s.Installed, s.Version = true, xkeenVersion()
	cu := cachedClientUpdates()
	s.Latest, s.Pinned, s.CoreLatest, s.CorePinned = cu.XKeen, cu.XKeenPinned, cu.Xray, cu.XrayPinned
	s.CoreVersions = cu.XrayVersions
	if _, err := os.Stat(xrayBin); err != nil {
		return s
	}
	s.Core, s.Running = "xray", pidOf("xray") != ""
	s.CoreVersion = coreVersion(xrayBin, "version")
	ins, outs := readXray()
	s.Socks = xraySocks(ins)
	for _, o := range outs {
		if o.Protocol == "freedom" || o.Protocol == "blackhole" || o.Protocol == "dns" {
			continue
		}
		x := &XOutbound{Tag: o.Tag, Proto: o.Protocol, Network: o.Stream.Network, Host: o.Stream.XHTTP.Host}
		x.Address = o.Settings.Address
		if len(o.Settings.Vnext) > 0 {
			x.Address = o.Settings.Vnext[0].Address
		}
		x.SNI = o.Stream.TLS.ServerName
		if x.SNI == "" {
			x.SNI = o.Stream.Reality.ServerName
		}
		s.Outbound = x
		break // активный — первый (outbounds[0]); direct/block пропускаем на случай другого порядка
	}
	return s
}

// ---------- замер скорости ----------

const (
	speedMaxBytes = 5 << 20
	speedMaxTime  = 10 * time.Second
	speedUpBytes  = 1 << 20
)

type SpeedResult struct {
	Via       string  `json:"via"`
	OK        bool    `json:"ok"`
	Error     string  `json:"error,omitempty"`
	LatencyMs int64   `json:"latencyMs,omitempty"`
	DownMbit  float64 `json:"downMbit,omitempty"`
	DownMB    float64 `json:"downMB,omitempty"`
	UpMbit    float64 `json:"upMbit,omitempty"`
	ExitIP    string  `json:"exitIp,omitempty"`
}

func speedClient(socks string) *http.Client {
	tr := transport4.Clone()
	if socks != "" {
		px, _ := url.Parse("socks5h://" + socks) // имена разрешает xray
		tr.Proxy = http.ProxyURL(px)
		// до SOCKS-входа — по IPv4 (127.0.0.1); собственный IPv6 роутера может уйти в Proxy-соединение и зависнуть
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

func speedOnce(via, socks string) SpeedResult {
	r := SpeedResult{Via: via}
	c := speedClient(socks)
	// задержка и адрес выхода (через xkeen ожидается WARP 104.28.x.x)
	t0 := time.Now()
	resp, err := c.Get("https://icanhazip.com")
	if err != nil {
		r.Error = shortErr(err)
		return r
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 100))
	resp.Body.Close()
	r.LatencyMs = time.Since(t0).Milliseconds()
	r.ExitIP = strings.TrimSpace(string(b))
	// загрузка: до 10 с или 25 МБ, что раньше
	ctx, cancel := context.WithTimeout(context.Background(), speedMaxTime)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://speed.cloudflare.com/__down?bytes="+strconv.Itoa(speedMaxBytes), nil)
	t1 := time.Now()
	var n int64
	if resp, err := c.Do(req); err == nil {
		n, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, speedMaxBytes))
		resp.Body.Close()
	} else if !errors.Is(err, context.DeadlineExceeded) {
		r.Error = shortErr(err)
		return r
	}
	if d := time.Since(t1).Seconds(); n > 0 && d > 0 {
		r.DownMbit = round1(float64(n) * 8 / d / 1e6)
		r.DownMB = round1(float64(n) / (1 << 20))
	}
	// отдача: 2 МБ
	ctx2, cancel2 := context.WithTimeout(context.Background(), speedMaxTime)
	defer cancel2()
	req2, _ := http.NewRequestWithContext(ctx2, "POST", "https://speed.cloudflare.com/__up", bytes.NewReader(make([]byte, speedUpBytes)))
	req2.Header.Set("Content-Type", "application/octet-stream")
	t2 := time.Now()
	if resp, err := c.Do(req2); err == nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if d := time.Since(t2).Seconds(); d > 0 {
			r.UpMbit = round1(float64(speedUpBytes) * 8 / d / 1e6)
		}
	}
	r.OK = n > 0
	if !r.OK && r.Error == "" {
		r.Error = "нет данных"
	}
	return r
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && len(s) > 120 {
		s = s[i+2:]
	}
	return s
}

var speedMu sync.Mutex

// xkeenSpeed — замер через xkeen и напрямую, по очереди (чтобы не делить канал).
func xkeenSpeed() (resp, error) {
	if !speedMu.TryLock() {
		return nil, errors.New("замер уже идёт")
	}
	defer speedMu.Unlock()
	s := xkeenStatus()
	if !s.Installed {
		return nil, errors.New("xkeen не установлен")
	}
	if !s.Running {
		return nil, errors.New("ядро xkeen (" + s.Core + ") не запущено")
	}
	if s.Socks == "" {
		return nil, errors.New("у xray нет локального SOCKS-входа (тег socks) — замер через xkeen с роутера невозможен")
	}
	x := speedOnce("xkeen", s.Socks)
	d := speedOnce("напрямую", "")
	msg := fmt.Sprintf("XKeen: %s. Напрямую: %s.", speedText(x), speedText(d))
	return resp{"ok": x.OK, "message": msg, "xkeen": x, "direct": d}, nil
}

func speedText(r SpeedResult) string {
	if !r.OK {
		return "ошибка — " + r.Error
	}
	t := fmt.Sprintf("%.1f Мбит/с загрузка (%.1f МБ), задержка %d мс", r.DownMbit, r.DownMB, r.LatencyMs)
	if r.UpMbit > 0 {
		t += fmt.Sprintf(", отдача %.1f Мбит/с", r.UpMbit)
	}
	if r.ExitIP != "" {
		t += ", выход " + r.ExitIP
	}
	return t
}

var hexEscRe = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2})+`)

// unescapeHexBytes — «\xd0\xa1…» (так ndmc печатает не-ASCII описания соединений, а сторожа пишут их
// в журнал как есть) обратно в текст; не-UTF-8 последовательности остаются как были.
func unescapeHexBytes(l string) string {
	if !strings.Contains(l, `\x`) {
		return l
	}
	return hexEscRe.ReplaceAllStringFunc(l, func(m string) string {
		b := make([]byte, 0, len(m)/4)
		for i := 0; i+3 < len(m)+1 && i+4 <= len(m); i += 4 {
			v, err := strconv.ParseUint(m[i+2:i+4], 16, 8)
			if err != nil {
				return m
			}
			b = append(b, byte(v))
		}
		if !utf8.Valid(b) {
			return m
		}
		return string(b)
	})
}
