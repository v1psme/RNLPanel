package main

// Профиль DNS Keenetic (DoT/DoH) с сайта RedNetLine.
//
// GET {сайт}/api/public/dns/profile — без авторизации, ответ:
//
//	{"version":1,"rev":"…",
//	 "dot":[{"address":"1.2.3.4","port":853,"sni":"dns.example.com"}],
//	 "doh":[{"url":"https://dns.example.com/dns-query","format":"dnsm"},
//	        {"url":"https://reserve.example.com/dns-query","fallback":true}]}
//
// «fallback» — резерв: Keenetic не знает приоритетов и спрашивает все серверы сразу, поэтому
// резервные панель держит выключенными и добавляет, только когда основные не отвечают
// (3 проверки подряд раз в минуту), а убирает после 3 удачных.
//
// С ETag (304 — без изменений). Серверы прописываются в dns-proxy Keenetic
// (tls upstream / https upstream). Панель помнит, какие записи поставила она:
// убирает только свои, когда их нет на сайте, и не трогает добавленные вручную —
// если не включено «Удалять лишние DNS-записи»: тогда убирается всё, чего нет в профиле.
// Включить можно, только если в Keenetic установлены компоненты dns-tls и dns-https.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	dpSitePath = "/api/public/dns/profile"
	dpSyncTTL  = 6 * time.Hour
	dpMax      = 10
)

var dpStatePath = dir + "/dns-profile.json" // var: тесты подменяют

type dpDoT struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	SNI      string `json:"sni"`
	Fallback bool   `json:"fallback,omitempty"`
}

type dpDoH struct {
	URL      string `json:"url"`
	Format   string `json:"format"`
	Fallback bool   `json:"fallback,omitempty"`
}

type dnsProfile struct {
	Version int     `json:"version"`
	Rev     string  `json:"rev"`
	DoT     []dpDoT `json:"dot"`
	DoH     []dpDoH `json:"doh"`
}

// dpState — что поставила панель (чтобы убирать только своё).
type dpState struct {
	ETag string  `json:"etag"`
	Rev  string  `json:"rev"`
	DoT  []dpDoT `json:"dot"`
	DoH  []dpDoH `json:"doh"`
	// NoISP — подключения, на которых DNS провайдера отключила панель (вернёт при выключении галочки)
	NoISP []string `json:"noIsp,omitempty"`
	// FallbackOn — основные серверы не отвечают, резервные добавлены
	FallbackOn bool `json:"fallbackOn,omitempty"`
	// ISPBack — серверы профиля не отвечают, DNS провайдера на NoISP временно возвращён
	ISPBack bool `json:"ispBack,omitempty"`
}

var (
	dpRevRe  = regexp.MustCompile(`^[A-Za-z0-9._:+-]{0,64}$`)
	dpIPRe   = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
	dpHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,63}$`)
	dpWake   = make(chan struct{}, 1)
	dpMu     sync.Mutex // одно применение за раз
	dpRun    struct {
		sync.Mutex
		At       time.Time
		Err, Msg string
		DoT, DoH int
	}
)

func (d dpDoT) key() string { return fmt.Sprintf("%s:%d", d.Address, d.Port) }

// validate — нормализует и проверяет профиль с сайта.
func (p *dnsProfile) validate() error {
	if p.Version != 1 {
		return errors.New("сайт прислал профиль неизвестного формата — обновите панель")
	}
	if !dpRevRe.MatchString(p.Rev) {
		return errors.New("неверная версия профиля (rev)")
	}
	if len(p.DoT)+len(p.DoH) == 0 {
		return errors.New("в профиле нет серверов")
	}
	if len(p.DoT) > dpMax || len(p.DoH) > dpMax {
		return fmt.Errorf("в профиле больше %d серверов одного типа", dpMax)
	}
	primary := 0
	for _, d := range p.DoT {
		if !d.Fallback {
			primary++
		}
	}
	for _, d := range p.DoH {
		if !d.Fallback {
			primary++
		}
	}
	if primary == 0 {
		return errors.New("в профиле только резервные серверы")
	}
	seen := map[string]bool{}
	for i := range p.DoT {
		d := &p.DoT[i]
		if d.Port == 0 {
			d.Port = 853
		}
		// SNI обязателен: без него сертификат сервера не проверить
		if !dpIPRe.MatchString(d.Address) || d.Port < 1 || d.Port > 65535 || !dpHostRe.MatchString(d.SNI) {
			return fmt.Errorf("неверный сервер DoT: %s", shorten(d.Address+" "+d.SNI, 60))
		}
		if seen[d.key()] {
			return fmt.Errorf("сервер DoT %s повторяется", d.key())
		}
		seen[d.key()] = true
	}
	for i := range p.DoH {
		d := &p.DoH[i]
		if d.Format == "" {
			d.Format = "dnsm"
		}
		u, err := url.Parse(d.URL)
		if err != nil || u.Scheme != "https" || !dpHostRe.MatchString(u.Hostname()) || u.User != nil ||
			strings.ContainsAny(d.URL, " \t\"'\\;\r\n") || len(d.URL) > 200 || (d.Format != "dnsm" && d.Format != "json") {
			return fmt.Errorf("неверный сервер DoH: %s", shorten(d.URL, 60))
		}
		if seen[d.URL] {
			return fmt.Errorf("сервер DoH %s повторяется", d.URL)
		}
		seen[d.URL] = true
	}
	return nil
}

// dnsMissingComponents — каких компонентов Keenetic не хватает ("" — всё есть).
func dnsMissingComponents() string {
	out, err := ndm("show version")
	if err != nil {
		return "компоненты DNS-over-TLS и DNS-over-HTTPS (не удалось проверить: " + shortErr(err) + ")"
	}
	// список компонентов переносится по строкам: «dns-\n    filter,dns-https,…»
	i := strings.Index(out, "components:")
	if i < 0 {
		return "компоненты DNS-over-TLS и DNS-over-HTTPS"
	}
	rest := out[i+len("components:"):]
	if j := regexp.MustCompile(`\n\s*[a-z_]+:`).FindStringIndex(rest); j != nil {
		rest = rest[:j[0]]
	}
	have := map[string]bool{}
	for _, c := range strings.Split(strings.Join(strings.Fields(rest), ""), ",") {
		have[c] = true
	}
	var miss []string
	if !have["dns-tls"] {
		miss = append(miss, "«DNS-over-TLS»")
	}
	if !have["dns-https"] {
		miss = append(miss, "«DNS-over-HTTPS»")
	}
	if len(miss) == 0 {
		return ""
	}
	if len(miss) == 1 {
		return "компонент " + miss[0]
	}
	return "компоненты " + strings.Join(miss, " и ")
}

func loadDPState() dpState {
	var st dpState
	if b, err := os.ReadFile(dpStatePath); err == nil {
		json.Unmarshal(b, &st)
	}
	return st
}

// dpProfilePresent — все серверы профиля есть в dns-proxy Keenetic.
func dpProfilePresent(st dpState) (bool, error) {
	dot, doh, err := keeneticDNS()
	if err != nil {
		return false, err
	}
	if len(st.DoT)+len(st.DoH) == 0 {
		return false, nil
	}
	for _, d := range st.DoT {
		if !d.Fallback && !dot[d.key()] {
			return false, nil
		}
	}
	for _, d := range st.DoH {
		if !d.Fallback && !doh[d.URL] {
			return false, nil
		}
	}
	return true, nil
}

// keeneticDNS — серверы DoT (адрес:порт) и DoH (URL), которые сейчас есть в dns-proxy.
var dpUpRe = regexp.MustCompile(`(?m)^\s+(tls|https) upstream (\S+)(?: (\d+))?`)

func keeneticDNS() (map[string]bool, map[string]bool, error) {
	rc, err := ndm("show running-config")
	if err != nil {
		return nil, nil, err
	}
	dot, doh := map[string]bool{}, map[string]bool{}
	in := false
	for _, l := range strings.Split(rc, "\n") {
		if strings.TrimRight(l, " \r") == "dns-proxy" {
			in = true
			continue
		}
		if in && l != "" && l[0] != ' ' {
			in = false
		}
		if !in {
			continue
		}
		if m := dpUpRe.FindStringSubmatch(l); m != nil {
			if m[1] == "tls" {
				port := m[3]
				if port == "" {
					port = "853"
				}
				dot[m[2]+":"+port] = true
			} else {
				doh[m[2]] = true
			}
		}
	}
	return dot, doh, nil
}

// applyDNSProfile — привести dns-proxy к профилю: добавить недостающие, убрать свои старые
// (prune — убрать все, которых нет в профиле). fb — резервные серверы нужны (основные не отвечают);
// иначе резервных в Keenetic быть не должно.
func applyDNSProfile(p dnsProfile, prev dpState, prune, fb bool) (added, removed int, err error) {
	dot, doh, err := keeneticDNS()
	if err != nil {
		return 0, 0, err
	}
	want := map[string]bool{}
	var rmDoT, rmDoH []string
	for _, d := range p.DoT {
		if d.Fallback && !fb {
			rmDoT = append(rmDoT, d.key())
			continue
		}
		want["t"+d.key()] = true
		if !dot[d.key()] {
			cmd := fmt.Sprintf("dns-proxy tls upstream %s %d", d.Address, d.Port)
			if d.SNI != "" {
				cmd += " sni " + d.SNI
			}
			if _, err := ndm(cmd); err != nil {
				return added, removed, fmt.Errorf("Keenetic не принял DoT %s: %s", d.key(), shortErr(err))
			}
			added++
		}
	}
	for _, d := range p.DoH {
		if d.Fallback && !fb {
			rmDoH = append(rmDoH, d.URL)
			continue
		}
		want["h"+d.URL] = true
		if !doh[d.URL] {
			if _, err := ndm("dns-proxy https upstream " + d.URL + " " + d.Format); err != nil {
				return added, removed, fmt.Errorf("Keenetic не принял DoH %s: %s", d.URL, shortErr(err))
			}
			added++
		}
	}
	if prune {
		for k := range dot {
			rmDoT = append(rmDoT, k)
		}
		for u := range doh {
			rmDoH = append(rmDoH, u)
		}
	} else {
		for _, d := range prev.DoT {
			rmDoT = append(rmDoT, d.key())
		}
		for _, d := range prev.DoH {
			rmDoH = append(rmDoH, d.URL)
		}
	}
	sort.Strings(rmDoT)
	sort.Strings(rmDoH)
	done := map[string]bool{}
	for _, k := range rmDoT {
		if !want["t"+k] && dot[k] && !done["t"+k] {
			done["t"+k] = true
			ip, port, _ := strings.Cut(k, ":")
			if _, err := ndm("dns-proxy no tls upstream " + ip + " " + port); err == nil {
				removed++
			}
		}
	}
	for _, u := range rmDoH {
		if !want["h"+u] && doh[u] && !done["h"+u] {
			done["h"+u] = true
			if _, err := ndm("dns-proxy no https upstream " + u); err == nil {
				removed++
			}
		}
	}
	if added+removed > 0 {
		ndm("system configuration save")
	}
	return added, removed, nil
}

// syncDNSProfile — скачать профиль и применить. force — без ETag и с проверкой Keenetic.
func syncDNSProfile(force bool) (string, error) {
	dpMu.Lock()
	defer dpMu.Unlock()
	prev := loadDPState()
	etag := prev.ETag
	if force {
		etag = ""
	}
	res, err := func() (string, error) {
		if miss := dnsMissingComponents(); miss != "" {
			return "", errors.New("в Keenetic не установлены " + strings.TrimPrefix(strings.TrimPrefix(miss, "компоненты "), "компонент "))
		}
		code, b, h, err := siteCall("GET", dpSitePath, "", etag, nil)
		if err != nil {
			var se *siteErr
			if errors.As(err, &se) && se.Status == 404 {
				return "", errors.New("на сайте пока нет профиля DNS")
			}
			return "", err
		}
		if code == 304 {
			m := "Профиль DNS на сайте не изменился."
			if getSettings().DNSNoISP && len(prev.DoT)+len(prev.DoH) > 0 && !prev.ISPBack {
				if ok, err := dpProfilePresent(prev); err != nil || !ok {
					return "", errors.New("серверов профиля RedNetLine нет в DNS Keenetic — DNS провайдера не отключаю")
				}
				if live, why := dpPrimaryOK(prev); !live {
					return "", errors.New("серверы профиля RedNetLine не отвечают (" + why + ") — DNS провайдера не отключаю")
				}
				n, err := applyNoISP(&prev)
				if err != nil {
					return "", err
				}
				if n > 0 {
					b, _ := json.Marshal(prev)
					writeSecret(dpStatePath, b)
					m = fmt.Sprintf("DNS провайдера отключён на %d подключ.", n)
				}
			}
			return m, nil
		}
		var p dnsProfile
		if json.Unmarshal(b, &p) != nil {
			return "", errors.New("сайт прислал профиль неизвестного формата — обновите панель")
		}
		if err := p.validate(); err != nil {
			return "", fmt.Errorf("профиль с сайта не подошёл: %v", err)
		}
		if !getSettings().DNSProfileAuto {
			return "", errors.New("автообновление профиля DNS выключено")
		}
		// удалять чужие записи и отключать DNS провайдера — только если основные серверы профиля
		// действительно отвечают; не отвечают — сразу резерв
		live, why := dpPrimaryOK(dpState{DoT: p.DoT, DoH: p.DoH})
		fb := prev.FallbackOn || (!live && dpHasFallback(dpState{DoT: p.DoT, DoH: p.DoH}))
		added, removed, err := applyDNSProfile(p, prev, getSettings().DNSProfilePrune && live, fb)
		if err != nil {
			return "", err
		}
		st := dpState{ETag: h.Get("ETag"), Rev: p.Rev, DoT: p.DoT, DoH: p.DoH, NoISP: prev.NoISP, FallbackOn: fb, ISPBack: prev.ISPBack}
		noisp := 0
		if !live {
			b, _ := json.Marshal(st)
			writeSecret(dpStatePath, b)
			return "", fmt.Errorf("профиль записан, но его основные серверы не отвечают (%s) — лишние записи не удаляю, DNS провайдера не отключаю", why)
		}
		if getSettings().DNSNoISP && !st.ISPBack {
			// только когда серверы профиля действительно стоят в Keenetic
			if ok, err := dpProfilePresent(st); err != nil || !ok {
				return "", errors.New("серверов профиля RedNetLine нет в DNS Keenetic — DNS провайдера не отключаю")
			}
			if noisp, err = applyNoISP(&st); err != nil {
				return "", err
			}
		}
		if added+removed+noisp > 0 || st.ETag != prev.ETag || st.Rev != prev.Rev {
			b, _ := json.Marshal(st)
			if err := writeSecret(dpStatePath, b); err != nil {
				return "", err
			}
		}
		dpRun.Lock()
		dpRun.DoT, dpRun.DoH = len(p.DoT), len(p.DoH)
		dpRun.Unlock()
		tail := ""
		if noisp > 0 {
			tail = fmt.Sprintf(" DNS провайдера отключён на %d подключ.", noisp)
		}
		if added+removed == 0 {
			return fmt.Sprintf("Профиль DNS совпадает с сайтом (DoT: %d, DoH: %d).", len(p.DoT), len(p.DoH)) + tail, nil
		}
		log.Printf("dns profile: rev %s, added %d, removed %d", p.Rev, added, removed)
		return fmt.Sprintf("Профиль DNS обновлён с сайта: добавлено %d, убрано %d (DoT: %d, DoH: %d).", added, removed, len(p.DoT), len(p.DoH)) + tail, nil
	}()
	dpRun.Lock()
	dpRun.At = time.Now()
	if err != nil {
		dpRun.Err, dpRun.Msg = err.Error(), ""
	} else if !strings.HasPrefix(res, "Профиль DNS на сайте не изменился") || dpRun.Msg == "" {
		dpRun.Err, dpRun.Msg = "", res
	}
	dpRun.Unlock()
	return res, err
}

// ---------- DNS провайдера ----------

// dpVPNRe — не интернет-подключения: туннели и прокси (DNS провайдера на них не бывает).
var dpVPNRe = regexp.MustCompile(`^(Proxy|Wireguard|OpenVPN|IKE|IPsec|SSTP|PPTP|L2TP|Gre|Ipip|Eoip|Vpn|Sstp)`)

// wanDNS — интернет-подключения (с ip global) и признак «DNS провайдера уже отключён».
func wanDNS(rc string) map[string]bool {
	out := map[string]bool{}
	name, global, off := "", false, false
	flush := func() {
		if name != "" && global && !dpVPNRe.MatchString(name) {
			out[name] = off
		}
	}
	for _, l := range strings.Split(rc, "\n") {
		l = strings.TrimRight(l, " \r")
		if l != "" && l[0] != ' ' {
			flush()
			name, global, off = "", false, false
			if n, ok := strings.CutPrefix(l, "interface "); ok {
				name = n
			}
			continue
		}
		switch strings.TrimSpace(l) {
		case "ip no name-servers":
			off = true
		default:
			if strings.HasPrefix(strings.TrimSpace(l), "ip global ") {
				global = true
			}
		}
	}
	flush()
	return out
}

// applyNoISP — отключить DNS провайдера на интернет-подключениях. Зовётся только после того,
// как серверы профиля RedNetLine есть в Keenetic: иначе роутер остался бы без DNS.
func applyNoISP(st *dpState) (int, error) {
	rc, err := ndm("show running-config")
	if err != nil {
		return 0, err
	}
	mine := map[string]bool{}
	for _, n := range st.NoISP {
		mine[n] = true
	}
	n, wan := 0, wanDNS(rc)
	for _, name := range sortedKeysB(wan) {
		if wan[name] {
			continue
		}
		if _, err := ndm("interface " + name + " no ip name-servers"); err != nil {
			return n, fmt.Errorf("Keenetic не отключил DNS провайдера на %s: %s", name, shortErr(err))
		}
		ndm("interface " + name + " no ipv6 name-servers")
		if !mine[name] {
			st.NoISP = append(st.NoISP, name)
		}
		n++
	}
	if n > 0 {
		ndm("system configuration save")
	}
	return n, nil
}

// restoreISP — вернуть DNS провайдера там, где его отключила панель.
func restoreISP() (int, error) {
	dpMu.Lock()
	defer dpMu.Unlock()
	st := loadDPState()
	if len(st.NoISP) == 0 {
		return 0, nil
	}
	n := 0
	for _, name := range st.NoISP {
		if _, err := ndm("interface " + name + " ip name-servers"); err == nil {
			ndm("interface " + name + " ipv6 name-servers")
			n++
		}
	}
	st.NoISP = nil
	b, _ := json.Marshal(st)
	writeSecret(dpStatePath, b)
	if n > 0 {
		ndm("system configuration save")
	}
	return n, nil
}

func sortedKeysB(m map[string]bool) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func dnsProfileLoop() {
	time.Sleep(90 * time.Second) // дать подняться интернету
	force := true                // после запуска панели — с проверкой, не только по ETag
	var last time.Time
	for {
		if getSettings().DNSProfileAuto && (force || time.Since(last) >= dpSyncTTL) {
			last = time.Now()
			if m, err := syncDNSProfile(force); err != nil {
				log.Printf("dns profile: %v", err)
			} else if !strings.HasPrefix(m, "Профиль DNS на сайте не изменился") {
				log.Printf("dns profile: %s", m)
			}
			force = false
		}
		select {
		case <-time.After(10 * time.Minute):
		case <-dpWake:
			force = true
		}
	}
}

// dpMissingCached — для статуса: show version не чаще раза в минуту.
var dpMiss struct {
	sync.Mutex
	at  time.Time
	val string
}

func dpMissingCached() string {
	dpMiss.Lock()
	defer dpMiss.Unlock()
	if time.Since(dpMiss.at) > time.Minute {
		dpMiss.val, dpMiss.at = dnsMissingComponents(), time.Now()
	}
	return dpMiss.val
}

func dpStatus() resp {
	miss := dpMissingCached()
	dpRun.Lock()
	defer dpRun.Unlock()
	st := loadDPState()
	r := resp{"err": dpRun.Err, "msg": dpRun.Msg, "dot": dpRun.DoT, "doh": dpRun.DoH, "missing": miss,
		"fallbackOn": st.FallbackOn, "hasFallback": dpHasFallback(st)}
	if !dpRun.At.IsZero() {
		r["at"] = dpRun.At.Format("02.01 15:04")
	}
	return r
}
