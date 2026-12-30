// WireGuard-интерфейсы Keenetic для каналов панели (qwdtt, FreeTurn): создание и обновление по конфигу
// клиента, точка входа — локальный порт клиента на 127.0.0.1.
//
// Интерфейс считается нашим, только если записан в состоянии канала и его описание начинается с «RN ».
// Ключи передаются в ndmc и нигде не логируются.
package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// WGConf — разобранный wg-quick конфиг ([Interface] + один [Peer]).
type WGConf struct {
	PrivateKey, Address, PublicKey, PresharedKey string
	MTU, Keepalive                               int
}

var wgKeyRe = regexp.MustCompile(`^[A-Za-z0-9+/]{42,43}=$`)

func parseWGConf(text string) (WGConf, error) {
	var c WGConf
	sec := ""
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "[") {
			sec = strings.ToLower(strings.Trim(l, "[]"))
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch sec + "." + strings.ToLower(k) {
		case "interface.privatekey":
			c.PrivateKey = v
		case "interface.address":
			c.Address = strings.TrimSpace(strings.Split(v, ",")[0])
		case "interface.mtu":
			c.MTU, _ = strconv.Atoi(v)
		case "peer.publickey":
			if c.PublicKey == "" {
				c.PublicKey = v
			}
		case "peer.presharedkey":
			c.PresharedKey = v
		case "peer.persistentkeepalive":
			c.Keepalive, _ = strconv.Atoi(v)
		}
	}
	if !wgKeyRe.MatchString(c.PrivateKey) || !wgKeyRe.MatchString(c.PublicKey) {
		return c, errors.New("в конфиге WireGuard нет ключей")
	}
	if c.PresharedKey != "" && !wgKeyRe.MatchString(c.PresharedKey) {
		return c, errors.New("неверный PresharedKey")
	}
	ip := net.ParseIP(strings.Split(c.Address, "/")[0])
	if ip == nil || ip.To4() == nil {
		return c, errors.New("в конфиге WireGuard нет IPv4-адреса")
	}
	c.Address = ip.String()
	if c.MTU < 576 || c.MTU > 1500 {
		c.MTU = 1280
	}
	if c.Keepalive <= 0 || c.Keepalive > 120 {
		c.Keepalive = 25
	}
	return c, nil
}

type ndmWG struct {
	Name, Desc, Address string
	Peers               []string
	Endpoint            string
}

var wgIfaceRe = regexp.MustCompile(`^interface (Wireguard\d+)$`)

// parseWGs — WireGuard-интерфейсы из running-config.
func parseWGs(rc string) []ndmWG {
	var out []ndmWG
	var cur *ndmWG
	for _, l := range strings.Split(rc, "\n") {
		if m := wgIfaceRe.FindStringSubmatch(strings.TrimSpace(l)); m != nil && !strings.HasPrefix(l, " ") {
			out = append(out, ndmWG{Name: m[1]})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if l == "!" {
			cur = nil
			continue
		}
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "description "):
			cur.Desc = strings.Trim(strings.TrimPrefix(t, "description "), `"`)
		case strings.HasPrefix(t, "ip address "):
			cur.Address = strings.Fields(t)[2]
		case strings.HasPrefix(t, "wireguard peer "):
			cur.Peers = append(cur.Peers, strings.Fields(t)[2])
		case strings.HasPrefix(t, "endpoint ") && cur.Endpoint == "":
			cur.Endpoint = strings.Fields(t)[1]
		}
	}
	return out
}

func freeWGName(list []ndmWG) string {
	used := map[string]bool{}
	for _, w := range list {
		used[w.Name] = true
	}
	for n := 0; ; n++ {
		if name := fmt.Sprintf("Wireguard%d", n); !used[name] {
			return name
		}
	}
}

const wgDescPfx = "RN "

// ensureWG — создать или обновить WireGuard-интерфейс канала. name — уже известный интерфейс ("" — новый).
// Возвращает имя интерфейса.
func ensureWG(name, desc string, c WGConf, port int) (string, error) {
	return ensureWGx(name, desc, c, wgOpt{Endpoint: "127.0.0.1:" + strconv.Itoa(port)})
}

// wgOpt — точка входа и параметры AmneziaWG (asc: строка аргументов команды «wireguard asc», "" — обычный WG).
type wgOpt struct {
	Endpoint string
	ASC      string
}

func ensureWGx(name, desc string, c WGConf, o wgOpt) (string, error) {
	ndmCreateMu.Lock()
	defer ndmCreateMu.Unlock()
	rc, err := ndm("show running-config")
	if err != nil {
		return name, errors.New("не удалось прочитать конфигурацию Keenetic")
	}
	list := parseWGs(rc)
	var cur *ndmWG
	for i := range list {
		if list[i].Name == name && strings.HasPrefix(list[i].Desc, wgDescPfx) {
			cur = &list[i]
		}
	}
	if cur == nil {
		// интерфейс панели, перенесённый со старого роутера (или потерянный панелью): то же описание,
		// либо тот же адрес и та же точка входа — обновить его, а не создавать второй (Keenetic не даст
		// два интерфейса с одним адресом: «network … conflicts with interface …»)
		addr, _, _ := strings.Cut(c.Address, "/")
		for i := range list {
			w := &list[i]
			if !strings.HasPrefix(w.Desc, wgDescPfx) {
				continue
			}
			if w.Desc == desc || (addr != "" && w.Address == addr && o.Endpoint != "" && w.Endpoint == o.Endpoint) {
				log.Printf("wireguard: %s («%s») is taken over for «%s»", w.Name, w.Desc, desc)
				cur, name = w, w.Name
				break
			}
		}
	}
	isNew := cur == nil
	if isNew {
		used := map[string]bool{}
		for _, w := range list {
			used[w.Name] = true
		}
		if name, err = pickFreeIface("Wireguard", used); err != nil {
			return "", err
		}
	} else if d := ifaceDesc(name); !strings.HasPrefix(d, wgDescPfx) {
		// защита: писать можно только в интерфейс панели
		return "", fmt.Errorf("%s сейчас не интерфейс панели (описание «%s») — не трогаю", name, d)
	}
	ep := o.Endpoint
	steps := []struct {
		cmd    string
		opt    bool
		secret bool
	}{}
	add := func(cmd string, opt, secret bool) {
		steps = append(steps, struct {
			cmd    string
			opt    bool
			secret bool
		}{cmd, opt, secret})
	}
	if isNew {
		add("interface "+name, false, false)
		add("interface "+name+" security-level public", true, false)
		add("interface "+name+" ip tcp adjust-mss pmtu", true, false)
	}
	add("interface "+name+` description "`+desc+`"`, true, false)
	add("interface "+name+" ip address "+c.Address+" 255.255.255.255", false, false)
	add("interface "+name+" ip mtu "+strconv.Itoa(c.MTU), true, false)
	add("interface "+name+" wireguard private-key "+c.PrivateKey, false, true)
	if o.ASC != "" {
		add("interface "+name+" wireguard asc "+o.ASC, false, true)
	} else if cur != nil && o.Endpoint != "" && !strings.HasPrefix(o.Endpoint, "127.") {
		add("no interface "+name+" wireguard asc", true, false) // конфиг стал обычным WireGuard
	}
	if cur != nil {
		for _, p := range cur.Peers {
			if p != c.PublicKey {
				add("no interface "+name+" wireguard peer "+p, true, false)
			}
		}
	}
	pp := "interface " + name + " wireguard peer " + c.PublicKey
	add(pp, false, false)
	add(pp+" endpoint "+ep, false, false)
	add(pp+" keepalive-interval "+strconv.Itoa(c.Keepalive), true, false)
	add(pp+" allow-ips 0.0.0.0 0.0.0.0", false, false)
	if c.PresharedKey != "" {
		add(pp+" preshared-key "+c.PresharedKey, false, true)
	}
	add(pp+" connect", true, false)
	if isNew {
		add("interface "+name+" ip global auto", true, false)
	}
	add("interface "+name+" up", false, false)
	for _, s := range steps {
		if out, err := ndm(s.cmd); err != nil && !s.opt {
			shown := s.cmd
			if s.secret {
				f := strings.Fields(s.cmd)
				shown = strings.Join(f[:min(4, len(f))], " ") + " ***"
			}
			if isNew {
				ndm("no interface " + name)
			}
			why := strings.TrimSpace(redactKeys(out))
			if s.secret {
				why = "проверьте значения в конфиге" // ответ Keenetic может повторить секретные параметры
			}
			return "", fmt.Errorf("Keenetic не принял «%s»: %s", shown, why)
		}
	}
	ndm("system configuration save")
	log.Printf("wg: %s %s (%s → %s)", map[bool]string{true: "created", false: "updated"}[isNew], name, desc, ep)
	return name, nil
}

var b64KeyRe = regexp.MustCompile(`[A-Za-z0-9+/]{42,43}=`)

func redactKeys(s string) string { return b64KeyRe.ReplaceAllString(s, "***") }

// dropWG — удалить наш WireGuard-интерфейс (только с описанием «RN …»).
// true — интерфейса больше нет (или он не наш); false — Keenetic не ответил, удалить не вышло.
func dropWG(name string) bool {
	if name == "" {
		return true
	}
	rc, err := ndm("show running-config")
	if err != nil {
		return false
	}
	for _, w := range parseWGs(rc) {
		if w.Name == name && strings.HasPrefix(w.Desc, wgDescPfx) {
			ndm("interface " + name + " down")
			if _, err := ndm("no interface " + name); err != nil {
				return false
			}
			ndm("system configuration save")
			log.Printf("wg: %s removed", name)
		}
	}
	return true
}

func setWGUp(name string, up bool) {
	if name != "" {
		ndm("interface " + name + map[bool]string{true: " up", false: " down"}[up])
	}
}

// wgStats — состояние интерфейса: подключён ли, сколько секунд с рукопожатия, байты.
func wgStats(name string) resp {
	out, err := ndm("show interface " + name)
	if err != nil || name == "" {
		return nil
	}
	r := resp{"name": name, "kernel": "nwg" + strings.TrimPrefix(name, "Wireguard")}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "connected":
			r["connected"] = v == "yes"
		case "state":
			r["state"] = v
		case "last-handshake":
			if n, err := strconv.Atoi(v); err == nil {
				r["handshake"] = n
			}
		case "rxbytes":
			r["rx"], _ = strconv.ParseInt(v, 10, 64)
		case "txbytes":
			r["tx"], _ = strconv.ParseInt(v, 10, 64)
		}
	}
	return r
}

// ndmCreateMu — создание интерфейсов и политик панелью идёт строго по одному: иначе две параллельные
// операции могут выбрать один и тот же «свободный» номер.
var ndmCreateMu sync.Mutex

// ifaceFree — свободен ли номер интерфейса по живому `show interface` (а не по разбору running-config,
// который может прийти неполным). Сомнительный ответ считается «занят».
func ifaceFree(name string) bool {
	out, err := ndm("show interface " + name)
	if strings.Contains(out, "id: "+name) {
		return false
	}
	return err != nil && strings.Contains(out, "argument parse error")
}

// pickFreeIface — первый номер prefixN, которого нет ни в running-config, ни в живом списке интерфейсов.
func pickFreeIface(prefix string, used map[string]bool) (string, error) {
	for n, tries := 0, 0; tries < 16 && n < 128; n++ {
		name := fmt.Sprintf("%s%d", prefix, n)
		if used[name] {
			continue
		}
		tries++
		if ifaceFree(name) {
			return name, nil
		}
		log.Printf("ndm: %s есть в Keenetic, хотя его не было в running-config — пропускаю", name)
		used[name] = true
	}
	return "", fmt.Errorf("не удалось найти свободный номер %s — интерфейсы не созданы", prefix)
}

// ifaceDesc — описание интерфейса по живому `show interface` ("" — нет описания или интерфейса).
func ifaceDesc(name string) string {
	out, _ := ndm("show interface " + name)
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok && k == "description" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
