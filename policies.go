// Редактор политик подключений Keenetic («Приоритеты подключений»): каналы по порядку и устройства.
//
// Политика — `ip policy PolicyN` с описанием и упорядоченным списком `permit global <интерфейс>`:
// первый рабочий канал — основной, остальные — запасные. Устройства привязываются через
// `ip hotspot host <MAC> policy PolicyN`. Политику XKeen (описание/имя «xkeen») ведёт сторож xkeen-watchdog —
// панель её только показывает. Новые каналы панели (WireGuard qwdtt, Proxy Mihomo) могут сами добавляться
// в выбранную политику.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
)

type PolicyInfo struct {
	Name      string   `json:"name"`
	Desc      string   `json:"desc"`
	Permits   []string `json:"permits"` // по порядку приоритета
	All       []string `json:"all"`     // все интерфейсы, которые Keenetic перечисляет в политике
	Protected bool     `json:"protected,omitempty"`
	Hosts     int      `json:"hosts"`
}

var (
	policyRe   = regexp.MustCompile(`^ip policy (\S+)$`)
	permitRe   = regexp.MustCompile(`^(no )?permit global (\S+)$`)
	ifaceAnyRe = regexp.MustCompile(`^interface (\S+)$`)
	hostPolRe  = regexp.MustCompile(`^host ([0-9a-f:]{17}) policy (\S+)$`)
	macRe      = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	polNameRe  = regexp.MustCompile(`^Policy\d+$`)
)

// isProtectedPolicy — политика XKeen узнаётся только по описанию «xkeen»: Keenetic может переименовать её
// в PolicyN, а XKeen сам находит её по описанию.
func isProtectedPolicy(_, desc string) bool {
	return strings.EqualFold(strings.TrimSpace(desc), "xkeen")
}

const (
	xkServiceWGDesc = "4xKeen"
	xkSockDesc      = "xkeenSock5"
)

// serviceIfaces — служебные интерфейсы XKeen: каналы политики xkeen (на парке — один WireguardN «4xKeen»)
// и Proxy «xkeenSock5». Значение — пояснение для панели.
func serviceIfaces(pols []PolicyInfo, descs map[string]string) map[string]string {
	m := map[string]string{}
	for _, p := range pols {
		if p.Protected {
			for _, n := range p.Permits {
				note := "служебный канал XKeen"
				if descs[n] != xkServiceWGDesc {
					note += " (описание не «4xKeen» — проверьте)"
				}
				m[n] = note
			}
		}
	}
	for n, d := range descs {
		if d == xkServiceWGDesc && m[n] == "" {
			m[n] = "служебный канал XKeen"
		}
		if d == xkSockDesc {
			m[n] = "служебный прокси XKeen — не удалять из очереди"
		}
	}
	return m
}

// parsePolicies — политики из running-config (порядок permit сохраняется) и привязки устройств.
func parsePolicies(rc string) ([]PolicyInfo, map[string]string) {
	var out []PolicyInfo
	var cur *PolicyInfo
	hosts := map[string]string{} // MAC → политика
	inHotspot := false
	for _, l := range strings.Split(rc, "\n") {
		t := strings.TrimSpace(l)
		if !strings.HasPrefix(l, " ") {
			cur, inHotspot = nil, false
			if m := policyRe.FindStringSubmatch(t); m != nil {
				out = append(out, PolicyInfo{Name: m[1]})
				cur = &out[len(out)-1]
			}
			inHotspot = t == "ip hotspot"
			continue
		}
		if cur != nil {
			if strings.HasPrefix(t, "description ") {
				cur.Desc = unescapeHexBytes(strings.Trim(strings.TrimPrefix(t, "description "), `"`))
			} else if m := permitRe.FindStringSubmatch(t); m != nil {
				cur.All = append(cur.All, m[2])
				if m[1] == "" {
					cur.Permits = append(cur.Permits, m[2])
				}
			}
		}
		if inHotspot {
			if m := hostPolRe.FindStringSubmatch(t); m != nil {
				hosts[m[1]] = m[2]
			}
		}
	}
	for i := range out {
		if out[i].Permits == nil { // политика без включённых каналов: в JSON — [], не null (вкладка падала на .length)
			out[i].Permits = []string{}
		}
		if out[i].All == nil {
			out[i].All = []string{}
		}
		out[i].Protected = isProtectedPolicy(out[i].Name, out[i].Desc)
		for _, p := range hosts {
			if p == out[i].Name {
				out[i].Hosts++
			}
		}
	}
	return out, hosts
}

// ifaceDescs — описания всех интерфейсов (для подписи каналов).
func ifaceDescs(rc string) map[string]string {
	m := map[string]string{}
	cur := ""
	for _, l := range strings.Split(rc, "\n") {
		if !strings.HasPrefix(l, " ") {
			cur = ""
			if x := ifaceAnyRe.FindStringSubmatch(strings.TrimSpace(l)); x != nil {
				cur = x[1]
			}
			continue
		}
		if t := strings.TrimSpace(l); cur != "" && strings.HasPrefix(t, "description ") {
			m[cur] = unescapeHexBytes(strings.Trim(strings.TrimPrefix(t, "description "), `"`))
		}
	}
	return m
}

type HotspotHost struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip,omitempty"`
	Name     string `json:"name,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Policy   string `json:"policy,omitempty"`
	Active   bool   `json:"active"`
}

// parseHotspot — `show ip hotspot`: устройства домашней сети. Ключи у Keenetic выровнены по двоеточию,
// у вложенных блоков (interface, dhcp, traffic-shape) — по другой колонке: поля хоста узнаём по колонке
// двоеточия строки «mac:».
func parseHotspot(out string) []HotspotHost {
	var list []HotspotHost
	var cur *HotspotHost
	col := -1
	for _, l := range strings.Split(out, "\n") {
		l = strings.ReplaceAll(l, "\x1b[K", "")
		t := strings.TrimSpace(l)
		if t == "host:" {
			list = append(list, HotspotHost{})
			cur, col = &list[len(list)-1], -1
			continue
		}
		if cur == nil {
			continue
		}
		i := strings.Index(l, ":")
		if i < 0 {
			continue
		}
		k, v := strings.TrimSpace(l[:i]), strings.TrimSpace(l[i+1:])
		if k == "mac" && col < 0 {
			col = i
		}
		if i != col {
			continue
		}
		switch k {
		case "mac":
			cur.MAC = strings.ToLower(v)
		case "ip":
			cur.IP = v
		case "name":
			cur.Name = v
		case "hostname":
			cur.Hostname = v
		case "policy":
			cur.Policy = v
		case "active":
			cur.Active = v == "yes"
		}
	}
	var out2 []HotspotHost
	for _, h := range list {
		if macRe.MatchString(h.MAC) {
			out2 = append(out2, h)
		}
	}
	return out2
}

// ---------- автодобавление новых каналов ----------

type polSettings struct {
	AutoPolicy string `json:"autoPolicy,omitempty"` // куда добавлять новые каналы панели ("" — никуда)
}

var (
	polMu sync.Mutex
	polSt polSettings
	polLd bool
)

func polPath() string { return rnDir + "/policies.json" }

func polLoad() polSettings {
	polMu.Lock()
	defer polMu.Unlock()
	if !polLd {
		polLd = true
		if b, err := os.ReadFile(polPath()); err == nil {
			json.Unmarshal(b, &polSt)
		}
	}
	return polSt
}

func polSave(s polSettings) {
	polMu.Lock()
	polSt, polLd = s, true
	b, _ := json.MarshalIndent(s, "", " ")
	polMu.Unlock()
	writeSecret(polPath(), b)
}

// autoAddToPolicy — новый канал панели в конец выбранной политики (если включено).
func autoAddToPolicy(iface string) {
	p := polLoad().AutoPolicy
	if p == "" || iface == "" {
		return
	}
	rc, err := ndm("show running-config")
	if err != nil {
		return
	}
	pols, _ := parsePolicies(rc)
	for _, x := range pols {
		if x.Name == p && !x.Protected {
			for _, have := range x.Permits {
				if have == iface {
					return
				}
			}
			if _, err := ndm("ip policy " + p + " permit global " + iface); err == nil {
				ndm("system configuration save")
				log.Printf("policy %s: added %s", p, iface)
			}
		}
	}
}

// ---------- API ----------

func policiesStatus() (resp, error) {
	rc, err := ndm("show running-config")
	if err != nil {
		return nil, errors.New("не удалось прочитать конфигурацию Keenetic")
	}
	pols, bind := parsePolicies(rc)
	descs := ifaceDescs(rc)
	svc := serviceIfaces(pols, descs)
	nx := 0
	for _, p := range pols {
		if p.Protected {
			nx++
		}
	}
	seen := map[string]bool{}
	var ifaces []resp
	core := mhCoreTitle()
	for _, p := range pols {
		for _, n := range p.All {
			if !seen[n] {
				seen[n] = true
				ifaces = append(ifaces, resp{"name": n, "desc": showDesc(descs[n], core), "panel": panelOwned(n, descs[n], core), "service": svc[n]})
			}
		}
	}
	hsOut, _ := ndm("show ip hotspot")
	hosts := parseHotspot(hsOut)
	for i := range hosts {
		if p, ok := bind[hosts[i].MAC]; ok {
			hosts[i].Policy = p
		} else if !polNameRe.MatchString(hosts[i].Policy) && !strings.EqualFold(hosts[i].Policy, "xkeen") {
			hosts[i].Policy = ""
		}
	}
	st := resp{"policies": pols, "ifaces": ifaces, "hosts": hosts, "autoPolicy": polLoad().AutoPolicy}
	if nx > 1 {
		st["warn"] = fmt.Sprintf("Политик с описанием «xkeen» — %d. Должна быть одна, иначе XKeen берёт неверную метку.", nx)
	}
	return st, nil
}

// panelOwned — канал создан панелью (для пометки в списке).
func panelOwned(name, desc, core string) string {
	switch {
	case strings.HasPrefix(desc, mhDescPfx):
		return core // в Keenetic описание «Mihomo: …» для обоих ядер — показываем выбранное
	case strings.HasPrefix(desc, "RN qwdtt"):
		return "qwdtt"
	case strings.HasPrefix(desc, "RN FreeTurn"):
		return "FreeTurn"
	case desc == proxyDesc:
		return "MasterDNS"
	}
	return ""
}

type polInput struct {
	Action  string   `json:"action"`
	Name    string   `json:"name"`
	Desc    string   `json:"desc"`
	Permits []string `json:"permits"`
	MAC     string   `json:"mac"`
	Policy  string   `json:"policy"`
}

var polDescRe = regexp.MustCompile(`^[\p{L}\p{N} ._()-]{1,40}$`)

func policyAction(in polInput) (string, error) {
	rc, err := ndm("show running-config")
	if err != nil {
		return "", errors.New("не удалось прочитать конфигурацию Keenetic")
	}
	pols, bind := parsePolicies(rc)
	find := func(n string) *PolicyInfo {
		for i := range pols {
			if pols[i].Name == n {
				return &pols[i]
			}
		}
		return nil
	}
	editable := func(n string) (*PolicyInfo, error) {
		p := find(n)
		if p == nil {
			return nil, errors.New("политика не найдена")
		}
		if p.Protected {
			return nil, errors.New("политику XKeen ведёт сторож xkeen-watchdog — панель её не меняет")
		}
		return p, nil
	}
	run := func(cmds ...string) error {
		for _, c := range cmds {
			if out, err := ndm(c); err != nil {
				return fmt.Errorf("Keenetic не принял «%s»: %s", c, strings.TrimSpace(out))
			}
		}
		ndm("system configuration save")
		return nil
	}
	switch in.Action {
	case "create":
		d := strings.TrimSpace(in.Desc)
		if !polDescRe.MatchString(d) || strings.EqualFold(d, "xkeen") {
			return "", errors.New("название: буквы, цифры, пробел . _ ( ) -, до 40 символов")
		}
		used := map[string]bool{}
		for _, p := range pols {
			used[p.Name] = true
		}
		n := 0
		for used[fmt.Sprintf("Policy%d", n)] {
			n++
		}
		name := fmt.Sprintf("Policy%d", n)
		if err := run("ip policy "+name, "ip policy "+name+` description "`+d+`"`); err != nil {
			return "", err
		}
		return "Политика «" + d + "» создана (" + name + "). Добавьте каналы и устройства.", nil
	case "rename":
		if _, err := editable(in.Name); err != nil {
			return "", err
		}
		d := strings.TrimSpace(in.Desc)
		if !polDescRe.MatchString(d) || strings.EqualFold(d, "xkeen") {
			return "", errors.New("название: буквы, цифры, пробел . _ ( ) -, до 40 символов")
		}
		return "Название сохранено.", run("ip policy " + in.Name + ` description "` + d + `"`)
	case "set":
		p, err := editable(in.Name)
		if err != nil {
			return "", err
		}
		known := map[string]bool{}
		for _, n := range p.All {
			known[n] = true
		}
		descs := ifaceDescs(rc)
		svc := serviceIfaces(pols, descs)
		had := map[string]bool{}
		for _, n := range p.Permits {
			had[n] = true
		}
		for _, n := range in.Permits {
			if svc[n] != "" && descs[n] != xkSockDesc && !had[n] {
				return "", fmt.Errorf("%s — служебный канал XKeen, в другие политики его добавлять нельзя", n)
			}
		}
		for _, n := range p.Permits {
			keep := false
			for _, x := range in.Permits {
				keep = keep || x == n
			}
			if !keep && descs[n] == xkSockDesc {
				return "", fmt.Errorf("%s (xkeenSock5) — служебный прокси XKeen, убирать его из очереди нельзя", n)
			}
		}
		want := map[string]bool{}
		for _, n := range in.Permits {
			if !known[n] {
				return "", fmt.Errorf("канала %s нет в Keenetic", n)
			}
			if want[n] {
				return "", fmt.Errorf("канал %s указан дважды", n)
			}
			want[n] = true
		}
		var cmds []string
		for _, n := range p.Permits {
			if !want[n] {
				cmds = append(cmds, "no ip policy "+in.Name+" permit global "+n)
			}
		}
		for i, n := range in.Permits {
			cmds = append(cmds, fmt.Sprintf("ip policy %s permit global %s order %d", in.Name, n, i))
		}
		if err := run(cmds...); err != nil {
			return "", err
		}
		return fmt.Sprintf("Каналы сохранены: %d по порядку.", len(in.Permits)), nil
	case "delete":
		p, err := editable(in.Name)
		if err != nil {
			return "", err
		}
		var cmds []string
		for mac, pol := range bind {
			if pol == p.Name {
				cmds = append(cmds, "no ip hotspot host "+mac+" policy")
			}
		}
		cmds = append(cmds, "no ip policy "+p.Name)
		if err := run(cmds...); err != nil {
			return "", err
		}
		if polLoad().AutoPolicy == p.Name {
			polSave(polSettings{})
		}
		return "Политика удалена; её устройства перешли в политику по умолчанию.", nil
	case "host":
		mac := strings.ToLower(strings.TrimSpace(in.MAC))
		if !macRe.MatchString(mac) {
			return "", errors.New("неверный MAC")
		}
		if cur, ok := bind[mac]; ok && isProtectedPolicy(cur, "") {
			return "", errors.New("устройство в политике XKeen — её ведёт сторож xkeen-watchdog")
		}
		if in.Policy == "" {
			return "Устройство переведено в политику по умолчанию.", run("no ip hotspot host " + mac + " policy")
		}
		if _, err := editable(in.Policy); err != nil {
			return "", err
		}
		return "Устройство добавлено в политику.", run("ip hotspot host " + mac + " policy " + in.Policy)
	case "auto":
		if in.Policy != "" {
			if _, err := editable(in.Policy); err != nil {
				return "", err
			}
		}
		polSave(polSettings{AutoPolicy: in.Policy})
		if in.Policy == "" {
			return "Новые каналы панели больше не добавляются в политики автоматически.", nil
		}
		return "Новые каналы панели будут сами добавляться в конец этой политики.", nil
	}
	return "", errors.New("неизвестное действие")
}

// showDesc — описание канала для показа: у Proxy вкладки «Прокси» приставка — выбранное ядро
// (в Keenetic остаётся «Mihomo: …»: по ней панель узнаёт свои соединения).
func showDesc(desc, core string) string {
	if strings.HasPrefix(desc, mhDescPfx) {
		return core + ": " + strings.TrimPrefix(desc, mhDescPfx)
	}
	return desc
}

// mhCoreTitle — выбранное ядро вкладки «Прокси» (состояние читается под замком, при надобности — с диска).
func mhCoreTitle() string {
	mhMu.Lock()
	defer mhMu.Unlock()
	mhLoad()
	return coreTitle()
}
