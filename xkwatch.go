package main

// Встроенный сторож XKeen: те же проверки, что у скрипта xkeen-watchdog, только внутри панели.
// Раз в 10 минут, по порядку (как в скрипте):
//  0. адрес края: прямой GET на хост/путь из vless outbound (400 — ответил Xray сервера); мёртв 2 проверки
//     подряд (через 20 с) — первый живой из cdn_edges.txt, иначе из DNS (77.88.8.8, 8.8.8.8); прописать,
//     xray -test, при ошибке вернуть как было; xray работает — xkeen -restart;
//     край жив, xray работает — цепочка через SOCKS xray (только запись в журнал);
//  1–2. политика с описанием xkeen (ищем по описанию): нет — создать; описание не «xkeen» — исправить;
//  3–4. хук netfilter пустой или метка политики ≠ метке в хуке — S05xkeen start (перегенерирует хук);
//  6. в resolv.conf нет внешнего DNS — вернуть;
//  8. xray не запущен — xkeen -start (не чаще раза в 20 минут; не после «Остановить» в панели).
// Работает, только если XKeen установлен, проверка не выключена в настройках и скрипт xkeen-watchdog
// не запускается из cron (два сторожа одновременно не чинят). Журнал — в формате скрипта.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

const xkwKey = "xkeen-panel"

var (
	xkwLog    = "/opt/var/log/rn-xkeen-watch.log"
	xkwEdges  = "/opt/etc/xray/cdn_edges.txt"
	xkwHook   = "/opt/etc/ndm/netfilter.d/proxy.sh"
	xkwResolv = "/etc/resolv.conf"
	xkwScript = "/opt/sbin/xkeen-watchdog.sh"
	xkwOutb   = func() string { return xrayConfs + "/04_outbounds.json" }

	xkwMu       sync.Mutex
	xkwLastRun  time.Time
	xkwLastErr  string // ошибка, которую последняя проверка не исправила
	xkwLastFix  string // что последняя проверка исправила
	xkwStarted  time.Time
	xkwNoHost   bool
	xkwRunning  bool
	xkwEdgeOKFn = edgeOK // var — для тестов
)

func xkwWrite(f string, a ...any) {
	line := time.Now().Format("2006-01-02 15:04:05") + " " + fmt.Sprintf(f, a...) + "\n"
	if fh, err := os.OpenFile(xkwLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644); err == nil {
		fh.WriteString(line)
		fh.Close()
	}
}

// xkwActive — будет ли панель проверять XKeen (и почему нет).
func xkwActive() (bool, string) {
	if getSettings().XKeenWatchOff {
		return false, "выключено в панели"
	}
	if _, err := os.Stat(xkeenInitd); err != nil {
		return false, "XKeen не установлен"
	}
	tab, _ := os.ReadFile(crontabPath)
	if _, err := os.Stat(xkwScript); err == nil && cronState(string(tab), xkwScript) == "active" {
		return false, "ждёт: работает скрипт xkeen-watchdog — выключите его, и панель возьмёт проверки на себя"
	}
	return true, ""
}

func xkwLoop() {
	time.Sleep(2 * time.Minute)
	for {
		if ok, _ := xkwActive(); ok {
			xkwRun()
		}
		time.Sleep(10 * time.Minute)
	}
}

// xkwRun — одна проверка (не параллельно с командой XKeen из панели и со скриптом).
func xkwRun() string {
	xkwMu.Lock()
	if xkwRunning {
		xkwMu.Unlock()
		return "проверка уже идёт"
	}
	xkwRunning = true
	xkwMu.Unlock()
	defer func() { xkwMu.Lock(); xkwRunning = false; xkwMu.Unlock() }()
	if xkeenJob().Running {
		return "идёт команда XKeen из панели — проверка пропущена"
	}
	if procRunning("xkeen-watchdog.sh") {
		return "сейчас работает скрипт xkeen-watchdog — проверка пропущена"
	}
	var errs, fixes []string
	bad := func(f string, a ...any) { s := fmt.Sprintf(f, a...); errs = append(errs, s); xkwWrite("ERROR: %s", s) }
	fix := func(f string, a ...any) { s := fmt.Sprintf(f, a...); fixes = append(fixes, s); xkwWrite("  %s", s) }

	xrayUp := pidOf("xray") != ""
	edge := ""
	if xkwStoppedByPanel() {
		// остановлен кнопкой в панели: хук и xray не трогаем (init start и xkeen -start подняли бы его снова)
		xkwCheckResolv(bad, fix)
		edge = " (XKeen остановлен в панели — xray, хук и адрес края не проверяются)"
	} else {
		edge = xkwCheckEdge(xrayUp, bad, fix)
		xkwCheckPolicy(bad, fix)
		xkwCheckResolv(bad, fix)
		xkwCheckXray(bad, fix)
	}

	xkwMu.Lock()
	xkwLastRun, xkwLastErr, xkwLastFix = time.Now(), strings.Join(errs, "; "), strings.Join(fixes, "; ")
	xkwMu.Unlock()
	switch {
	case len(fixes) > 0:
		return "Найдено и исправлено: " + strings.Join(fixes, "; ") + "."
	case len(errs) == 0:
		return "Всё в порядке" + edge + "."
	}
	return "Проблемы: " + strings.Join(errs, "; ") + "."
}

// ---------- 0. адрес края ----------

type xkwTarget struct{ active, host, path string }

// xkwEdgeTarget — активный адрес, хост и путь первого vless outbound.
func xkwEdgeTarget(b []byte) (xkwTarget, bool) {
	var c struct {
		Outbounds []struct {
			Protocol string `json:"protocol"`
			Settings struct {
				Address string `json:"address"` // плоский формат (Xray 26.12+)
				Vnext   []struct {
					Address string `json:"address"`
				} `json:"vnext"`
			} `json:"settings"`
			Stream struct {
				TLS struct {
					ServerName string `json:"serverName"`
				} `json:"tlsSettings"`
				XHTTP struct {
					Host string `json:"host"`
					Path string `json:"path"`
				} `json:"xhttpSettings"`
				WS struct {
					Host    string            `json:"host"`
					Path    string            `json:"path"`
					Headers map[string]string `json:"headers"`
				} `json:"wsSettings"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(b, &c) != nil {
		return xkwTarget{}, false
	}
	for _, o := range c.Outbounds {
		if o.Protocol != "vless" {
			continue
		}
		t := xkwTarget{path: "/", active: o.Settings.Address}
		if len(o.Settings.Vnext) > 0 {
			t.active = o.Settings.Vnext[0].Address
		}
		t.host = firstNonEmpty(o.Stream.TLS.ServerName, o.Stream.XHTTP.Host, o.Stream.WS.Headers["Host"], o.Stream.WS.Host)
		if p := firstNonEmpty(o.Stream.XHTTP.Path, o.Stream.WS.Path); p != "" {
			t.path = p
		}
		if !strings.HasPrefix(t.path, "/") {
			t.path = "/" + t.path
		}
		if !strings.HasSuffix(t.path, "/") {
			t.path += "/"
		}
		return t, t.host != "" && t.active != ""
	}
	return xkwTarget{}, false
}

// edgeOK — край отвечает как Xray сервера: прямой HTTPS (без прокси, IPv4) на хост, адрес — ip; 400 = живой.
func edgeOK(ip, host, path string) bool {
	d := &net.Dialer{Timeout: 8 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if net.ParseIP(ip) != nil {
				addr = net.JoinHostPort(ip, "443")
			}
			return d.DialContext(ctx, "tcp4", addr)
		},
		TLSClientConfig:     &tls.Config{ServerName: host},
		TLSHandshakeTimeout: 8 * time.Second,
		DisableKeepAlives:   true,
	}
	c := &http.Client{Transport: tr, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Get("https://" + host + path)
	if err != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode == 400
}

var ipv4Re = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)

// xkwDNSEdges — адреса хоста по ответам 77.88.8.8 и 8.8.8.8 (у резолверов бывают разные ответы).
var xkwDNSEdges = func(host string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range []string{"77.88.8.8:53", "8.8.8.8:53"} {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "udp4", s)
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		ips, _ := r.LookupIPAddr(ctx, host)
		cancel()
		for _, ip := range ips {
			if v4 := ip.IP.To4(); v4 != nil && !seen[v4.String()] {
				seen[v4.String()] = true
				out = append(out, v4.String())
			}
		}
	}
	return out
}

func xkwCheckEdge(xrayUp bool, bad, fix func(string, ...any)) string {
	edgesB, _ := os.ReadFile(xkwEdges)
	outb, _ := os.ReadFile(xkwOutb())
	if len(bytes.TrimSpace(edgesB)) == 0 || len(outb) == 0 {
		return ""
	}
	t, ok := xkwEdgeTarget(outb)
	if !ok {
		if !xkwNoHost {
			xkwNoHost = true
			xkwWrite("CDN: хост не определён из %s — проверка адреса края пропущена", xkwOutb())
		}
		return ""
	}
	xkwNoHost = false
	if xkwEdgeOKFn(t.active, t.host, t.path) {
		if xrayUp { // край жив — цепочка через SOCKS xray (только журнал)
			ins, _ := readXray()
			if s := xraySocks(ins); s != "" {
				if _, err := exitIP(s); err != nil {
					if _, err := exitIP(s); err != nil {
						bad("CDN %s отвечает, но через XKeen трафик не идёт (сбой дальше по цепочке)", t.active)
					}
				}
			}
		}
		return ", адрес края " + t.active + " отвечает"
	}
	time.Sleep(xkwRecheck)
	if xkwEdgeOKFn(t.active, t.host, t.path) {
		return ", адрес края " + t.active + " отвечает"
	}
	var cands []string
	for _, l := range strings.Split(string(edgesB), "\n") {
		if l = strings.TrimSpace(l); ipv4Re.MatchString(l) && l != t.active {
			cands = append(cands, l)
		}
	}
	newIP, fromDNS := "", false
	for _, e := range cands {
		if xkwEdgeOKFn(e, t.host, t.path) {
			newIP = e
			break
		}
	}
	var dns []string
	if newIP == "" {
		dns = xkwDNSEdges(t.host)
		for _, e := range dns {
			if e != t.active && xkwEdgeOKFn(e, t.host, t.path) {
				newIP, fromDNS = e, true
				break
			}
		}
	}
	if newIP == "" {
		bad("CDN: %s не отвечает, ни один адрес из %s и из DNS (%s) не отвечает — ничего не меняю", t.active, xkwEdges, strings.Join(dns, " "))
		return ""
	}
	if fromDNS && !strings.Contains("\n"+string(edgesB)+"\n", "\n"+newIP+"\n") {
		add := newIP + "\n"
		if len(edgesB) > 0 && !bytes.HasSuffix(edgesB, []byte("\n")) {
			add = "\n" + add
		}
		if f, err := os.OpenFile(xkwEdges, os.O_APPEND|os.O_WRONLY, 0644); err == nil {
			f.WriteString(add)
			f.Close()
			xkwWrite("CDN: %s (из DNS) добавлен в %s", newIP, xkwEdges)
		}
	}
	if err := xkwSetEdge(outb, t.active, newIP); err != nil {
		bad("CDN: не смог прописать %s (%v) — оставлен %s", newIP, err, t.active)
		return ""
	}
	if xrayUp {
		xkwWrite("CDN: адрес %s не отвечает — переключаю на %s, перезапуск XKeen", t.active, newIP)
		xkwXkeen("-restart", 2*time.Minute)
	} else {
		xkwWrite("CDN: адрес %s не отвечает — переключаю на %s (xray не запущен — запустит проверка ниже)", t.active, newIP)
	}
	fix("адрес края %s → %s", t.active, newIP)
	return ""
}

var xkwRecheck = 20 * time.Second

// xkwSetEdge — заменить адрес первого vless outbound на новый, не трогая остальной файл (замена текста ровно
// в одном месте, затем проверка разбором); xray -test, при ошибке — вернуть как было.
func xkwSetEdge(outb []byte, old, nw string) error {
	xrayCfgMu.Lock()
	defer xrayCfgMu.Unlock()
	if now, err := os.ReadFile(xkwOutb()); err == nil && !bytes.Equal(now, outb) {
		return errors.New("04_outbounds.json изменился во время проверки — край не меняю, проверю в следующий раз")
	}
	re := regexp.MustCompile(`("address"\s*:\s*")` + regexp.QuoteMeta(old) + `"`)
	if n := len(re.FindAllIndex(outb, -1)); n != 1 {
		return fmt.Errorf("адрес %s встречается в конфиге %d раз", old, n)
	}
	upd := re.ReplaceAll(outb, []byte(`${1}`+nw+`"`))
	if t, ok := xkwEdgeTarget(upd); !ok || t.active != nw {
		return errors.New("после замены адрес не на месте")
	}
	p := xkwOutb()
	os.WriteFile(p+".prev", outb, 0644)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, upd, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := xkwXrayTest(); err != nil {
		os.WriteFile(p, outb, 0644)
		return fmt.Errorf("xray -test: %v", err)
	}
	return nil
}

var xkwXrayTest = func() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/opt/sbin/xray", "-test", "-confdir", xrayConfs)
	cmd.Env = xrayEnv() // без него правила geosite:/geoip: не проверяются («failed to open geosite»)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return errors.New("xray -test не завершился за минуту")
		}
		if why := xrayWhy(out); why != "" {
			return errors.New(why)
		}
	}
	return err
}

// xrayEnv — окружение для xray как у XKeen: XRAY_LOCATION_ASSET — папка dat рядом с каталогом
// конфигов (S05xkeen: directory_xray_asset="$directory_configs_app/dat").
func xrayEnv() []string {
	return append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Join(filepath.Dir(xrayConfs), "dat"))
}

var uuidRe = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// xrayWhy — причина отказа из вывода xray -test (последняя строка с ошибкой, без UUID и путей confdir).
func xrayWhy(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" || strings.Contains(l, "[Info]") {
			continue
		}
		if j := strings.LastIndex(l, "] > "); j >= 0 { // «failed to load config files: [список файлов] > причина»
			l = l[j+4:]
		}
		l = uuidRe.ReplaceAllString(l, "<uuid>")
		if len(l) > 400 {
			l = l[:400] + "…"
		}
		return l
	}
	return ""
}

// xkwXkeen — штатная команда xkeen без вопросов (как скрипт: stdin пустой, без вывода).
var xkwXkeen = func(arg string, d time.Duration) error {
	bin := "/opt/sbin/xkeen"
	if p, err := exec.LookPath("xkeen"); err == nil {
		bin = p
	}
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, arg)
	cmd.Env = append(os.Environ(), "XKEEN_FOREGROUND=1")
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}

// ---------- 1–4. политика и хук ----------

var xkwInitStart = func() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, xkeenInitd, "start")
	cmd.Env = append(os.Environ(), "XKEEN_FOREGROUND=1")
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}

func xkwCheckPolicy(bad, fix func(string, ...any)) {
	rc, err := ndm("show running-config")
	if err != nil || !strings.Contains(rc, "interface") {
		// пустой ответ — не «политики нет»: создав её, получим дубль и две метки в хуке
		bad("конфигурация Keenetic не прочитана — проверки политики пропущены")
		return
	}
	pols, _ := parsePolicies(rc)
	var pol *PolicyInfo
	for i := range pols {
		if pols[i].Protected {
			pol = &pols[i]
			break
		}
	}
	if pol == nil {
		var names []string
		for _, p := range pols {
			names = append(names, p.Name+"="+p.Desc)
		}
		bad("политика с описанием 'xkeen' не найдена! Доступные: %s", strings.Join(names, " "))
		name := "xkeen"
		for _, p := range pols {
			if p.Name == name {
				name = freePolicyName(pols)
			}
		}
		for _, c := range []string{"ip policy " + name, "ip policy " + name + " description xkeen", "system configuration save"} {
			if out, err := ndm(c); err != nil {
				bad("Keenetic не принял «%s»: %s", c, strings.TrimSpace(out))
				return
			}
		}
		fix("Политика создана заново как '%s'", name)
	} else if pol.Desc != "xkeen" {
		bad("описание политики '%s' = '%s' (должно быть 'xkeen')", pol.Name, pol.Desc)
		if _, err := ndm("ip policy " + pol.Name + " description xkeen"); err == nil {
			ndm("system configuration save")
			fix("Описание политики %s исправлено", pol.Name)
		}
	}
	if st, err := os.Stat(xkwHook); err != nil || st.Size() == 0 {
		bad("netfilter хук пустой или отсутствует")
		if xkwInitStart() == nil {
			fix("Хук перегенерирован через init")
		}
		return
	}
	pm, hm := policyMarks()
	if pm != "" && strings.TrimPrefix(strings.ToLower(hm), "0x") != strings.ToLower(pm) {
		bad("mark не совпадает! API: 0x%s, Hook: %s", pm, hm)
		if xkwInitStart() == nil {
			fix("Хук перегенерирован")
		}
	}
}

// policyMarks — метка политики xkeen в Keenetic и метка в хуке netfilter ("" — нет).
var policyMarks = func() (pol, hook string) {
	if out, err := ndm("show ip policy"); err == nil {
		inX := false
		for _, l := range strings.Split(out, "\n") {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "policy,") {
				inX = strings.Contains(strings.ToLower(t), "description = xkeen:")
				continue
			}
			if inX && strings.HasPrefix(t, "mark:") {
				pol = strings.TrimSpace(strings.TrimPrefix(t, "mark:"))
				break
			}
		}
	}
	b, _ := os.ReadFile(xkwHook)
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "policy_mark=") {
			hook = strings.Trim(strings.TrimPrefix(l, "policy_mark="), "'\" ")
		}
	}
	return
}

// ---------- 6. resolv.conf ----------

func xkwCheckResolv(bad, fix func(string, ...any)) {
	b, _ := os.ReadFile(xkwResolv)
	if strings.Contains(string(b), "8.8.8.8") {
		return
	}
	bad("resolv.conf сброшен (нет внешнего DNS) — восстанавливаю")
	if os.WriteFile(xkwResolv, []byte("nameserver 8.8.8.8\nnameserver 77.88.8.8\nnameserver 127.0.0.1\noptions timeout:5 attempts:3\n"), 0644) == nil {
		fix("resolv.conf восстановлен")
	}
}

// ---------- 8. xray ----------

func xkwCheckXray(bad, fix func(string, ...any)) {
	if pidOf("xray") != "" {
		return
	}
	xkwMu.Lock()
	since := time.Since(xkwStarted)
	if since < 20*time.Minute {
		xkwMu.Unlock()
		bad("Xray не запущен, перезапуск был %d мин назад — жду", int(since.Minutes()))
		return
	}
	xkwStarted = time.Now()
	xkwMu.Unlock()
	bad("Xray не запущен — перезапускаю (xkeen -start)")
	xkwXkeen("-start", 2*time.Minute)
	for i := 0; i < 18 && pidOf("xray") == ""; i++ {
		time.Sleep(xkwXrayWait)
	}
	if p := pidOf("xray"); p != "" {
		fix("Xray запущен (pid %s)", p)
	} else {
		bad("xkeen -start не поднял xray за 90 с")
	}
}

var xkwXrayWait = 5 * time.Second

// ---------- состояние для вкладки «Сторожа» ----------

func xkwStatus() WatchdogStatus {
	s := WatchdogStatus{Key: xkwKey, Title: "XKeen · проверка в панели", Version: "встроен в панель", Cron: "panel", Installed: true,
		About: "Те же проверки, что у скрипта xkeen-watchdog (адрес края, политика и метка, resolv.conf, запуск xray), раз в 10 минут."}
	on, why := xkwActive()
	xkwMu.Lock()
	last, le, lf := xkwLastRun, xkwLastErr, xkwLastFix
	xkwMu.Unlock()
	s.Lines = lastLines(xkwLog, 3)
	switch {
	case !on:
		s.State, s.Note = "off", why
		if why == "выключено в панели" {
			s.Cron = "off"
		}
	case last.IsZero():
		s.State, s.Note = "ok", "первая проверка — в течение 10 минут"
	case le != "" && lf == "":
		s.State, s.Note = "bad", le
	case lf != "":
		s.State, s.Note = "warn", "исправлено: "+lf
	default:
		s.State, s.Note = "ok", "последняя проверка "+last.Format("15:04")+" — всё в порядке"
	}
	return s
}

// xkwAction — кнопки встроенной проверки: run (проверить сейчас), enable/disable, takeover (выключить скрипт
// xkeen-watchdog — проверки берёт панель).
func xkwAction(action string) (string, error) {
	switch action {
	case "run":
		if ok, why := xkwActive(); !ok {
			return "", errors.New("проверка не работает: " + why)
		}
		return xkwRun(), nil
	case "enable", "disable":
		setMu.Lock()
		old := settings
		settings.XKeenWatchOff = action == "disable"
		err := saveSettings()
		if err != nil {
			settings = old
		}
		setMu.Unlock()
		if err != nil {
			return "", err
		}
		if action == "disable" {
			return "Проверка XKeen в панели выключена.", nil
		}
		if ok, why := xkwActive(); !ok {
			return "Проверка XKeen в панели включена, но пока не работает: " + why + ".", nil
		}
		go xkwRun()
		return "Проверка XKeen в панели включена — первая проверка уже идёт.", nil
	case "takeover":
		tab, _ := os.ReadFile(crontabPath)
		msg := ""
		if cronState(string(tab), xkwScript) == "active" {
			wdMu.Lock()
			m, err := wdToggle("xkeen-watchdog", false)
			wdMu.Unlock()
			if err != nil {
				return "", err
			}
			msg = m + " "
		}
		setMu.Lock()
		settings.XKeenWatchOff = false
		saveSettings()
		setMu.Unlock()
		if ok, why := xkwActive(); !ok {
			return "", errors.New(msg + "Проверка в панели не запустилась: " + why)
		}
		go xkwRun()
		return msg + "Проверки XKeen теперь делает панель — первая уже идёт.", nil
	}
	return "", errors.New("неизвестное действие")
}

// Отметка «остановлен кнопкой в панели» — в файле, чтобы её помнить и после перезапуска/обновления панели.
var xkwStopMark = rnDir + "/xkeen-stopped"

func xkwSetStopped(on bool) {
	if on {
		writeSecret(xkwStopMark, []byte(time.Now().Format(time.RFC3339)+"\n"))
		return
	}
	os.Remove(xkwStopMark)
}

// xkwStoppedByPanel — XKeen остановлен кнопкой в панели и с тех пор не запускался. Если xray работает
// (запустили не из панели: вручную, после перезагрузки), отметка снимается — проверка снова работает.
var xkwStoppedByPanel = func() bool {
	if _, err := os.Stat(xkwStopMark); err != nil {
		return false
	}
	if pidOf("xray") != "" {
		os.Remove(xkwStopMark)
		return false
	}
	return true
}

func xkwBusy() bool {
	xkwMu.Lock()
	defer xkwMu.Unlock()
	return xkwRunning
}
