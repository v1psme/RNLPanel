// Mihomo — отдельный компонент: туннели и подписки (как Sing-box в AWG Manager), не привязан к подписке RedNetLine.
//
// Ядро — MetaCubeX/mihomo (зеркало подписки или GitHub, sha256), ставится в /opt/sbin/rn-mihomo — своё имя,
// чтобы не путаться с mihomo самого XKeen. Свой процесс и свой каталог; конфиги XKeen не трогаются.
//
// Каждый туннель/подписка/сводная группа = провайдер прокси mihomo (файл со ссылками или URL подписки,
// разбор ссылок делает сам mihomo) + группа (select / url-test / fallback) + свой локальный вход
// mixed 127.0.0.1:12000+ + своё Proxy-соединение Keenetic на этот порт (создаётся сразу, как в AWGM).
// Порты 12000+ и API 127.0.0.1:9190 выбраны так, чтобы не пересекаться с AWGM (11000+, 1080+N, 9099)
// и XKeen (9090). Proxy-соединение считается нашим, только если оно записано в состоянии и смотрит на наш порт.
//
// Ссылки и адреса подписок — секреты: состояние в rnDir/mihomo/state.json (0600), наружу — только маска.
package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mhRepo     = "MetaCubeX/mihomo"
	mhBin      = "/opt/sbin/rn-mihomo"
	mhSvc      = "/opt/etc/init.d/S96rn-mihomo"
	mhLog      = "/opt/var/log/rn-mihomo.log"
	mhAPIAddr  = "127.0.0.1:9190"
	mhPortBase = 12000
	mhPortMax  = 12999
	mhDescPfx  = "Mihomo: "
	mhTestURL  = "https://www.gstatic.com/generate_204"

	mhSpeedGroup = "rn-speed"
	mhSpeedPort  = 9191
	mhSpeedURL   = "https://speed.cloudflare.com/__down?bytes="
)

var mhDir = func() string { return rnDir + "/mihomo" }

// MhItem — туннель (single/inline), подписка (url/file) или сводная группа (agg).
type MhItem struct {
	ID           string            `json:"id"`
	Kind         string            `json:"kind"` // single | inline | url | file | agg
	Label        string            `json:"label"`
	Links        []string          `json:"links,omitempty"` // single/inline
	URL          string            `json:"url,omitempty"`
	Path         string            `json:"path,omitempty"`
	UserAgent    string            `json:"userAgent,omitempty"`
	RefreshHours int               `json:"refreshHours,omitempty"`
	Mode         string            `json:"mode"` // select | url-test | fallback
	Filter       string            `json:"filter,omitempty"`
	Exclude      string            `json:"exclude,omitempty"`
	Uses         []string          `json:"uses,omitempty"`        // agg: id подписок
	TestURL      string            `json:"testUrl,omitempty"`     // адрес проверки задержки (автовыбор)
	IntervalSec  int               `json:"intervalSec,omitempty"` // как часто проверять (автовыбор)
	ToleranceMs  int               `json:"toleranceMs,omitempty"` // допуск: не переключаться ради выигрыша меньше N мс
	Headers      map[string]string `json:"headers,omitempty"`     // заголовки запроса подписки
	Disabled     bool              `json:"disabled,omitempty"`
	Iface        string            `json:"iface,omitempty"` // исходящий интерфейс серверов (interface-name)
	Port         int               `json:"port"`
	Proxy        string            `json:"proxy,omitempty"` // ProxyN Keenetic
	ProxyErr     string            `json:"proxyErr,omitempty"`
	Created      string            `json:"created"`
	Fetched      string            `json:"fetched,omitempty"` // file: когда скопирован
}

type mhState struct {
	Core   string    `json:"core,omitempty"` // "" | "mihomo" | "singbox"
	Secret string    `json:"secret"`
	Items  []*MhItem `json:"items"`
}

var (
	mhMu     sync.Mutex
	mhSt     mhState
	mhLoaded bool
)

func mhStatePath() string { return mhDir() + "/state.json" }

func mhLoad() {
	if mhLoaded {
		return
	}
	mhLoaded = true
	if b, err := os.ReadFile(mhStatePath()); err == nil {
		json.Unmarshal(b, &mhSt)
	}
	if mhSt.Secret == "" {
		mhSt.Secret = randHex(16)
	}
}

func mhSave() error {
	os.MkdirAll(mhDir(), 0700)
	// службы S96rn-mihomo / S96rn-singbox при старте смотрят этот файл: после перезагрузки запускается только выбранное ядро
	writeSecret(mhDir()+"/core", []byte(firstNonEmpty(mhSt.Core, "mihomo")+"\n"))
	b, _ := json.MarshalIndent(mhSt, "", " ")
	return writeSecret(mhStatePath(), b)
}

func (it *MhItem) group() string    { return "g-" + it.ID }
func (it *MhItem) provider() string { return "p-" + it.ID }
func (it *MhItem) inbound() string  { return "in-" + it.ID }

// ---------- конфиг ----------

// mhConfig — config.yaml (JSON — подмножество YAML, mihomo его читает).
func mhConfig(st mhState) ([]byte, error) {
	providers := map[string]any{}
	var groups, listeners []any
	byID := map[string]*MhItem{}
	for _, it := range st.Items {
		byID[it.ID] = it
	}
	hc := func() map[string]any {
		return map[string]any{"enable": true, "url": mhTestURL, "interval": 300, "lazy": true}
	}
	var allProv []string
	for _, it := range st.Items {
		if it.Disabled {
			continue
		}
		var use []string
		var p map[string]any
		switch it.Kind {
		case "single", "inline", "file":
			p = map[string]any{"type": "file", "path": "./providers/" + it.ID + ".txt", "health-check": hc()}
		case "url":
			p = map[string]any{"type": "http", "url": it.URL, "path": "./providers/" + it.ID + ".txt",
				"interval": max(it.RefreshHours, 0) * 3600, "health-check": hc()}
			h := map[string]any{}
			for k, v := range subHeaders(it.Headers) {
				h[k] = []string{v}
			}
			if _, ok := it.Headers["User-Agent"]; !ok && it.UserAgent != "" {
				h["User-Agent"] = []string{it.UserAgent}
			}
			if len(h) > 0 {
				p["header"] = h
			}
		case "agg":
			for _, u := range it.Uses {
				if s := byID[u]; s != nil && s.Kind != "agg" && !s.Disabled {
					use = append(use, s.provider())
				}
			}
		}
		if p != nil {
			if it.Iface != "" {
				p["override"] = map[string]any{"interface-name": it.Iface}
			}
			providers[it.provider()] = p
			use = []string{it.provider()}
			allProv = append(allProv, it.provider())
		}
		g := map[string]any{"name": it.group(), "type": it.Mode}
		if len(use) > 0 {
			g["use"] = use
		} else {
			g["proxies"] = []string{"REJECT"}
		}
		if it.Filter != "" {
			g["filter"] = it.Filter
		}
		if it.Exclude != "" {
			g["exclude-filter"] = it.Exclude
		}
		if it.Mode != "select" {
			g["url"], g["interval"], g["lazy"] = firstNonEmpty(it.TestURL, mhTestURL), cmp.Or(it.IntervalSec, 60), true
			if it.Mode == "url-test" {
				g["tolerance"] = cmp.Or(it.ToleranceMs, 50)
			}
		}
		groups = append(groups, g)
		listeners = append(listeners, map[string]any{"name": it.inbound(), "type": "mixed", "listen": "127.0.0.1",
			"port": it.Port, "udp": true, "proxy": it.group()})
	}
	// служебная группа и вход для проверки скорости: сервер выбирается панелью перед каждым замером
	if len(allProv) > 0 {
		groups = append(groups, map[string]any{"name": mhSpeedGroup, "type": "select", "use": allProv})
		listeners = append(listeners, map[string]any{"name": "in-speed", "type": "mixed", "listen": "127.0.0.1",
			"port": mhSpeedPort, "udp": false, "proxy": mhSpeedGroup})
	}
	cfg := map[string]any{
		"allow-lan": false, "bind-address": "127.0.0.1", "mode": "rule", "log-level": "info", "ipv6": false,
		"external-controller": mhAPIAddr, "secret": st.Secret,
		"profile":         map[string]any{"store-selected": true},
		"proxy-providers": providers, "proxy-groups": groups, "listeners": listeners,
		"rules": []string{"MATCH,DIRECT"},
	}
	if len(groups) == 0 {
		delete(cfg, "proxy-groups")
	}
	return json.MarshalIndent(cfg, "", " ")
}

// mhWriteFiles — файлы провайдеров со ссылками и config.yaml.
func mihomoWriteFiles(st mhState) error {
	pd := mhDir() + "/providers"
	if err := os.MkdirAll(pd, 0700); err != nil {
		return err
	}
	for _, it := range st.Items {
		if it.Kind == "single" || it.Kind == "inline" {
			if err := writeSecret(pd+"/"+it.ID+".txt", []byte(strings.Join(it.Links, "\n")+"\n")); err != nil {
				return err
			}
		}
	}
	b, err := mhConfig(st)
	if err != nil {
		return err
	}
	return writeSecret(mhDir()+"/config.yaml", b)
}

// mhCopyFile — подписка из файла на роутере: копия в каталог провайдеров (только /opt и /tmp/mnt).
func mhCopyFile(it *MhItem) error {
	p := filepath.Clean(it.Path)
	if !filepath.IsAbs(p) || !(strings.HasPrefix(p, "/opt/") || strings.HasPrefix(p, "/tmp/mnt/")) {
		return errors.New("файл подписки должен лежать в /opt/… или на USB (/tmp/mnt/…)")
	}
	st, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("файл %s: %v", p, err)
	}
	if !st.Mode().IsRegular() || st.Size() > 5<<20 {
		return errors.New("это не файл или он больше 5 МБ")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	os.MkdirAll(mhDir()+"/providers", 0700)
	if err := writeSecret(mhDir()+"/providers/"+it.ID+".txt", b); err != nil {
		return err
	}
	it.Fetched = time.Now().Format("02.01.2006 15:04")
	return nil
}

// ---------- проверка ввода ----------

var mhLinkRe = regexp.MustCompile(`^(vless|vmess|trojan|ss|ssr|hysteria2|hy2|hysteria|tuic|anytls|mieru|wireguard|wg|socks5?|http|https|snell)://\S+$`)

// mhLinks — ссылки из текста (по одной в строке, пустые и #-строки пропускаются).
func mhLinks(text string) ([]string, error) {
	var out []string
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") {
			continue
		}
		if !mhLinkRe.MatchString(l) {
			return nil, fmt.Errorf("строка %d: это не ссылка на сервер (vless://, trojan://, ss://, hysteria2://, tuic://, …)", i+1)
		}
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil, errors.New("вставьте хотя бы одну ссылку")
	}
	return out, nil
}

// mhLinkName — имя сервера из #фрагмента ссылки (для подписи туннеля).
func mhLinkName(l string) string {
	if i := strings.LastIndex(l, "#"); i >= 0 {
		if s, err := url.PathUnescape(l[i+1:]); err == nil && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	if u, err := url.Parse(l); err == nil && u.Hostname() != "" {
		return u.Scheme + " " + u.Hostname()
	}
	return "сервер"
}

func mhCheckRegex(s string) error {
	if s == "" {
		return nil
	}
	if _, err := regexp.Compile(s); err != nil {
		return fmt.Errorf("фильтр «%s»: %v", s, err)
	}
	return nil
}

func mhPublicURL(s string) error {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return errors.New("адрес подписки должен начинаться с https://")
	}
	h := u.Hostname()
	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()) {
		return errors.New("адрес подписки указывает на локальную сеть")
	}
	if h == "localhost" {
		return errors.New("адрес подписки указывает на этот роутер")
	}
	return nil
}

var mhModes = map[string]string{"select": "ручной выбор", "url-test": "автовыбор по пингу", "fallback": "резерв: первый рабочий"}

// mhFreePort — наименьший свободный порт 12000+ (не занят нашими туннелями и не слушается никем).
func mhFreePort(st mhState, listening func(int) bool) (int, error) {
	used := map[int]bool{}
	for _, it := range st.Items {
		used[it.Port] = true
	}
	for p := mhPortBase; p <= mhPortMax; p++ {
		if !used[p] && !listening(p) {
			return p, nil
		}
	}
	return 0, errors.New("нет свободных портов 12000–12999")
}

func portListening(p int) bool {
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(p), 300*time.Millisecond)
	if err == nil {
		c.Close()
		return true
	}
	return false
}

// ---------- Proxy-соединения Keenetic ----------

type ndmProxy struct{ Name, Desc, Upstream string }

var upstreamRe = regexp.MustCompile(`^proxy upstream (\S+) (\d+)$`)

// parseProxies — все ProxyN из running-config с описанием и upstream.
func parseProxies(rc string) []ndmProxy {
	var out []ndmProxy
	var cur *ndmProxy
	for _, l := range strings.Split(rc, "\n") {
		t := strings.TrimSpace(l)
		if m := ifaceRe.FindStringSubmatch(t); m != nil {
			out = append(out, ndmProxy{Name: m[1]})
			cur = &out[len(out)-1]
			continue
		}
		if t == "!" {
			cur = nil
			continue
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(t, "description ") {
			cur.Desc = strings.Trim(strings.TrimPrefix(t, "description "), `"`)
		} else if m := upstreamRe.FindStringSubmatch(t); m != nil {
			cur.Upstream = m[1] + ":" + m[2]
		}
	}
	return out
}

func freeProxyName(list []ndmProxy) string {
	used := map[string]bool{}
	for _, p := range list {
		used[p.Name] = true
	}
	for n := 0; ; n++ {
		if name := fmt.Sprintf("Proxy%d", n); !used[name] {
			return name
		}
	}
}

var descBadRe = regexp.MustCompile(`[^\p{L}\p{N} ._:()#+-]`)

func mhDesc(label string) string {
	d := strings.Join(strings.Fields(descBadRe.ReplaceAllString(label, "")), " ")
	if r := []rune(d); len(r) > 40 {
		d = string(r[:40])
	}
	if d == "" {
		d = "туннель"
	}
	return mhDescPfx + d
}

// mhEnsureProxy — создать Proxy-соединение для туннеля, если его ещё нет (или оно пропало).
func mhEnsureProxy(it *MhItem) error {
	ndmCreateMu.Lock()
	defer ndmCreateMu.Unlock()
	rc, err := ndm("show running-config")
	if err != nil {
		return errors.New("не удалось прочитать конфигурацию Keenetic")
	}
	list := parseProxies(rc)
	want := "127.0.0.1:" + strconv.Itoa(it.Port)
	for _, p := range list {
		if p.Upstream == want && (p.Name == it.Proxy || strings.HasPrefix(p.Desc, mhDescPfx)) {
			it.Proxy, it.ProxyErr = p.Name, ""
			return nil
		}
	}
	used := map[string]bool{}
	for _, p := range list {
		used[p.Name] = true
	}
	name, err := pickFreeIface("Proxy", used)
	if err != nil {
		it.ProxyErr = err.Error()
		return err
	}
	steps := []struct {
		cmd string
		opt bool
	}{
		{"interface " + name, false},
		{"interface " + name + ` description "` + mhDesc(it.Label) + `"`, false},
		{"interface " + name + " proxy protocol socks5", false},
		{"interface " + name + " proxy upstream 127.0.0.1 " + strconv.Itoa(it.Port), false},
		{"interface " + name + " proxy socks5-udp", true},
		{"interface " + name + " security-level public", true},
		{"interface " + name + " ip global auto", false},
		{"interface " + name + " up", false},
	}
	for _, s := range steps {
		if out, err := ndm(s.cmd); err != nil && !s.opt {
			ndm("no interface " + name)
			it.ProxyErr = "Keenetic не принял «" + s.cmd + "»: " + strings.TrimSpace(out)
			return errors.New(it.ProxyErr)
		}
	}
	ndm("system configuration save")
	mhClearWdMark(name) // номер мог достаться от старого соединения, выключенного сторожем
	it.Proxy, it.ProxyErr = name, ""
	go autoAddToPolicy(name)
	log.Printf("mihomo: %s created for %s (:%d)", name, it.ID, it.Port)
	return nil
}

// mhDropProxy — удалить наше Proxy-соединение (только если оно всё ещё смотрит на наш порт).
func mhDropProxy(it *MhItem) {
	if it.Proxy == "" {
		return
	}
	rc, err := ndm("show running-config")
	if err != nil {
		return
	}
	for _, p := range parseProxies(rc) {
		if p.Name == it.Proxy && p.Upstream == "127.0.0.1:"+strconv.Itoa(it.Port) {
			ndm("interface " + p.Name + " down")
			ndm("no interface " + p.Name)
			ndm("system configuration save")
			mhClearWdMark(p.Name)
			log.Printf("mihomo: %s removed (%s)", p.Name, it.ID)
		}
	}
	it.Proxy = ""
}

func mhRenameProxy(it *MhItem) {
	if it.Proxy != "" {
		ndm("interface " + it.Proxy + ` description "` + mhDesc(it.Label) + `"`)
		ndm("system configuration save")
	}
}

// ---------- процесс ----------

const mhSvcScript = `#!/bin/sh
# Mihomo для RedNetLine Panel (туннели и подписки). Цикл с перезапуском; конфиг — панель.
BIN=/opt/sbin/rn-mihomo; DIR=/opt/etc/rnkeenpanel/mihomo; LOG=/opt/var/log/rn-mihomo.log; PIDF=/var/run/rn-mihomo-loop.pid
export GOMEMLIMIT=128MiB GOGC=75
loop() {
  while :; do
    $BIN -d $DIR -f $DIR/config.yaml >>$LOG 2>&1
    logger -t rn-mihomo "exited rc=$?, restart in 10 s"
    tail -n 2000 $LOG > $LOG.tmp 2>/dev/null && mv $LOG.tmp $LOG
    sleep 10
  done
}
case "$1" in
  start)   [ -f $PIDF ] && kill -0 $(cat $PIDF) 2>/dev/null && exit 0
           [ -x $BIN ] && [ -f $DIR/config.yaml ] || { echo "no binary or config"; exit 0; }
           [ "$(cat $DIR/core 2>/dev/null)" = singbox ] && { echo "выбрано ядро SingBox — Mihomo не запускаю"; exit 0; }
           ( loop ) </dev/null >/dev/null 2>&1 & echo $! > $PIDF ;;
  stop)    [ -f $PIDF ] && kill $(cat $PIDF) 2>/dev/null; rm -f $PIDF; killall rn-mihomo 2>/dev/null ;;
  restart) $0 stop; sleep 2; $0 start ;;
  status)  pidof rn-mihomo >/dev/null && echo alive || echo dead ;;
esac
`

func mihomoService(action string) error {
	if err := os.WriteFile(mhSvc, []byte(mhSvcScript), 0755); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, mhSvc, action)
	cmd.WaitDelay = 2 * time.Second
	return cmd.Run()
}

func mihomoRunning() bool { return pidOf("rn-mihomo") != "" }

var mhVerRe = regexp.MustCompile(`v\d+\.\d+\.\d+`)

func mihomoVersion() string { return coreVersionRe(mhBin, mhVerRe, "-v") }

// coreVersionRe — версия бинарника по выводу (кэш по mtime, как coreVersion).
func coreVersionRe(bin string, re *regexp.Regexp, args ...string) string {
	st, err := os.Stat(bin)
	if err != nil {
		return ""
	}
	coreVerMu.Lock()
	defer coreVerMu.Unlock()
	if c, ok := coreVer[bin]; ok && c.mt.Equal(st.ModTime()) {
		return c.v
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	v := re.FindString(strings.SplitN(string(out), "\n", 2)[0])
	coreVer[bin] = struct {
		mt time.Time
		v  string
	}{st.ModTime(), v}
	return v
}

// mhTestConfig — `rn-mihomo -t` на готовом каталоге.
func mhTestConfig() error {
	if _, err := os.Stat(mhBin); err != nil {
		return nil // без ядра проверять нечем; проверится при установке
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, mhBin, "-t", "-d", mhDir(), "-f", mhDir()+"/config.yaml").CombinedOutput()
	if err != nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return errors.New("mihomo не принял конфиг: " + lines[len(lines)-1])
	}
	return nil
}

// mhApply — записать конфиг и применить: перечитать в работающем mihomo или запустить его.
func mihomoApply() error {
	if err := mihomoWriteFiles(mhSt); err != nil {
		return err
	}
	if err := mhTestConfig(); err != nil {
		return err
	}
	if _, err := os.Stat(mhBin); err != nil {
		return nil
	}
	if mihomoRunning() {
		b, _ := json.Marshal(map[string]string{"path": mhDir() + "/config.yaml"})
		if _, err := mhAPI("PUT", "/configs?force=true", b); err == nil {
			return nil
		}
		return mihomoService("restart")
	}
	if len(mhSt.Items) == 0 {
		return nil
	}
	return mihomoService("start")
}

// ---------- Clash API ----------

var mhHTTP = &http.Client{Timeout: 12 * time.Second}

func mhAPI(method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequest(method, "http://"+mhAPIAddr+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+mhSt.Secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	r, err := mhHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if r.StatusCode >= 300 {
		var e struct{ Message string }
		json.Unmarshal(b, &e)
		return nil, fmt.Errorf("mihomo: %d %s", r.StatusCode, e.Message)
	}
	return b, nil
}

type mhProxyInfo struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Now     string   `json:"now"`
	All     []string `json:"all"`
	History []struct {
		Delay int `json:"delay"`
	} `json:"history"`
}

func (p mhProxyInfo) delay() int {
	if n := len(p.History); n > 0 {
		return p.History[n-1].Delay
	}
	return 0
}

type mhProviderInfo struct {
	Name      string        `json:"name"`
	Proxies   []mhProxyInfo `json:"proxies"`
	UpdatedAt string        `json:"updatedAt"`
	Vehicle   string        `json:"vehicleType"`
	SubInfo   *struct {
		Upload, Download, Total, Expire int64
	} `json:"subscriptionInfo"`
}

type mhConn struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Metadata struct {
		InboundName string `json:"inboundName"`
		Type        string `json:"type"` // sing-box: «mixed/in-…»
	} `json:"metadata"`
}

// ---------- установка ----------

func mhAssetName(goarch, tag string) string {
	switch goarch {
	case "arm64":
		return "mihomo-linux-arm64-" + tag + ".gz"
	case "mipsle":
		return "mihomo-linux-mipsle-softfloat-" + tag + ".gz"
	case "mips":
		return "mihomo-linux-mips-softfloat-" + tag + ".gz"
	case "arm":
		return "mihomo-linux-armv7-" + tag + ".gz"
	}
	return ""
}

// mhRelease — одобренная версия из зеркала, иначе последняя (зеркало или GitHub).
func mhRelease(ver string) (*release, *asset, error) {
	var rel *release
	if ver != "" {
		// выбранная версия: из зеркала подписки, иначе с GitHub (только стабильные релизы)
		if rel = mirrorReleaseTag(mhRepo, ver, mhAssetName(runtime.GOARCH, ver)); rel == nil {
			r, err := ghReleaseByTag(mhRepo, ver)
			if err != nil {
				return nil, nil, err
			}
			rel = r
		}
	} else if _, pin := showOnlyVersions(mhRepo); pin != "" {
		rel = mirrorReleaseTag(mhRepo, pin, mhAssetName(runtime.GOARCH, pin))
	}
	if rel == nil {
		r, err := latestRelease(mhRepo)
		if err != nil {
			return nil, nil, err
		}
		rel = r
	}
	name := mhAssetName(runtime.GOARCH, rel.Tag)
	if name == "" {
		return nil, nil, errors.New("для этой архитектуры роутера Mihomo не предусмотрен")
	}
	a := rel.find(name)
	if a == nil {
		return nil, nil, fmt.Errorf("в релизе %s нет %s", rel.Tag, name)
	}
	return rel, a, nil
}

func mhInstall(ver string) (string, error) {
	rel, a, err := mhRelease(ver)
	if err != nil {
		return "", err
	}
	cur := mihomoVersion()
	if cur != "" && strings.TrimPrefix(cur, "v") == strings.TrimPrefix(rel.Tag, "v") {
		return "Mihomo " + cur + " уже установлен.", nil
	}
	if err := coreRoom("mihomo", coreNeedMB("mihomo", a)); err != nil {
		return "", err
	}
	sum, err := rel.sum(a)
	if err != nil {
		return "", err
	}
	tmp := mhBin + ".new"
	defer os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
	if err != nil {
		return "", err
	}
	// sha256 считается по архиву (.gz), распаковка идёт тем же потоком; при несовпадении файл удаляется
	err = download(a, sum, func(r io.Reader) error {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, io.LimitReader(zr, 200<<20)); err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, r) // дочитать архив до конца для sha256
		return err
	})
	f.Close()
	setPhase("", 0)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	out, _ := exec.CommandContext(ctx, tmp, "-v").CombinedOutput()
	cancel()
	nv := mhVerRe.FindString(string(out))
	if nv == "" {
		return "", errors.New("скачанный Mihomo не запускается на этом роутере")
	}
	// новая версия должна принять текущий конфиг — иначе оставляем установленную
	if _, err := os.Stat(mhDir() + "/config.yaml"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		out, err := exec.CommandContext(ctx, tmp, "-t", "-d", mhDir(), "-f", mhDir()+"/config.yaml").CombinedOutput()
		cancel()
		if err != nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			return "", fmt.Errorf("Mihomo %s не принял ваш конфиг — оставлена текущая версия: %s", nv, lines[len(lines)-1])
		}
	}
	was := mihomoRunning()
	if was {
		mihomoService("stop")
	}
	if err := os.Rename(tmp, mhBin); err != nil {
		return "", err
	}
	mhMu.Lock()
	mhLoad()
	err = mhWriteFiles(mhSt)
	n := len(mhSt.Items)
	mhMu.Unlock()
	if err != nil {
		return "", err
	}
	msg := "Mihomo " + nv + " установлен (" + rel.Source + ")."
	if sbActive() {
		mihomoService("status") // записать скрипт службы; сам Mihomo не запускается — выбрано другое ядро
		return msg + " Сейчас выбрано ядро SingBox — переключиться на Mihomo можно переключателем вверху.", nil
	}
	if was || n > 0 {
		if err := mihomoService("restart"); err != nil {
			return msg + " Запустить не удалось: " + err.Error(), nil
		}
		msg += " Запущен."
	} else {
		mihomoService("status") // записать init-скрипт; запуск — при первом туннеле
		msg += " Добавьте туннель или подписку."
	}
	return msg, nil
}

// mhUninstall — «Удалить ядро» (all=false): убирается только программа ядра и её служба. Proxy-соединения
// Keenetic остаются (без ядра они не подключены), а с ними их названия, места в политиках и маршрутизация
// DNS; туннели и подписки сохраняются. После повторной установки всё работает как было.
// «Удалить всё» (all=true): оба ядра, все их Proxy-соединения (вместе с местами в политиках и
// DNS-маршрутами), туннели, подписки и файлы настроек вкладки.
func mhUninstall(core string, all bool) (string, error) {
	if all {
		mhService("stop")
		mihomoService("stop")
		sbService("stop")
		mhMu.Lock()
		mhLoad()
		n := 0
		for _, it := range mhSt.Items {
			if it.Proxy != "" {
				n++
			}
			mhDropProxy(it)
		}
		for _, f := range []string{mhBin, mhSvc, sbBin, sbSvc} {
			os.Remove(f)
		}
		os.RemoveAll(mhDir())
		mhSt = mhState{}
		mhLoaded = false
		mhMu.Unlock()
		log.Printf("proxy core: удалено всё — ядра, %d Proxy-соединений, туннели и подписки", n)
		return fmt.Sprintf("Удалено всё: ядра Mihomo и SingBox, Proxy-соединения Keenetic (%d), туннели, подписки и их настройки.", n), nil
	}
	mhMu.Lock()
	mhLoad()
	active := firstNonEmpty(mhSt.Core, "mihomo")
	mhMu.Unlock()
	if core == "" {
		core = active
	}
	bin, svc, title := mhBin, mhSvc, "Mihomo"
	if core == "singbox" {
		bin, svc, title = sbBin, sbSvc, "SingBox"
	}
	if core == active {
		mhService("stop")
	}
	os.Remove(bin)
	os.Remove(svc)
	if core == active {
		return title + " удалён. Proxy-соединения Keenetic, их места в политиках и маршрутизация DNS сохранены (пока ядра нет, они не подключены); туннели и подписки тоже — после установки " + title + " всё заработает как было.", nil
	}
	return title + " удалён (он не был выбранным ядром — туннели не затронуты).", nil
}

// ---------- туннели ----------

type mhInput struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	Label        string   `json:"label"`
	Links        string   `json:"links"`
	URL          string   `json:"url"`
	Path         string   `json:"path"`
	UserAgent    string   `json:"userAgent"`
	RefreshHours *int     `json:"refreshHours"`
	Mode         string   `json:"mode"`
	Filter       string   `json:"filter"`
	Exclude      string   `json:"exclude"`
	Uses         []string `json:"uses"`
	TestURL      *string  `json:"testUrl"`
	IntervalSec  *int     `json:"intervalSec"`
	ToleranceMs  *int     `json:"toleranceMs"`
	Headers      *string  `json:"headers"` // «Имя: значение» по строкам
	Enabled      *bool    `json:"enabled"`
	Iface        *string  `json:"iface"`
}

func mhFill(it *MhItem, in mhInput, isNew bool) error {
	if l := strings.TrimSpace(in.Label); l != "" {
		it.Label = l
	}
	if in.Mode != "" {
		if _, ok := mhModes[in.Mode]; !ok {
			return errors.New("неизвестный режим")
		}
		it.Mode = in.Mode
	}
	if err := mhCheckRegex(in.Filter); err != nil {
		return err
	}
	if err := mhCheckRegex(in.Exclude); err != nil {
		return err
	}
	it.Filter, it.Exclude = strings.TrimSpace(in.Filter), strings.TrimSpace(in.Exclude)
	if in.TestURL != nil {
		u := strings.TrimSpace(*in.TestURL)
		if u != "" {
			if pu, err := url.Parse(u); err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" || pu.User != nil {
				return errors.New("адрес проверки — http(s)://… без логина и пароля")
			}
		}
		if u == mhTestURL {
			u = ""
		}
		it.TestURL = u
	}
	if in.IntervalSec != nil {
		if v := *in.IntervalSec; v != 0 && (v < 10 || v > 86400) {
			return errors.New("интервал проверки — от 10 до 86400 секунд")
		}
		it.IntervalSec = *in.IntervalSec
	}
	if in.ToleranceMs != nil {
		if v := *in.ToleranceMs; v < 0 || v > 5000 {
			return errors.New("допуск — от 0 до 5000 мс")
		}
		it.ToleranceMs = *in.ToleranceMs
	}
	if in.Iface != nil {
		f := strings.TrimSpace(*in.Iface)
		if f != "" && !mhIfaceOK(f) {
			return fmt.Errorf("интерфейса %s на роутере нет", f)
		}
		it.Iface = f
	}
	if in.Enabled != nil {
		it.Disabled = !*in.Enabled
	}
	if in.Headers != nil && it.Kind == "url" {
		h, err := mhParseHeaders(*in.Headers)
		if err != nil {
			return err
		}
		it.Headers = h
		if ua := h["User-Agent"]; ua != "" {
			it.UserAgent = ua
		}
	}
	switch it.Kind {
	case "single", "inline":
		if isNew || strings.TrimSpace(in.Links) != "" {
			links, err := mhLinks(in.Links)
			if err != nil {
				return err
			}
			if it.Kind == "single" && len(links) != 1 {
				return errors.New("один сервер — одна ссылка")
			}
			it.Links = links
		}
	case "url":
		if isNew || strings.TrimSpace(in.URL) != "" {
			if err := mhPublicURL(in.URL); err != nil {
				return err
			}
			it.URL = strings.TrimSpace(in.URL)
		}
		if ua := strings.TrimSpace(in.UserAgent); ua != "" || isNew {
			it.UserAgent = cmp.Or(ua, it.Headers["User-Agent"], "clash.meta")
		}
		if in.RefreshHours != nil {
			it.RefreshHours = min(max(*in.RefreshHours, 0), 168)
		}
	case "file":
		if isNew || strings.TrimSpace(in.Path) != "" {
			it.Path = strings.TrimSpace(in.Path)
			if err := mhCopyFile(it); err != nil {
				return err
			}
		}
	case "agg":
		if isNew || in.Uses != nil {
			var uses []string
			for _, u := range in.Uses {
				for _, s := range mhSt.Items {
					if s.ID == u && s.Kind != "agg" {
						uses = append(uses, u)
					}
				}
			}
			if len(uses) == 0 {
				return errors.New("выберите хотя бы одну подписку или группу")
			}
			it.Uses = uses
		}
	default:
		return errors.New("неизвестный тип")
	}
	if it.Label == "" {
		switch it.Kind {
		case "single":
			it.Label = mhLinkName(it.Links[0])
		case "url":
			u, _ := url.Parse(it.URL)
			it.Label = u.Hostname()
		case "file":
			it.Label = filepath.Base(it.Path)
		default:
			it.Label = "группа " + it.ID[:4]
		}
	}
	return nil
}

// mhAdd — добавить; для «одного сервера» каждая ссылка становится отдельным туннелем.
func mhAdd(in mhInput) (string, error) {
	mhMu.Lock()
	defer mhMu.Unlock()
	mhLoad()
	var batch []mhInput
	if in.Kind == "single" {
		links, err := mhLinks(in.Links)
		if err != nil {
			return "", err
		}
		for _, l := range links {
			c := in
			c.Links = l
			if len(links) > 1 {
				c.Label = ""
			}
			batch = append(batch, c)
		}
	} else {
		batch = []mhInput{in}
	}
	before := len(mhSt.Items)
	var added []*MhItem
	for _, b := range batch {
		it := &MhItem{ID: randHex(4), Kind: b.Kind, Mode: "select", RefreshHours: 24, Created: time.Now().Format("02.01.2006 15:04")}
		if it.Kind == "inline" || it.Kind == "url" || it.Kind == "file" || it.Kind == "agg" {
			it.Mode = "url-test"
		}
		if err := mhFill(it, b, true); err != nil {
			mhSt.Items = mhSt.Items[:before]
			return "", err
		}
		p, err := mhFreePort(mhSt, portListening)
		if err != nil {
			mhSt.Items = mhSt.Items[:before]
			return "", err
		}
		it.Port = p
		if sbActive() && (it.Kind == "url" || it.Kind == "file") {
			if _, err := sbFetch(it); err != nil {
				mhSt.Items = mhSt.Items[:before]
				return "", err
			}
		}
		mhSt.Items = append(mhSt.Items, it)
		added = append(added, it)
	}
	if err := mhApply(); err != nil {
		mhSt.Items = mhSt.Items[:before]
		mhWriteFiles(mhSt)
		return "", err
	}
	var msgs []string
	for _, it := range added {
		if err := mhEnsureProxy(it); err != nil {
			msgs = append(msgs, it.Label+": Proxy-соединение не создано — "+err.Error())
		} else {
			msgs = append(msgs, it.Label+" → "+it.Proxy+" (127.0.0.1:"+strconv.Itoa(it.Port)+")")
		}
	}
	mhSave()
	msg := "Добавлено: " + strings.Join(msgs, "; ") + "."
	if _, err := os.Stat(coreBin()); err != nil {
		msg += " " + coreTitle() + " ещё не установлен — туннели заработают после установки."
	} else {
		msg += " Добавьте соединение в нужную политику: «Приоритеты подключений»."
	}
	return msg, nil
}

func mhFind(id string) *MhItem {
	for _, it := range mhSt.Items {
		if it.ID == id {
			return it
		}
	}
	return nil
}

func mhEdit(in mhInput) (string, error) {
	mhMu.Lock()
	defer mhMu.Unlock()
	mhLoad()
	it := mhFind(in.ID)
	if it == nil {
		return "", errors.New("туннель не найден")
	}
	old := *it
	oldLabel := it.Label
	if err := mhFill(it, in, false); err != nil {
		*it = old
		return "", err
	}
	if sbActive() && it.Kind == "url" && (it.URL != old.URL || len(it.Headers) != len(old.Headers) || it.UserAgent != old.UserAgent) {
		if _, err := sbFetch(it); err != nil {
			*it = old
			return "", err
		}
	}
	if err := mhApply(); err != nil {
		*it = old
		mhWriteFiles(mhSt)
		return "", err
	}
	if it.Label != oldLabel {
		mhRenameProxy(it)
	}
	if it.Disabled != old.Disabled && it.Proxy != "" {
		ndm("interface " + it.Proxy + map[bool]string{true: " down", false: " up"}[it.Disabled])
		ndm("system configuration save")
		mhClearWdMark(it.Proxy)
	}
	mhSave()
	return "Сохранено.", nil
}

func mhDelete(id string) (string, error) {
	mhMu.Lock()
	defer mhMu.Unlock()
	mhLoad()
	idx := -1
	for i, it := range mhSt.Items {
		if it.ID == id {
			idx = i
		}
	}
	if idx < 0 {
		return "", errors.New("туннель не найден")
	}
	it := mhSt.Items[idx]
	for _, o := range mhSt.Items {
		if o.Kind == "agg" && o.ID != id {
			for _, u := range o.Uses {
				if u == id && len(o.Uses) == 1 {
					return "", fmt.Errorf("подписка — единственная в группе «%s»: сначала удалите группу", o.Label)
				}
			}
		}
	}
	mhSt.Items = append(mhSt.Items[:idx], mhSt.Items[idx+1:]...)
	for _, o := range mhSt.Items {
		if o.Kind == "agg" {
			var keep []string
			for _, u := range o.Uses {
				if u != id {
					keep = append(keep, u)
				}
			}
			o.Uses = keep
		}
	}
	if err := mhApply(); err != nil {
		mhSt.Items = append(mhSt.Items[:idx], append([]*MhItem{it}, mhSt.Items[idx:]...)...)
		mhWriteFiles(mhSt)
		return "", err
	}
	mhDropProxy(it) // сначала mihomo перестаёт слушать порт, потом убираем соединение (как в AWGM)
	os.Remove(mhDir() + "/providers/" + it.ID + ".txt")
	mhSave()
	if len(mhSt.Items) == 0 {
		mhService("stop")
	}
	return "Удалено: " + it.Label + ".", nil
}

func mhRefresh(id string) (string, error) {
	mhMu.Lock()
	mhLoad()
	it := mhFind(id)
	if it == nil {
		mhMu.Unlock()
		return "", errors.New("не найдено")
	}
	if it.Kind == "file" {
		if err := mhCopyFile(it); err != nil {
			mhMu.Unlock()
			return "", err
		}
		mhSave()
	}
	if it.Proxy == "" || it.ProxyErr != "" {
		mhEnsureProxy(it)
		mhSave()
	}
	prov, kind := it.provider(), it.Kind
	if sbActive() && (kind == "url" || kind == "file" || kind == "single" || kind == "inline") {
		if kind == "single" || kind == "inline" {
			defer mhMu.Unlock()
			if err := sbApply(); err != nil {
				return "", err
			}
			return fmt.Sprintf("Обновлено: серверов %d.", len(it.Links)), nil
		}
		mhMu.Unlock() // скачивание — без блокировки вкладки
		n, err := sbFetchIDs([]string{id})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Обновлено: серверов %d.", n), nil
	}
	mhMu.Unlock()
	if kind == "agg" {
		return "Группа обновляется вместе со своими подписками.", nil
	}
	if !mhRunning() {
		return "", errors.New("Mihomo не запущен")
	}
	if _, err := mhAPI("PUT", "/providers/proxies/"+url.PathEscape(prov), nil); err != nil {
		return "", fmt.Errorf("обновить не удалось: %v", err)
	}
	b, err := mhAPI("GET", "/providers/proxies/"+url.PathEscape(prov), nil)
	if err != nil {
		return "Обновлено.", nil
	}
	var p mhProviderInfo
	json.Unmarshal(b, &p)
	if len(p.Proxies) == 0 {
		return "", errors.New("обновлено, но серверов не найдено — проверьте ссылку или адрес подписки")
	}
	return fmt.Sprintf("Обновлено: серверов %d.", len(p.Proxies)), nil
}

// mhTest — замер задержки всех серверов туннеля.
func mhTest(id string) (resp, error) {
	mhMu.Lock()
	mhLoad()
	it := mhFind(id)
	mhMu.Unlock()
	if it == nil {
		return nil, errors.New("не найдено")
	}
	if !mhRunning() {
		return nil, errors.New("Mihomo не запущен")
	}
	total := 0
	if gb, err := mhAPI("GET", "/proxies/"+url.PathEscape(it.group()), nil); err == nil {
		var g mhProxyInfo
		json.Unmarshal(gb, &g)
		for _, n := range g.All {
			if n != "REJECT" {
				total++
			}
		}
	}
	var m map[string]int
	if sbActive() {
		var err error
		if m, err = sbGroupDelay(it.group(), firstNonEmpty(it.TestURL, mhTestURL)); err != nil {
			return nil, err
		}
	} else {
		b, err := mhAPI("GET", "/group/"+url.PathEscape(it.group())+"/delay?timeout=5000&url="+url.QueryEscape(firstNonEmpty(it.TestURL, mhTestURL)), nil)
		if err != nil {
			if total > 0 && strings.Contains(err.Error(), "504") {
				return resp{"message": fmt.Sprintf("Ни один из %d серверов не ответил.", total)}, nil
			}
			return nil, err
		}
		json.Unmarshal(b, &m) // mihomo возвращает только ответившие серверы
	}
	ok, best, bestName := 0, 0, ""
	for n, d := range m {
		if d > 0 {
			ok++
			if best == 0 || d < best {
				best, bestName = d, n
			}
		}
	}
	total = max(total, len(m))
	if ok == 0 {
		return resp{"message": fmt.Sprintf("Ни один из %d серверов не ответил.", total)}, nil
	}
	return resp{"message": fmt.Sprintf("Отвечают %d из %d, быстрейший — %s: %d мс.", ok, total, bestName, best)}, nil
}

func mhSelect(id, name string) error {
	mhMu.Lock()
	mhLoad()
	it := mhFind(id)
	mhMu.Unlock()
	if it == nil {
		return errors.New("не найдено")
	}
	if it.Mode != "select" {
		return errors.New("в автоматическом режиме сервер выбирается сам — переключите режим на «ручной выбор»")
	}
	b, _ := json.Marshal(map[string]string{"name": name})
	_, err := mhAPI("PUT", "/proxies/"+url.PathEscape(it.group()), b)
	return err
}

// ---------- состояние для панели ----------

func mhStatus() resp {
	mhMu.Lock()
	mhLoad()
	items := make([]MhItem, len(mhSt.Items))
	for i, it := range mhSt.Items {
		items[i] = *it
	}
	mhMu.Unlock()

	_, installed := os.Stat(coreBin())
	_, mhInst := os.Stat(mhBin)
	_, sbInst := os.Stat(sbBin)
	st := resp{"installed": installed == nil, "running": mhRunning(), "version": mhVersion(),
		"core": firstNonEmpty(mhSt.Core, "mihomo"), "coreTitle": coreTitle(),
		"cores":     resp{"mihomo": resp{"installed": mhInst == nil, "version": mihomoVersion(), "sizeMB": fileMB(mhBin)}, "singbox": resp{"installed": sbInst == nil, "version": sbVersion(), "sizeMB": fileMB(sbBin)}},
		"optFreeMB": optFreeMB(),
		"apiPort":   mhAPIAddr, "portBase": mhPortBase}
	cu := cachedClientUpdates()
	st["latest"], st["pinned"], st["versions"] = cu.Mihomo, cu.MihomoPinned, cu.MihomoVersions
	if sbActive() {
		st["latest"], st["pinned"], st["versions"] = cu.Singbox, cu.SingboxPinned, cu.SingboxVersions
	}
	if pid := pidOf(map[bool]string{true: "rn-singbox", false: "rn-mihomo"}[sbActive()]); pid != "" {
		st["rssMB"] = rssMB(pid)
	}
	var proxies map[string]mhProxyInfo
	var providers map[string]mhProviderInfo
	traffic := map[string][2]int64{}
	if st["running"] == true {
		if b, err := mhAPI("GET", "/proxies", nil); err == nil {
			var j struct{ Proxies map[string]mhProxyInfo }
			json.Unmarshal(b, &j)
			proxies = j.Proxies
		}
		if b, err := mhAPI("GET", "/providers/proxies", nil); err == nil && !sbActive() {
			var j struct{ Providers map[string]mhProviderInfo }
			json.Unmarshal(b, &j)
			providers = j.Providers
		}
		if b, err := mhAPI("GET", "/connections", nil); err == nil {
			var j struct {
				DownloadTotal, UploadTotal int64
				Connections                []mhConn
			}
			json.Unmarshal(b, &j)
			st["downloadTotal"], st["uploadTotal"] = j.DownloadTotal, j.UploadTotal
			for _, c := range j.Connections {
				in := c.Metadata.InboundName
				if in == "" {
					if _, tag, ok := strings.Cut(c.Metadata.Type, "/"); ok {
						in = tag
					}
				}
				t := traffic[in]
				traffic[in] = [2]int64{t[0] + c.Download, t[1] + c.Upload}
			}
			st["connections"] = len(j.Connections)
		}
	}
	// серверы из провайдеров в /proxies не попадают — тип и задержку берём у провайдеров
	for _, pv := range providers {
		for _, p := range pv.Proxies {
			if proxies == nil {
				proxies = map[string]mhProxyInfo{}
			}
			if _, ok := proxies[p.Name]; !ok {
				proxies[p.Name] = p
			}
		}
	}
	job, spd := mhSpeedState()
	st["speedJob"], st["ifaces"] = job, mhIfaces()
	var out []resp
	for _, it := range items {
		r := resp{"id": it.ID, "kind": it.Kind, "label": it.Label, "mode": it.Mode, "modeName": mhModes[it.Mode],
			"testUrl": firstNonEmpty(it.TestURL, mhTestURL), "intervalSec": cmp.Or(it.IntervalSec, 60), "toleranceMs": cmp.Or(it.ToleranceMs, 50),
			"enabled": !it.Disabled, "iface": it.Iface, "headers": mhHeaderNames(it.Headers),
			"port": it.Port, "proxy": it.Proxy, "proxyErr": it.ProxyErr, "created": it.Created,
			"filter": it.Filter, "exclude": it.Exclude, "uses": it.Uses}
		switch it.Kind {
		case "url":
			r["url"], r["refreshHours"], r["userAgent"] = it.URL, it.RefreshHours, it.UserAgent
		case "file":
			r["path"], r["fetched"] = it.Path, it.Fetched
		case "single", "inline":
			r["links"] = len(it.Links)
		}
		if g, ok := proxies[it.group()]; ok {
			r["now"] = g.Now
			var members []resp
			for _, n := range g.All {
				if n == "REJECT" {
					continue
				}
				p := proxies[n]
				m := resp{"name": n, "type": p.Type, "delay": p.delay()}
				if sr, ok := spd[n]; ok {
					m["speed"] = sr
				}
				members = append(members, m)
			}
			r["members"] = members
			if cur, ok := proxies[g.Now]; ok {
				r["nowType"], r["delay"] = cur.Type, cur.delay()
			}
		}
		if sbActive() {
			if t, err := time.ParseInLocation("02.01.2006 15:04", it.Fetched, time.Local); err == nil {
				r["updatedAt"] = t.Format(time.RFC3339)
			}
			if n := sbNotes[it.ID]; n != "" {
				r["note"] = n
			}
		}
		if p, ok := providers[it.provider()]; ok {
			r["updatedAt"] = p.UpdatedAt
			if p.SubInfo != nil && (p.SubInfo.Total > 0 || p.SubInfo.Expire > 0) {
				r["subInfo"] = p.SubInfo
			}
		}
		t := traffic[it.inbound()]
		r["download"], r["upload"] = t[0], t[1]
		out = append(out, r)
	}
	st["items"] = out
	return st
}

// mhBoot — при старте панели: если Mihomo установлен и есть туннели — конфиг на месте и процесс запущен,
// пропавшие Proxy-соединения создаются заново.
func mhBoot() {
	mhMu.Lock()
	defer mhMu.Unlock()
	mhLoad()
	// свежие скрипты обеих служб и отметка выбранного ядра — чтобы после перезагрузки стартовало только оно
	if _, err := os.Stat(mhBin); err == nil {
		os.WriteFile(mhSvc, []byte(mhSvcScript), 0755)
	}
	if _, err := os.Stat(sbBin); err == nil {
		os.WriteFile(sbSvc, []byte(sbSvcScript), 0755)
	}
	if len(mhSt.Items) > 0 || mhSt.Core != "" {
		writeSecret(mhDir()+"/core", []byte(firstNonEmpty(mhSt.Core, "mihomo")+"\n"))
	}
	if _, err := os.Stat(coreBin()); err != nil || len(mhSt.Items) == 0 {
		return
	}
	mhWriteFiles(mhSt)
	if !mhRunning() {
		mhService("start")
	}
	changed := false
	for _, it := range mhSt.Items {
		before := it.Proxy
		mhEnsureProxy(it)
		changed = changed || before != it.Proxy
	}
	if changed {
		mhSave()
	}
}

// handleMihomo — /api/mihomo/*.
func handleMihomo(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/api/mihomo")
	if r.Method == http.MethodGet && sub == "" {
		jsonOut(w, 200, mhStatus())
		return
	}
	if r.Method != http.MethodPost {
		jsonOut(w, 405, resp{"error": "нужен POST"})
		return
	}
	var in struct {
		mhInput
		Action  string `json:"action"`
		All     bool   `json:"all"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Core    string `json:"core"`
		Size    int    `json:"size"`
		InPlace bool   `json:"inPlace"`
	}
	if err := readJSON(r, &in); err != nil {
		jsonOut(w, 400, resp{"error": "неверный запрос"})
		return
	}
	var msg string
	var err error
	switch sub {
	case "":
		switch in.Action {
		case "install", "update":
			mu.Lock()
			core := in.Core
			if core == "" {
				core = map[bool]string{true: "singbox", false: "mihomo"}[sbActive()]
			}
			if in.InPlace {
				msg, err = coreReinstall(core, in.Version)
			} else if core == "singbox" {
				msg, err = sbInstall(in.Version)
			} else {
				msg, err = mhInstall(in.Version)
			}
			mu.Unlock()
			var nr errCoreNoRoom
			if errors.As(err, &nr) {
				jsonOut(w, 409, resp{"error": err.Error(), "inPlace": true, "free": nr.free, "need": nr.need})
				return
			}
		case "replace":
			mu.Lock()
			msg, err = mhReplaceCore(in.Core)
			mu.Unlock()
		case "uninstall":
			mu.Lock()
			msg, err = mhUninstall(in.Core, in.All)
			mu.Unlock()
		case "core":
			msg, err = mhSwitchCore(in.Core)
		case "start", "stop", "restart":
			mhMu.Lock()
			mhLoad()
			if in.Action != "stop" {
				err = mhWriteFiles(mhSt)
			}
			mhMu.Unlock()
			if err == nil {
				err = mhService(in.Action)
			}
			msg = coreTitle() + map[string]string{"start": " запущен.", "stop": " остановлен.", "restart": " перезапущен."}[in.Action]
		default:
			err = errors.New("неизвестное действие")
		}
	case "/add":
		msg, err = mhAdd(in.mhInput)
	case "/edit":
		msg, err = mhEdit(in.mhInput)
	case "/delete":
		msg, err = mhDelete(in.ID)
	case "/refresh":
		msg, err = mhRefresh(in.ID)
	case "/reveal": // полный адрес подписки — по кнопке «Показать» в окне «Изменить» (в списке он замаскирован)
		mhMu.Lock()
		mhLoad()
		u := ""
		if it := mhFind(in.ID); it != nil && it.Kind == "url" {
			u = it.URL
		}
		mhMu.Unlock()
		if u == "" {
			jsonOut(w, 404, resp{"error": "подписка не найдена"})
			return
		}
		log.Printf("mihomo: адрес подписки %s показан для %s", in.ID, clientIP(r))
		w.Header().Set("Cache-Control", "no-store")
		jsonOut(w, 200, resp{"ok": true, "url": u})
		return
	case "/test":
		var out resp
		if out, err = mhTest(in.ID); err == nil {
			jsonOut(w, 200, out)
			return
		}
	case "/speed":
		if in.Action == "stop" {
			mhSpeedStop()
			msg = "Останавливаю проверку скорости…"
			break
		}
		if err = mhSpeedStart(in.ID, in.Name, in.Size); err == nil {
			msg = "Проверка скорости начата."
		}
	case "/select":
		if err = mhSelect(in.ID, in.Name); err == nil {
			msg = "Выбран " + in.Name + "."
		}
	default:
		jsonOut(w, 404, resp{"error": "нет такого действия"})
		return
	}
	if err != nil {
		jsonOut(w, 400, resp{"error": err.Error()})
		return
	}
	log.Printf("mihomo %s%s from %s", sub, in.Action, clientIP(r))
	jsonOut(w, 200, resp{"ok": true, "message": msg})
}

func newReq(u, secret string) (*http.Request, error) {
	req, err := http.NewRequest("GET", u, nil)
	if err == nil {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	return req, err
}

var hdrNameRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// mhParseHeaders — «Имя: значение» по строкам; служебные заголовки отбрасываются.
func mhParseHeaders(text string) (map[string]string, error) {
	if strings.TrimSpace(text) == "-" { // «-» — убрать все заголовки
		return nil, nil
	}
	h := map[string]string{}
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || !hdrNameRe.MatchString(k) || v == "" || strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("заголовок, строка %d: нужно «Имя: значение»", i+1)
		}
		switch strings.ToLower(k) {
		case "host", "content-length", "connection", "transfer-encoding":
			continue
		}
		h[http.CanonicalHeaderKey(k)] = v
		if len(h) > 20 {
			return nil, errors.New("заголовков больше 20")
		}
	}
	if len(h) == 0 {
		return nil, nil
	}
	return h, nil
}

var ifaceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func mhIfaceOK(n string) bool {
	if !ifaceNameRe.MatchString(n) {
		return false
	}
	_, err := os.Stat("/sys/class/net/" + n)
	return err == nil
}

// mhIfaces — интерфейсы роутера для выбора исходящего (кроме lo и туннелей Proxy t2sN).
func mhIfaces() []string {
	ents, _ := os.ReadDir("/sys/class/net")
	var out []string
	for _, e := range ents {
		n := e.Name()
		if n == "lo" || strings.HasPrefix(n, "t2s") || strings.HasPrefix(n, "ifb") || !ifaceNameRe.MatchString(n) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// ---------- проверка скорости ----------

type mhSpeedRes struct {
	Kbps int    `json:"kbps"`
	Ms   int64  `json:"ms,omitempty"` // время до первого байта
	Err  string `json:"err,omitempty"`
	At   string `json:"at"`
}

type mhSpeedJob struct {
	Running bool   `json:"running"`
	ID      string `json:"id,omitempty"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Current string `json:"current,omitempty"`
	Size    int    `json:"size,omitempty"`
}

var (
	spMu   sync.Mutex
	spJob  mhSpeedJob
	spStop bool
	spRes  = map[string]mhSpeedRes{}
)

var mhSpeedSizes = map[int]bool{131072: true, 1048576: true, 4194304: true}

// mhSpeedStart — замер скорости серверов туннеля (name — один сервер, иначе все по очереди) фоном.
func mhSpeedStart(id, name string, size int) error {
	if !mhSpeedSizes[size] {
		size = 1048576
	}
	if !mhRunning() {
		return errors.New("Mihomo не запущен")
	}
	mhMu.Lock()
	mhLoad()
	it := mhFind(id)
	mhMu.Unlock()
	if it == nil {
		return errors.New("не найдено")
	}
	b, err := mhAPI("GET", "/proxies/"+url.PathEscape(it.group()), nil)
	if err != nil {
		return err
	}
	var g mhProxyInfo
	json.Unmarshal(b, &g)
	var names []string
	for _, n := range g.All {
		if n != "REJECT" && (name == "" || n == name) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return errors.New("серверов для проверки нет")
	}
	spMu.Lock()
	if spJob.Running {
		spMu.Unlock()
		return errors.New("уже идёт проверка скорости")
	}
	spJob, spStop = mhSpeedJob{Running: true, ID: id, Total: len(names), Size: size}, false
	spMu.Unlock()
	go func() {
		for i, n := range names {
			spMu.Lock()
			if spStop {
				spMu.Unlock()
				break
			}
			spJob.Current, spJob.Done = n, i
			spMu.Unlock()
			r := mhSpeedOne(n, size)
			spMu.Lock()
			spRes[n] = r
			spJob.Done = i + 1
			spMu.Unlock()
		}
		spMu.Lock()
		spJob.Running, spJob.Current = false, ""
		spMu.Unlock()
	}()
	return nil
}

func mhSpeedStop() {
	spMu.Lock()
	spStop = true
	spMu.Unlock()
}

// mhSpeedOne — выбрать сервер в служебной группе и скачать тестовый файл через её вход.
func mhSpeedOne(name string, size int) mhSpeedRes {
	r := mhSpeedRes{At: time.Now().Format("15:04")}
	body, _ := json.Marshal(map[string]string{"name": name})
	if _, err := mhAPI("PUT", "/proxies/"+mhSpeedGroup, body); err != nil {
		r.Err = "сервер не найден — обновите список"
		return r
	}
	c := speedClient("127.0.0.1:" + strconv.Itoa(mhSpeedPort))
	c.Timeout = 20 * time.Second
	t0 := time.Now()
	resp, err := c.Get(mhSpeedURL + strconv.Itoa(size))
	if err != nil {
		r.Err = speedErr(err)
		return r
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		r.Err = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return r
	}
	t1 := time.Now()
	r.Ms = t1.Sub(t0).Milliseconds()
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, int64(size)+1024))
	el := time.Since(t1)
	if err != nil && n < int64(size)/2 {
		r.Err = speedErr(err)
		return r
	}
	if el < 20*time.Millisecond {
		el = 20 * time.Millisecond
	}
	r.Kbps = int(float64(n*8) / el.Seconds() / 1000)
	return r
}

func mhSpeedState() (mhSpeedJob, map[string]mhSpeedRes) {
	spMu.Lock()
	defer spMu.Unlock()
	m := make(map[string]mhSpeedRes, len(spRes))
	for k, v := range spRes {
		m[k] = v
	}
	return spJob, m
}

// mhHeaderNames — только имена заголовков (значения могут быть токенами).
func mhHeaderNames(h map[string]string) []string {
	var out []string
	for k := range h {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// speedErr — причина сбоя замера по-русски (без адреса тестового файла).
func speedErr(err error) string {
	e := err.Error()
	switch {
	case strings.Contains(e, "EOF"), strings.Contains(e, "connection reset"):
		return "сервер недоступен или оборвал соединение"
	case strings.Contains(e, "Timeout"), strings.Contains(e, "deadline"):
		return "нет ответа за 20 с"
	case strings.Contains(e, "refused"):
		return "Mihomo не принял соединение"
	}
	return shortErr(err)
}

// mhClearWdMark — убрать отметку proxy-watchdog «выключено сторожем» для нашего ProxyN, когда панель сама
// включает/выключает/создаёт/удаляет его: иначе сторож сочтёт выключенное панелью своим и включит обратно.
// Только для соединений Mihomo; остальное в каталоге отметок не трогается.
var proxyNameRe = regexp.MustCompile(`^Proxy\d+$`)

func mhClearWdMark(name string) {
	if proxyNameRe.MatchString(name) {
		os.Remove(pwMarks + "/" + name + ".down")
	}
}
