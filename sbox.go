// SingBox (awgm-box — сборка sing-box из AWG Manager) как второе ядро вкладки туннелей и подписок.
//
// Туннели, подписки и группы — общие с Mihomo (mhState.Items); работает одно выбранное ядро (mhState.Core).
// Отличие: sing-box сам ссылки и подписки не разбирает — это делает панель (internal/vlink, перенесён из
// AWGM, MIT): ссылки и тело подписки превращаются в outbound'ы, на каждый туннель — группа selector/urltest,
// свой вход mixed 127.0.0.1:12000+ и своё Proxy-соединение Keenetic (как у Mihomo). Clash API sing-box на
// том же 127.0.0.1:9190 — проверка задержки, выбор сервера, трафик и проверка скорости работают одинаково.
// Зачем: XHTTP-клиент Mihomo 1.19.35 зависает после нескольких соединений, awgm-box такие серверы держит.
package main

import (
	"bytes"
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
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"masterdns-ui/internal/vlink"
)

const (
	sbRepo = "hoaxisr/awgm-box"
	sbBin  = "/opt/sbin/rn-singbox"
	sbSvc  = "/opt/etc/init.d/S96rn-singbox"
	sbLog  = "/opt/var/log/rn-singbox.log"
)

func sbActive() bool { return mhSt.Core == "singbox" }

// coreBin — бинарник выбранного ядра.
func coreBin() string {
	if sbActive() {
		return sbBin
	}
	return mhBin
}

func coreTitle() string {
	if sbActive() {
		return "SingBox"
	}
	return "Mihomo"
}

// ---------- диспетчеры (общий код вкладки зовёт их, не зная ядра) ----------

func mhService(action string) error {
	if sbActive() {
		return sbService(action)
	}
	return mihomoService(action)
}

func mhRunning() bool {
	if sbActive() {
		return pidOf("rn-singbox") != ""
	}
	return mihomoRunning()
}

func mhVersion() string {
	if sbActive() {
		return sbVersion()
	}
	return mihomoVersion()
}

func mhWriteFiles(st mhState) error {
	var ports []int
	for _, it := range st.Items {
		if !it.Disabled && it.Port > 0 {
			ports = append(ports, it.Port)
		}
	}
	sbTunnelPorts.Store(&ports)
	if st.Core == "singbox" {
		return sbWriteFiles(st)
	}
	return mihomoWriteFiles(st)
}

func mhApply() error {
	if sbActive() {
		return sbApply()
	}
	return mihomoApply()
}

// ---------- процесс ----------

const sbSvcScript = `#!/bin/sh
# SingBox (awgm-box) для RedNetLine Panel: туннели и подписки. Цикл с перезапуском; конфиг — панель.
BIN=/opt/sbin/rn-singbox; DIR=/opt/etc/rnkeenpanel/mihomo; LOG=/opt/var/log/rn-singbox.log; PIDF=/var/run/rn-singbox-loop.pid
export GOMEMLIMIT=128MiB GOGC=75
loop() {
  while :; do
    $BIN run -c $DIR/singbox.json -D $DIR >>$LOG 2>&1
    logger -t rn-singbox "exited rc=$?, restart in 10 s"
    tail -n 2000 $LOG > $LOG.tmp 2>/dev/null && mv $LOG.tmp $LOG
    sleep 10
  done
}
case "$1" in
  start)   [ -f $PIDF ] && kill -0 $(cat $PIDF) 2>/dev/null && exit 0
           [ -x $BIN ] && [ -f $DIR/singbox.json ] || { echo "no binary or config"; exit 0; }
           [ "$(cat $DIR/core 2>/dev/null)" = singbox ] || { echo "выбрано ядро Mihomo — SingBox не запускаю"; exit 0; }
           ( loop ) </dev/null >/dev/null 2>&1 & echo $! > $PIDF ;;
  stop)    [ -f $PIDF ] && kill $(cat $PIDF) 2>/dev/null; rm -f $PIDF; killall rn-singbox 2>/dev/null ;;
  restart) $0 stop; sleep 2; $0 start ;;
  reload)  killall -HUP rn-singbox 2>/dev/null ;;
  status)  pidof rn-singbox >/dev/null && echo alive || echo dead ;;
esac
`

func sbService(action string) error {
	if err := os.WriteFile(sbSvc, []byte(sbSvcScript), 0755); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sbSvc, action)
	cmd.WaitDelay = 2 * time.Second
	return cmd.Run()
}

// sbVersion — «51» из «awgm-box version 51» (номер сборки awgm-box).
func sbVersion() string {
	v := coreVersionRe(sbBin, regexp.MustCompile(`version\s+\S+`), "version")
	return strings.TrimSpace(strings.TrimPrefix(v, "version"))
}

// ---------- члены туннеля: outbound'ы sing-box ----------

type sbMember struct {
	Tag      string
	Label    string
	Outbound map[string]any
}

// sbParseBody — тело подписки или список ссылок → outbound'ы (форматы как в AWGM: Clash YAML, sing-box JSON,
// Xray JSON, base64/обычный список ссылок).
func sbParseBody(body []byte) ([]vlink.ParsedOutbound, string) {
	body = bytes.TrimSpace(body)
	var res vlink.BatchResult
	switch {
	case vlink.IsClashYAML(body):
		res = vlink.ParseClashBody(body)
	case vlink.IsSingboxJSON(body):
		res = vlink.ParseSingboxBody(body)
	case vlink.IsXrayJSON(body):
		res = vlink.ParseXrayBody(body)
	default:
		text := body
		if dec, ok := vlink.DoubleDecode(body); ok && bytes.Contains(dec, []byte("://")) {
			text = dec
		}
		var lines []string
		for _, l := range strings.Split(string(text), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				lines = append(lines, l)
			}
		}
		res = vlink.ParseBatch(lines)
	}
	note := ""
	if n := len(res.Errors) + res.SkippedVmess + res.SkippedUnsupp; n > 0 {
		// причины без самих ссылок (в них ключи)
		why := map[string]int{}
		if res.SkippedVmess > 0 {
			why["vmess не поддерживается"] += res.SkippedVmess
		}
		if res.SkippedUnsupp > 0 {
			why["неподдерживаемый тип"] += res.SkippedUnsupp
		}
		for _, e := range res.Errors {
			m := e.Message
			switch {
			case e.Scheme == "vpn":
				m = "vpn:// (AmneziaWG для приложения Amnezia) — не поддерживается"
			case e.Scheme != "":
				m = e.Scheme + ": " + m
			}
			if i := strings.Index(m, "\n"); i > 0 {
				m = m[:i]
			}
			why[shorten(m, 60)]++
		}
		var parts []string
		for k, v := range why {
			parts = append(parts, fmt.Sprintf("%s ×%d", k, v))
		}
		sort.Strings(parts)
		note = fmt.Sprintf("пропущено записей: %d (%s)", n, strings.Join(parts, "; "))
	}
	return res.Outbounds, note
}

// sbItemMembers — серверы туннеля (без групп-сводок).
func sbItemMembers(it *MhItem) ([]vlink.ParsedOutbound, string, error) {
	switch it.Kind {
	case "single", "inline":
		out, note := sbParseBody([]byte(strings.Join(it.Links, "\n")))
		return out, note, nil
	case "url", "file":
		b, err := os.ReadFile(mhDir() + "/providers/" + it.ID + ".txt")
		if err != nil {
			return nil, "", errors.New("подписка ещё не загружена — «Обновить»")
		}
		out, note := sbParseBody(b)
		return out, note, nil
	}
	return nil, "", nil
}

func sbFilter(list []vlink.ParsedOutbound, inc, exc string) []vlink.ParsedOutbound {
	var ri, re *regexp.Regexp
	if inc != "" {
		ri, _ = regexp.Compile(inc)
	}
	if exc != "" {
		re, _ = regexp.Compile(exc)
	}
	var out []vlink.ParsedOutbound
	for _, p := range list {
		name := firstNonEmpty(p.Label, p.Tag)
		if ri != nil && !ri.MatchString(name) {
			continue
		}
		if re != nil && re.MatchString(name) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// sbConfig — singbox.json для всех туннелей. Теги серверов — их названия (как в Mihomo), повторы с « #2».
func sbConfig(st mhState) ([]byte, map[string]string, error) {
	notes := map[string]string{}
	used := map[string]bool{"direct": true}
	var outbounds, inbounds, rules []any
	memberTags := map[string][]string{} // id → теги серверов
	uniq := func(name string) string {
		name = strings.TrimSpace(name)
		if name == "" {
			name = "server"
		}
		t := name
		for n := 2; used[t]; n++ {
			t = fmt.Sprintf("%s #%d", name, n)
		}
		used[t] = true
		return t
	}
	addMembers := func(it *MhItem, list []vlink.ParsedOutbound) []string {
		var tags []string
		for _, p := range list {
			var o map[string]any
			if json.Unmarshal(p.Outbound, &o) != nil {
				continue
			}
			tag := uniq(firstNonEmpty(p.Label, p.Tag))
			o["tag"] = tag
			if it.Iface != "" {
				o["bind_interface"] = it.Iface
			}
			outbounds = append(outbounds, o)
			tags = append(tags, tag)
		}
		return tags
	}
	byID := map[string]*MhItem{}
	for _, it := range st.Items {
		byID[it.ID] = it
	}
	// сначала серверы обычных туннелей и подписок
	for _, it := range st.Items {
		if it.Disabled || it.Kind == "agg" {
			continue
		}
		list, note, err := sbItemMembers(it)
		if err != nil {
			notes[it.ID] = err.Error()
		} else if note != "" {
			notes[it.ID] = note
		}
		memberTags[it.ID] = addMembers(it, sbFilter(list, it.Filter, it.Exclude))
	}
	var allTags []string
	for _, it := range st.Items {
		allTags = append(allTags, memberTags[it.ID]...)
	}
	// сводные группы — по тегам своих подписок, с собственным фильтром
	for _, it := range st.Items {
		if it.Disabled || it.Kind != "agg" {
			continue
		}
		var tags []string
		var ri, re *regexp.Regexp
		if it.Filter != "" {
			ri, _ = regexp.Compile(it.Filter)
		}
		if it.Exclude != "" {
			re, _ = regexp.Compile(it.Exclude)
		}
		for _, u := range it.Uses {
			for _, t := range memberTags[u] {
				if (ri == nil || ri.MatchString(t)) && (re == nil || !re.MatchString(t)) {
					tags = append(tags, t)
				}
			}
		}
		memberTags[it.ID] = tags
	}
	for _, it := range st.Items {
		if it.Disabled {
			continue
		}
		inbounds = append(inbounds, map[string]any{"type": "mixed", "tag": it.inbound(), "listen": "127.0.0.1", "listen_port": it.Port})
		tags := memberTags[it.ID]
		if len(tags) == 0 {
			rules = append(rules, map[string]any{"inbound": it.inbound(), "action": "reject"})
			continue
		}
		var g map[string]any
		if it.Mode == "select" {
			g = map[string]any{"type": "selector", "tag": it.group(), "outbounds": tags, "default": tags[0], "interrupt_exist_connections": false}
		} else {
			// у sing-box нет отдельного fallback — оба автоматических режима через urltest
			g = map[string]any{"type": "urltest", "tag": it.group(), "outbounds": tags, "url": firstNonEmpty(it.TestURL, mhTestURL),
				"interval": fmt.Sprintf("%ds", max(it.IntervalSec, 60)), "tolerance": max(it.ToleranceMs, 50)}
		}
		outbounds = append(outbounds, g)
		rules = append(rules, map[string]any{"inbound": it.inbound(), "outbound": it.group()})
	}
	if len(allTags) > 0 {
		outbounds = append(outbounds, map[string]any{"type": "selector", "tag": mhSpeedGroup, "outbounds": allTags, "default": allTags[0]})
		inbounds = append(inbounds, map[string]any{"type": "mixed", "tag": "in-speed", "listen": "127.0.0.1", "listen_port": mhSpeedPort})
		rules = append(rules, map[string]any{"inbound": "in-speed", "outbound": mhSpeedGroup})
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})
	cfg := map[string]any{
		"log": map[string]any{"level": "warn", "timestamp": true},
		"dns": map[string]any{"servers": []any{map[string]any{"type": "local", "tag": "local"}}},
		"experimental": map[string]any{
			"clash_api":  map[string]any{"external_controller": mhAPIAddr, "secret": st.Secret},
			"cache_file": map[string]any{"enabled": true, "path": mhDir() + "/singbox-cache.db"},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     map[string]any{"rules": rules, "final": "direct", "default_domain_resolver": "local"},
	}
	b, err := json.MarshalIndent(cfg, "", " ")
	return b, notes, err
}

var (
	sbNotes   = map[string]string{}
	sbFetched = map[string]string{}
)

func sbWriteFiles(st mhState) error {
	pd := mhDir() + "/providers"
	if err := os.MkdirAll(pd, 0700); err != nil {
		return err
	}
	b, notes, err := sbConfig(st)
	if err != nil {
		return err
	}
	sbNotes = notes
	return writeSecret(mhDir()+"/singbox.json", b)
}

func sbCheck() error {
	if _, err := os.Stat(sbBin); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, sbBin, "check", "-c", mhDir()+"/singbox.json", "-D", mhDir()).CombinedOutput()
	if err != nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return errors.New("SingBox не принял конфиг: " + lines[len(lines)-1])
	}
	return nil
}

func sbApply() error {
	if err := sbWriteFiles(mhSt); err != nil {
		return err
	}
	if err := sbCheck(); err != nil {
		return err
	}
	if _, err := os.Stat(sbBin); err != nil {
		return nil
	}
	if pidOf("rn-singbox") != "" {
		// SIGHUP — sing-box перечитывает конфиг без перезапуска процесса
		if pid, _ := strconv.Atoi(pidOf("rn-singbox")); pid > 0 {
			if syscall.Kill(pid, syscall.SIGHUP) == nil {
				return nil
			}
		}
		return sbService("restart")
	}
	if len(mhSt.Items) == 0 {
		return nil
	}
	return sbService("start")
}

// sbFetch — загрузить подписку по URL (заголовки как у туннеля) в providers/<id>.txt.
func sbFetch(it *MhItem) (int, error) {
	if it.Kind == "file" {
		if err := mhCopyFile(it); err != nil {
			return 0, err
		}
	} else {
		if err := mhPublicURL(it.URL); err != nil {
			return 0, err
		}
		req, err := http.NewRequest("GET", it.URL, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("User-Agent", firstNonEmpty(it.UserAgent, "sing-box/1.12"))
		for k, v := range subHeaders(it.Headers) {
			req.Header.Set(k, v)
		}
		r, via, err := sbGet(req, it.Port)
		if err != nil {
			return 0, fmt.Errorf("подписка недоступна: %s", shortErr(err))
		}
		defer r.Body.Close()
		if via != "" {
			log.Printf("singbox: подписка %s скачана через %s (напрямую недоступна)", it.ID, via)
		}
		if r.StatusCode >= 400 {
			return 0, fmt.Errorf("подписка ответила HTTP %d", r.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, 5<<20))
		if err != nil {
			return 0, err
		}
		list, _ := sbParseBody(b)
		if len(list) == 0 {
			return 0, errors.New("в ответе подписки нет серверов — проверьте адрес и заголовки (User-Agent)")
		}
		if err := writeSecret(mhDir()+"/providers/"+it.ID+".txt", b); err != nil {
			return 0, err
		}
		it.Fetched = time.Now().Format("02.01.2006 15:04")
	}
	b, _ := os.ReadFile(mhDir() + "/providers/" + it.ID + ".txt")
	list, _ := sbParseBody(b)
	return len(list), nil
}

// sbRefreshLoop — подписки по расписанию (у Mihomo это делает он сам).
func sbRefreshLoop() {
	for {
		time.Sleep(10 * time.Minute)
		mhMu.Lock()
		mhLoad()
		var due []string
		if sbActive() {
			for _, it := range mhSt.Items {
				if it.Kind == "file" && !it.Disabled {
					// файл подписки могли обновить снаружи (cron) — перечитать, если он новее нашей копии
					src, e1 := os.Stat(filepath.Clean(it.Path))
					cp, e2 := os.Stat(mhDir() + "/providers/" + it.ID + ".txt")
					if e1 == nil && (e2 != nil || src.ModTime().After(cp.ModTime())) {
						due = append(due, it.ID)
					}
					continue
				}
				if it.Kind != "url" || it.Disabled || it.RefreshHours <= 0 {
					continue
				}
				last, _ := time.ParseInLocation("02.01.2006 15:04", it.Fetched, time.Local)
				if time.Since(last) >= time.Duration(it.RefreshHours)*time.Hour {
					due = append(due, it.ID)
				}
			}
		}
		mhMu.Unlock()
		if len(due) > 0 {
			sbFetchIDs(due)
		}
	}
}

// ---------- установка ----------

func sbAssetName(goarch, tag string) string {
	switch goarch {
	case "arm64":
		return "awgm-box-" + tag + "-aarch64-3.10"
	case "mipsle":
		return "awgm-box-" + tag + "-mipsel-3.4"
	case "mips":
		return "awgm-box-" + tag + "-mips-3.4"
	}
	return ""
}

func sbRelease(ver string) (*release, *asset, error) {
	var rel *release
	if ver == "" {
		if _, pin := showOnlyVersions(sbRepo); pin != "" {
			ver = pin
		}
	}
	if ver != "" {
		if rel = mirrorReleaseTag(sbRepo, ver, sbAssetName(runtime.GOARCH, ver)); rel == nil {
			r, err := ghReleaseByTag(sbRepo, ver)
			if err != nil {
				return nil, nil, err
			}
			rel = r
		}
	} else {
		r, err := latestRelease(sbRepo)
		if err != nil {
			return nil, nil, err
		}
		rel = r
	}
	name := sbAssetName(runtime.GOARCH, rel.Tag)
	if name == "" {
		return nil, nil, errors.New("для этой архитектуры роутера SingBox (awgm-box) не собирается")
	}
	a := rel.find(name)
	if a == nil {
		return nil, nil, fmt.Errorf("в релизе %s нет %s", rel.Tag, name)
	}
	return rel, a, nil
}

func sbInstall(ver string) (string, error) {
	rel, a, err := sbRelease(ver)
	if err != nil {
		return "", err
	}
	if err := coreRoom("singbox", coreNeedMB("singbox", a)); err != nil {
		return "", err
	}
	sum, err := rel.sum(a)
	if err != nil {
		return "", err
	}
	tmp := sbBin + ".new"
	defer os.Remove(tmp)
	if err := fetchAndCheckBin(rel, a, sum, tmp); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	out, _ := exec.CommandContext(ctx, tmp, "version").CombinedOutput()
	cancel()
	nv := regexp.MustCompile(`\d+\.\d+\.\d+\S*`).FindString(string(out))
	if nv == "" {
		return "", errors.New("скачанный SingBox не запускается на этом роутере")
	}
	if _, err := os.Stat(mhDir() + "/singbox.json"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		out, err := exec.CommandContext(ctx, tmp, "check", "-c", mhDir()+"/singbox.json", "-D", mhDir()).CombinedOutput()
		cancel()
		if err != nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			return "", fmt.Errorf("SingBox %s не принял ваш конфиг — оставлена текущая версия: %s", nv, lines[len(lines)-1])
		}
	}
	was := pidOf("rn-singbox") != ""
	if was {
		sbService("stop")
	}
	if err := os.Rename(tmp, sbBin); err != nil {
		return "", err
	}
	msg := "SingBox (awgm-box " + rel.Tag + ", sing-box " + nv + ") установлен (" + rel.Source + ")."
	mhMu.Lock()
	mhLoad()
	active := sbActive()
	mhMu.Unlock()
	if was || (active && len(mhSt.Items) > 0) {
		sbService("start")
	} else if !active {
		sbService("status") // записать скрипт службы
		msg += " Сейчас выбрано ядро Mihomo — переключиться на SingBox можно переключателем вверху."
	}
	return msg, nil
}

func fetchAndCheckBin(rel *release, a *asset, sum, tmp string) error {
	err := download(a, sum, func(r io.Reader) error {
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(f, io.LimitReader(r, 120<<20))
		return err
	})
	setPhase("", 0)
	return err
}

func optFreeMB() int64 {
	var fs syscall.Statfs_t
	if syscall.Statfs("/opt", &fs) != nil {
		return 0
	}
	return int64(fs.Bavail) * int64(fs.Bsize) >> 20
}

// mhSwitchCore — сменить ядро вкладки: остановить текущее, собрать конфиг для нового и запустить его.
// Proxy-соединения Keenetic и порты остаются прежними — политики не меняются.
func mhSwitchCore(core string) (string, error) {
	if core != "singbox" && core != "mihomo" {
		return "", errors.New("неизвестное ядро")
	}
	bin := mhBin
	if core == "singbox" {
		bin = sbBin
	}
	if _, err := os.Stat(bin); err != nil {
		return "", errors.New("сначала установите это ядро")
	}
	mhMu.Lock()
	defer mhMu.Unlock()
	mhLoad()
	if mhSt.Core == core || (core == "mihomo" && mhSt.Core == "") {
		return "Это ядро уже выбрано.", nil
	}
	mhService("stop")
	old := mhSt.Core
	mhSt.Core = core
	var missing []string
	if core == "singbox" {
		// подписки уже скачаны Mihomo в те же providers/<id>.txt — сеть при переключении не нужна
		for _, it := range mhSt.Items {
			if (it.Kind == "url" || it.Kind == "file") && !it.Disabled {
				if _, err := os.Stat(mhDir() + "/providers/" + it.ID + ".txt"); err != nil {
					missing = append(missing, it.ID)
				}
			}
		}
	}
	if len(missing) > 0 {
		go sbFetchIDs(missing) // скачать недостающие без блокировки вкладки
	}
	mhSave() // сначала отметка ядра — иначе скрипт службы откажется стартовать
	if err := mhApply(); err != nil {
		mhSt.Core = old
		mhSave()
		mhApply()
		return "", err
	}
	if len(mhSt.Items) > 0 && !mhRunning() {
		mhService("start")
	}
	return "Ядро переключено на " + coreTitle() + ". Туннели, порты и Proxy-соединения Keenetic остались прежними.", nil
}

// sbGroupDelay — задержка всех серверов группы (у sing-box нет /group/…/delay в старых сборках — по одному).
func sbGroupDelay(group, testURL string) (map[string]int, error) {
	b, err := mhAPI("GET", "/proxies/"+urlPath(group), nil)
	if err != nil {
		return nil, err
	}
	var g mhProxyInfo
	json.Unmarshal(b, &g)
	res := map[string]int{}
	type r struct {
		n string
		d int
	}
	ch := make(chan r, len(g.All))
	sem := make(chan struct{}, 4)
	for _, n := range g.All {
		go func(n string) {
			sem <- struct{}{}
			defer func() { <-sem }()
			b, err := mhAPI("GET", "/proxies/"+urlPath(n)+"/delay?timeout=5000&url="+urlQuery(testURL), nil)
			d := 0
			if err == nil {
				var x struct{ Delay int }
				json.Unmarshal(b, &x)
				d = x.Delay
			}
			ch <- r{n, d}
		}(n)
	}
	for range g.All {
		x := <-ch
		if x.d > 0 {
			res[x.n] = x.d
		}
	}
	return res, nil
}

func sortedKeys(m map[string]int) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func urlPath(s string) string  { return url.PathEscape(s) }
func urlQuery(s string) string { return url.QueryEscape(s) }

// sbFetchIDs — скачать подписки по id без удержания mhMu (сеть может отвечать долго), затем сохранить и
// применить конфиг одним коротким захватом блокировки.
func sbFetchIDs(ids []string) (int, error) {
	type job struct {
		id  string
		cp  MhItem
		n   int
		err error
	}
	var jobs []*job
	mhMu.Lock()
	mhLoad()
	for _, id := range ids {
		if it := mhFind(id); it != nil {
			jobs = append(jobs, &job{id: id, cp: *it})
		}
	}
	mhMu.Unlock()
	ok := 0
	var lastErr error
	for _, j := range jobs {
		j.n, j.err = sbFetch(&j.cp) // пишет providers/<id>.txt, обновляет j.cp.Fetched
		if j.err != nil {
			log.Printf("singbox: подписка %s: %v", j.id, j.err)
			lastErr = j.err
		} else {
			ok++
		}
	}
	if ok == 0 {
		return 0, lastErr
	}
	mhMu.Lock()
	defer mhMu.Unlock()
	total := 0
	for _, j := range jobs {
		if j.err == nil {
			if it := mhFind(j.id); it != nil {
				it.Fetched = j.cp.Fetched
			}
			total += j.n
		}
	}
	mhSave()
	if sbActive() {
		if err := sbApply(); err != nil {
			return total, err
		}
	}
	return total, nil
}

// ---------- место на /opt ----------

// coreNeedMB — сколько места нужно под ядро: сам файл (SingBox — несжатый, у Mihomo архив .gz сжат ~в 3 раза)
// плюс запас 10 МБ. При обновлении старый файл живёт до конца проверки, поэтому считается целиком.
func coreNeedMB(core string, a *asset) int64 {
	n := a.Size
	if core == "mihomo" {
		n *= 3
	}
	return n>>20 + 10
}

func coreSpaceCheck(title string, need int64) error {
	free := optFreeMB()
	if free <= 0 || free >= need {
		return nil
	}
	return fmt.Errorf("на /opt свободно %d МБ, а для %s нужно ~%d МБ. Если Entware стоит во встроенной памяти роутера, места на два ядра обычно нет: "+
		"оставьте одно (второе можно поставить вместо него — «Заменить») или перенесите Entware на USB-накопитель", free, title, need)
}

func fileMB(p string) int64 {
	if fi, err := os.Stat(p); err == nil {
		return (fi.Size() + 1<<19) >> 20
	}
	return 0
}

// mhReplaceCore — поставить ядро core ВМЕСТО другого, когда на /opt нет места на оба: другое удаляется
// до скачивания (туннели на время установки прерываются), затем вкладка переключается на новое ядро.
// Если новое не встало — старое ставится обратно с зеркала и запускается как было.
func mhReplaceCore(core string) (string, error) {
	if core != "singbox" && core != "mihomo" {
		return "", errors.New("неизвестное ядро")
	}
	oth, othBin, othSvc, othTitle, title := "mihomo", mhBin, mhSvc, "Mihomo", "SingBox"
	if core == "mihomo" {
		oth, othBin, othSvc, othTitle, title = "singbox", sbBin, sbSvc, "SingBox", "Mihomo"
	}
	install := map[string]func(string) (string, error){"mihomo": mhInstall, "singbox": sbInstall}
	if _, err := os.Stat(othBin); err != nil {
		if _, err := install[core](""); err != nil { // заменять нечего — обычная установка
			return "", err
		}
		return mhSwitchCore(core)
	}
	mhMu.Lock()
	mhLoad()
	wasActive := firstNonEmpty(mhSt.Core, "mihomo") == oth
	mhMu.Unlock()
	if wasActive {
		mhService("stop")
	}
	os.Remove(othBin)
	os.Remove(othSvc)
	log.Printf("proxy core: %s удалён, чтобы освободить место под %s", othTitle, title)
	if _, err := install[core](""); err != nil {
		// вернуть как было
		if _, err2 := install[oth](""); err2 != nil {
			return "", fmt.Errorf("%s не установился (%v), и вернуть %s не удалось (%v) — установите его снова кнопкой «Установить»", title, err, othTitle, err2)
		}
		if wasActive {
			mhService("start")
		}
		return "", fmt.Errorf("%s не установился (%v); %s возвращён", title, err, othTitle)
	}
	msg, err := mhSwitchCore(core)
	if err != nil {
		return "", err
	}
	return othTitle + " удалён, " + title + " установлен. " + msg, nil
}

// sbGet — скачать подписку: напрямую, а если не вышло — через локальные SOCKS5: MasterDNS (18000)
// и входы других туннелей/подписок вкладки (SingBox/Mihomo уже запущен). Возвращает, через что прошло.
// subBlockLocal — подписка напрямую не ходит в локальную сеть и на сам роутер: имя может
// резолвиться в 127.0.0.1 / 192.168.x.x, а сервер подписки — перенаправить туда (mhPublicURL
// проверяет только адрес, записанный цифрами). var: тесты отключают.
var subBlockLocal = true

func localIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()
}

var subTransport = &http.Transport{
	ForceAttemptHTTP2:   true,
	TLSHandshakeTimeout: 20 * time.Second,
	IdleConnTimeout:     60 * time.Second,
	DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 30 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
			host, _, _ := net.SplitHostPort(address)
			if ip := net.ParseIP(host); subBlockLocal && ip != nil && localIP(ip) {
				return errors.New("адрес подписки указывает на локальную сеть")
			}
			return nil
		}}
		return d.DialContext(ctx, "tcp4", addr)
	},
}

func subCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("слишком много перенаправлений")
	}
	if subBlockLocal {
		return mhPublicURL(req.URL.String())
	}
	return nil
}

func sbGet(req *http.Request, selfPort int) (*http.Response, string, error) {
	c := &http.Client{Timeout: 20 * time.Second, Transport: subTransport, CheckRedirect: subCheckRedirect}
	r, err := c.Do(req)
	if err == nil {
		return r, "", nil
	}
	firstErr := err
	var ports []string
	if portOpen("127.0.0.1:" + socksPrt) {
		ports = append(ports, socksPrt)
	}
	// порты туннелей — из последнего записанного конфига (без mhMu: sbFetch зовут и под ней)
	if pp := sbTunnelPorts.Load(); pp != nil {
		for _, p := range *pp {
			if p != selfPort {
				ports = append(ports, strconv.Itoa(p))
			}
		}
	}
	tried := 0
	for _, p := range ports {
		if tried >= 3 || !portOpen("127.0.0.1:"+p) {
			continue
		}
		tried++
		u, _ := url.Parse("socks5h://127.0.0.1:" + p)
		pc := &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), TLSHandshakeTimeout: 20 * time.Second}, CheckRedirect: subCheckRedirect}
		r2 := req.Clone(req.Context())
		if resp, err := pc.Do(r2); err == nil {
			name := "127.0.0.1:" + p
			if p == socksPrt {
				name = "MasterDNS"
			}
			return resp, name, nil
		}
	}
	return nil, "", firstErr
}

var sbTunnelPorts atomic.Pointer[[]int]

func portOpen(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}
