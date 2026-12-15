package main

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWDManifestValidate(t *testing.T) {
	ok := wdScript{Key: "proxy-watchdog", File: "proxy-watchdog.sh", Version: "3", SHA256: strings.Repeat("a", 64),
		Path: "/opt/sbin/proxy-watchdog.sh", Cron: "* * * * *", Log: "/opt/var/log/proxy-watchdog.log", State: []string{"/opt/var/run/proxy-watchdog"}}
	if err := (&wdManifest{Scripts: []wdScript{ok}}).validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(*wdScript){
		func(s *wdScript) { s.Path = "/etc/passwd" },
		func(s *wdScript) { s.File = "../x.sh" },
		func(s *wdScript) { s.Cron = "* * * * * ; rm -rf /" },
		func(s *wdScript) { s.State = []string{"/opt"} },
		func(s *wdScript) { s.State = []string{"/opt/var/run/../../etc"} },
		func(s *wdScript) { s.Log = "/etc/shadow" },
		func(s *wdScript) { s.SHA256 = "zz" },
		func(s *wdScript) { s.Version = "1; x" },
	}
	for i, f := range bad {
		s := ok
		f(&s)
		if (&wdManifest{Scripts: []wdScript{s}}).validate() == nil {
			t.Fatalf("bad #%d accepted", i)
		}
	}
	// реальный список из репозитория
	b, _ := os.ReadFile("watchdogs/watchdogs.json")
	var m wdManifest
	if err := json.Unmarshal(b, &m); err != nil || m.validate() != nil {
		t.Fatal("watchdogs/watchdogs.json", err, m.validate())
	}
	for _, s := range m.Scripts {
		got := sha256.Sum256(mustRead(t, "watchdogs/"+s.File))
		if hex.EncodeToString(got[:]) != s.SHA256 || scriptVersion("watchdogs/"+s.File) != s.Version {
			t.Fatal("manifest mismatch for", s.File)
		}
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCronEdit(t *testing.T) {
	d := t.TempDir()
	old := crontabPath
	crontabPath = filepath.Join(d, "root")
	defer func() { crontabPath = old }()
	os.WriteFile(crontabPath, []byte("*/10 * * * * /opt/sbin/xkeen-watchdog.sh\n#off-weak-router * * * * * /opt/sbin/proxy-watchdog.sh\n0 4 * * * /opt/sbin/other.sh /opt/sbin/xkeen-watchdog.sh.bak\n"), 0600)
	tab := string(mustRead(t, crontabPath))
	if r := cronOffReason(tab, "/opt/sbin/proxy-watchdog.sh"); r != "weak-router" {
		t.Fatal(r)
	}
	if r := cronOffReason(tab, "/opt/sbin/xkeen-watchdog.sh"); r != "" {
		t.Fatal(r)
	}
	// выключить xkeen-watchdog — #off-panel; строка с .bak не задета
	cronEdit("/opt/sbin/xkeen-watchdog.sh", func(l string) string { return "#off-panel " + l }, "")
	tab = string(mustRead(t, crontabPath))
	if !strings.Contains(tab, "#off-panel */10 * * * * /opt/sbin/xkeen-watchdog.sh\n") || !strings.Contains(tab, "0 4 * * * /opt/sbin/other.sh /opt/sbin/xkeen-watchdog.sh.bak") {
		t.Fatal(tab)
	}
	// включить proxy-watchdog: любой #off-* снимается
	cronEdit("/opt/sbin/proxy-watchdog.sh", cronUncomment, "")
	if tab = string(mustRead(t, crontabPath)); !strings.Contains(tab, "\n* * * * * /opt/sbin/proxy-watchdog.sh\n") {
		t.Fatal(tab)
	}
	// удалить + добавить новую
	cronEdit("/opt/sbin/proxy-watchdog.sh", func(string) string { return "" }, "")
	cronEdit("/opt/sbin/new.sh", func(l string) string { return l }, "*/5 * * * * /opt/sbin/new.sh")
	tab = string(mustRead(t, crontabPath))
	if strings.Contains(tab, "proxy-watchdog") || !strings.HasSuffix(tab, "*/5 * * * * /opt/sbin/new.sh\n") {
		t.Fatal(tab)
	}
	if cronUncomment("#  * * * * * /x") != "* * * * * /x" || cronUncomment("#off-panel * * * * * /x") != "* * * * * /x" {
		t.Fatal("uncomment")
	}
}

func TestWDInstallRemoveToggle(t *testing.T) {
	d := t.TempDir()
	script := []byte("#!/bin/sh\n# rn-watchdog-version: 3\nexit 0\n")
	sum := sha256.Sum256(script)
	hexsum := hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(script) }))
	defer srv.Close()
	path := filepath.Join(d, "proxy-watchdog.sh")
	state := filepath.Join(d, "state")
	os.MkdirAll(state, 0755)
	man := &wdManifest{tag: "v9", Scripts: []wdScript{{Key: "test-watchdog", File: "proxy-watchdog.sh", Version: "3", SHA256: hexsum,
		Path: path, Cron: "* * * * *", Title: "Тест", State: []string{state}}}}
	rel := &release{Tag: "v9", Source: "GitHub", Assets: []asset{{Name: "proxy-watchdog.sh", URL: srv.URL, Digest: "sha256:" + hexsum, Size: int64(len(script))}}}
	oldF, oldC, oldS := wdManFetch, crontabPath, wdPanelState
	wdManFetch = func() (*wdManifest, *release, error) { return man, rel, nil }
	crontabPath, wdPanelState = filepath.Join(d, "root"), filepath.Join(d, "watchdogs.json")
	defer func() { wdManFetch, crontabPath, wdPanelState = oldF, oldC, oldS }()
	wdManMu.Lock()
	wdMan, wdManErr = nil, ""
	wdManMu.Unlock()

	if _, err := wdAction("install", "test-watchdog"); err != nil {
		t.Fatal(err)
	}
	if scriptVersion(path) != "3" || !strings.Contains(string(mustRead(t, crontabPath)), "* * * * * "+path) {
		t.Fatal("not installed")
	}
	if _, err := wdAction("disable", "test-watchdog"); err != nil {
		t.Fatal(err)
	}
	if cronOffReason(string(mustRead(t, crontabPath)), path) != "panel" || !strings.Contains(string(mustRead(t, wdPanelState)), `"test-watchdog"`) {
		t.Fatal("not disabled")
	}
	// обновление не включает выключенного
	if msg, err := wdAction("update", "test-watchdog"); err != nil || cronOffReason(string(mustRead(t, crontabPath)), path) != "panel" || !strings.Contains(msg, "выключен") {
		t.Fatal(msg, err)
	}
	if _, err := wdAction("enable", "test-watchdog"); err != nil || cronOffReason(string(mustRead(t, crontabPath)), path) != "" {
		t.Fatal(err)
	}
	if _, err := wdAction("remove", "test-watchdog"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil || strings.Contains(string(mustRead(t, crontabPath)), path) {
		t.Fatal("not removed")
	}
	if _, err := os.Stat(state); err == nil {
		t.Fatal("state dir left")
	}
	if c := loadWDChoices(); len(c.Removed) != 1 || len(c.Disabled) != 0 {
		t.Fatal(c)
	}
	// обновление скрипта без строки в cron строку не добавляет (сторож остаётся невключённым)
	os.WriteFile(path, []byte("#!/bin/sh\n"), 0755)
	if msg, err := wdAction("update", "test-watchdog"); err != nil || strings.Contains(string(mustRead(t, crontabPath)), path) || !strings.Contains(msg, "Строки в cron нет") {
		t.Fatal("update must not add a cron line", msg, err)
	}
	// «Включить» строку добавляет
	if _, err := wdAction("enable", "test-watchdog"); err != nil || !strings.Contains(string(mustRead(t, crontabPath)), "* * * * * "+path) {
		t.Fatal("enable must add the cron line", err)
	}
	// неверная сумма в списке — не ставим
	os.Remove(path)
	man.Scripts[0].SHA256 = strings.Repeat("0", 64)
	if _, err := wdAction("install", "test-watchdog"); err == nil {
		t.Fatal("sha mismatch accepted")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("file written despite mismatch")
	}
}
