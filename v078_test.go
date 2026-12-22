package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeNdmc — ndmc в PATH, считающий вызовы.
func fakeNdmc(t *testing.T, body string) (count func() int) {
	d := t.TempDir()
	cnt := filepath.Join(d, "count")
	os.WriteFile(filepath.Join(d, "ndmc"), []byte("#!/bin/sh\necho x >> "+cnt+"\n"+body+"\n"), 0755)
	t.Setenv("PATH", d+":"+os.Getenv("PATH"))
	return func() int { b, _ := os.ReadFile(cnt); return strings.Count(string(b), "x") }
}

func resetNdm() {
	ndmRCSet("")
	ndmBackMu.Lock()
	ndmFails, ndmBackTill = 0, time.Time{}
	ndmBackMu.Unlock()
}

func TestNdmRunningConfigCache(t *testing.T) {
	n := fakeNdmc(t, `echo "interface Proxy0"`)
	resetNdm()
	defer resetNdm()
	for i := 0; i < 5; i++ {
		if s, err := ndmExec("show running-config"); err != nil || !strings.Contains(s, "Proxy0") {
			t.Fatalf("read: %q %v", s, err)
		}
	}
	if n() != 1 {
		t.Fatalf("5 reads within TTL must call ndmc once, got %d", n())
	}
	ndmExec("interface Proxy0 up") // изменение сбрасывает запомненное
	ndmExec("show running-config")
	if n() != 3 {
		t.Fatalf("after a change running-config must be read again, calls=%d", n())
	}
	ndmExec("show interface Proxy0") // остальные show не запоминаются
	ndmExec("show interface Proxy0")
	if n() != 5 {
		t.Fatalf("other show commands are not cached, calls=%d", n())
	}
}

func TestNdmBusyRecheckAfterQueue(t *testing.T) {
	n := fakeNdmc(t, `echo ok`)
	resetNdm()
	defer resetNdm()
	ndmSem <- struct{}{} // очередь занята
	done := make(chan error)
	go func() { _, err := ndmExec("show interface X"); done <- err }()
	time.Sleep(200 * time.Millisecond)
	ndmResult(true) // пока ждали, Keenetic перестал отвечать
	<-ndmSem
	if err := <-done; err != errNdmBusy {
		t.Fatalf("queued read after a stall must be refused, got %v", err)
	}
	if n() != 0 {
		t.Fatalf("ndmc must not run, calls=%d", n())
	}
}

func TestQwSaveNoRestartForAutoRestart(t *testing.T) {
	old, oldDir, oldLd := qw, qwDir, qwLd
	defer func() { qw, qwDir, qwLd = old, oldDir, oldLd }()
	d := t.TempDir()
	qwDir = func() string { return d }
	qw, qwLd = qwState{Enabled: true, Iface: "Wireguard1"}, true
	on, h := false, 6
	msg, err := qwSaveSettings(qwInput{AutoRestart: &on, RestartH: &h})
	if err != nil || msg != "Сохранено." {
		t.Fatalf("autoRestart-only save must not restart: %q %v", msg, err)
	}
	if qw.AutoRestart || qw.RestartH != 6 || !qw.Enabled {
		t.Fatalf("not applied: %+v", qw)
	}
	w := 3 // остальное — перезапуск (клиент не установлен — ошибка запуска, но сохранено)
	if _, err := qwSaveSettings(qwInput{Workers: &w}); err == nil {
		t.Fatal("workers change must go through restart")
	}
}

func TestQwCrashLoop(t *testing.T) {
	oldDir := qwDir
	defer func() { qwDir = oldDir }()
	d := t.TempDir()
	qwDir = func() string { return d }
	if qwCrashLoop() != "" {
		t.Fatal("no file — no crash")
	}
	os.MkdirAll(d+"/run", 0700)
	os.WriteFile(d+"/run/crashloop", []byte("5 160 1766400000\n"), 0600)
	if s := qwCrashLoop(); !strings.Contains(s, "5 раз подряд") || !strings.Contains(s, "2m40s") {
		t.Fatalf("got %q", s)
	}
}
