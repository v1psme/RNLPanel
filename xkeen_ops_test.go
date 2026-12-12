package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"strings"
	"testing"
	"time"
)

func tgz(t *testing.T, files map[string]string) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for n, c := range files {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0755, Size: int64(len(c)), Typeflag: tar.TypeReg})
		tw.Write([]byte(c))
	}
	tw.Close()
	gz.Close()
	return b.Bytes()
}

func TestUntarGzRejectsTraversal(t *testing.T) {
	d := t.TempDir()
	if err := untarGz(tgz(t, map[string]string{"xkeen": "#!/bin/sh", "_xkeen/import.sh": "x"}), d); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d + "/_xkeen/import.sh"); err != nil {
		t.Error("nested file missing")
	}
	if err := untarGz(tgz(t, map[string]string{"../evil": "x"}), d); err == nil {
		t.Error("traversal accepted")
	}
}

func TestRestoreWatchdogCron(t *testing.T) {
	d := t.TempDir()
	crontabPath = d + "/root"
	before := "*/10 * * * * /opt/sbin/xkeen-watchdog.sh\n#off-03.12 */10 * * * * /opt/sbin/freeturn-watchdog.sh\n* * * * * /opt/sbin/proxy-watchdog.sh\n"
	os.WriteFile(crontabPath, []byte("0 4 * * 1 /opt/sbin/xkeen -ug\n"), 0600) // обновление переписало cron
	restoreWatchdogCron(before)
	b, _ := os.ReadFile(crontabPath)
	got := string(b)
	for _, want := range []string{"xkeen -ug", "/opt/sbin/xkeen-watchdog.sh", "#off-03.12 */10 * * * * /opt/sbin/freeturn-watchdog.sh", "/opt/sbin/proxy-watchdog.sh"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	restoreWatchdogCron(before) // повторно — без дублей
	b, _ = os.ReadFile(crontabPath)
	if strings.Count(string(b), "proxy-watchdog.sh") != 1 {
		t.Errorf("duplicated:\n%s", b)
	}
}

func TestWatchdogWindow(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 12, 12, 10, m, 30, 0, time.Local) }
	for _, m := range []int{9, 10, 19, 20, 0} {
		if watchdogWindow(at(m)) == nil {
			t.Errorf("minute %d should be blocked", m)
		}
	}
	if err := watchdogWindow(at(13)); err != nil && !strings.Contains(err.Error(), "работает") {
		t.Errorf("minute 13: %v", err)
	}
}
