package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrimLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	var b strings.Builder
	for i := 0; i < 2000; i++ {
		b.WriteString("2026-12-12 10:00:00 строка журнала номер такая-то\n")
	}
	os.WriteFile(p, []byte(b.String()), 0644)
	ok, err := trimLog(p, 50<<10, 20<<10)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	got, _ := os.ReadFile(p)
	if len(got) > 20<<10 || len(got) < 15<<10 || !strings.HasPrefix(string(got), "2026-") || !strings.HasSuffix(string(got), "\n") {
		t.Fatalf("len %d head %q", len(got), string(got[:20]))
	}
	if ok, _ := trimLog(p, 50<<10, 20<<10); ok {
		t.Fatal("trimmed twice")
	}
	// писатель с O_APPEND продолжает писать в конец обрезанного файла
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("новая\n")
	f.Close()
	got2, _ := os.ReadFile(p)
	if !strings.HasSuffix(string(got2), "новая\n") || len(got2) != len(got)+len("новая\n") {
		t.Fatal("append after trim")
	}
}
