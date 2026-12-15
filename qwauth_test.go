package main

import (
	"strings"
	"testing"
)

func TestQwAuthFails(t *testing.T) {
	line := "2026/12/14 15:06:01 [ВОРКЕР #3] Ошибка (попытка 9): TURN Allocate: Allocate error response (error 401: Unauthorized) | ошибка TURN relay\n"
	if n := qwAuthFails(strings.Repeat(line, 60)); n != 60 {
		t.Fatalf("got %d, want 60", n)
	}
	text := strings.Repeat(line, 60) + "x [ВОРКЕР #1] [READY] Поток работает\n" + line
	if n := qwAuthFails(text); n != 1 {
		t.Fatalf("after READY got %d, want 1", n)
	}
	if n := qwAuthFails(strings.Repeat(line, 60) + "x [PANEL-RESTART] y\n" + line + line); n != 2 {
		t.Fatalf("after restart marker got %d, want 2", n)
	}
}

func TestSemverRn(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.5.1-rn2", "1.5.1-rn1", true},
		{"1.5.1-rn1", "1.5.1-rn2", false},
		{"1.5.1-rn1", "1.5.1", true},
		{"1.5.2", "1.5.1-rn2", true},
		{"1.5.1-rn1", "1.5.1-rn1", false},
		{"v1.15.0-alpha.17", "v1.15.0-alpha.17", false},
		{"v0.7.0", "v0.7.0-dev14", true},
		{"v0.7.0-dev14", "v0.7.0", false},
		{"v0.7.0", "v0.7.0", false},
		{"v0.7.1", "v0.7.0-dev3", true},
	}
	for _, c := range cases {
		if got := semverNewer(c.a, c.b); got != c.want {
			t.Errorf("semverNewer(%q,%q)=%v", c.a, c.b, got)
		}
	}
	if qwPassEnv("1.5.1-rn1") != "" || qwPassEnv("1.5.1-rn2") != "1" || qwPassEnv("установлен (версия неизвестна)") != "" {
		t.Fatal("qwPassEnv")
	}
}
