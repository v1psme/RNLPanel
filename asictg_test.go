package main

import (
	"errors"
	"testing"
	"time"
)

func TestParseHashrate(t *testing.T) {
	cases := []struct {
		in, algo string
		want     float64
		ok       bool
	}{
		{"190 TH/s", "sha256", 190e12, true},
		{"190", "sha256", 190e12, true},
		{"15,5 GH/s", "scrypt", 15.5e9, true},
		{"3.6", "ethash", 3.6e9, true},
		{"abc", "sha256", 0, false},
		{"-5", "sha256", 0, false},
	}
	for _, c := range cases {
		got, ok := parseHashrate(c.in, c.algo)
		if ok != c.ok || (ok && (got < c.want*0.999 || got > c.want*1.001)) {
			t.Errorf("%q: got %v %v", c.in, got, ok)
		}
	}
}

func TestASICErrCode(t *testing.T) {
	for in, want := range map[string]string{"не отвечает": "unreachable", "нет доступа: неверный пароль": "auth_failed",
		"Vnish ещё применяет прошлый профиль — смена отложена": "busy", "этим ASIC панель не управляет": "unsupported"} {
		if got := asicErrCode(errors.New(in)); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

func TestASICSpam(t *testing.T) {
	now := time.Now()
	if !asicSpamOK("10.0.0.1", "asic_hash_low", now) || asicSpamOK("10.0.0.1", "asic_hash_low", now.Add(time.Minute)) {
		t.Fatal("second alert within 5 min must be dropped")
	}
	if !asicSpamOK("10.0.0.1", "asic_recovered", now.Add(time.Minute)) || !asicSpamOK("10.0.0.1", "asic_hash_low", now.Add(6*time.Minute)) {
		t.Fatal("other type or after interval must pass")
	}
	it := asicItem(asicMiner{IP: "10.0.0.2", Model: "Antminer T21", Kind: "stock", Online: true, HashHs: 190e12, ModeID: "1", TempMax: 70}, &asicWatch{MinHs: 180e12, Action: "reboot"})
	if it["state"] != "stopped" || it["threshold"] != "180 TH/s" || it["autoReboot"] != true || it["hashrate"] != "190 TH/s" {
		t.Fatal(it)
	}
}
