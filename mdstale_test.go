package main

import (
	"strings"
	"testing"
)

// 47.1: ошибки первого запуска не показываются, когда позже резолверы приняты.
func TestMasterDNSStaleErrors(t *testing.T) {
	l := []string{
		"2026/12/30 15:18:01 [C] [ERROR] ❌ Rejected (2/2): x via 77.88.8.1:53 | reason=upload mtu probe rejected",
		"2026/12/30 15:18:02 [C] [ERROR] No valid connections found after MTU testing!",
		"2026/12/30 15:21:12 [C] [INFO] 77.88.8.8:53  x 249 243 2.4% 175ms 5.3 KB/s 3.9 0 ACTIVE (Poor)",
		"2026/12/30 15:23:13 [C] [INFO] 🔄 DNS Resolver Reactivated: 77.88.8.1:53",
		"2026/12/30 15:24:48 [C] [INFO] 🔌 New SOCKS5 TCP CONNECT to cp.cloudflare.com:80",
	}
	if i := lastHealthy(l); i != 4 {
		t.Fatalf("lastHealthy=%d", i)
	}
	if lastHealthy(l[:2]) != 0 {
		t.Fatal("errors only — nothing healthy")
	}
	if reactivated("1 of 2") != "2 of 2" || reactivated("2 of 2") != "2 of 2" || reactivated("") != "" {
		t.Fatal("reactivated")
	}
}

func TestQwLimit(t *testing.T) {
	if !qwLimit("x\n[READY]\n...\nerr: Достигнут лимит устройств\n") {
		t.Fatal("limit not seen")
	}
	if qwLimit("Достигнут лимит устройств\n2026/12/30 [PANEL-RESTART] перезапуск\n") || qwLimit("Достигнут лимит устройств\n[READY]\n") {
		t.Fatal("old limit counted")
	}
}

func TestQwResetDevices(t *testing.T) {
	old := qwSiteReset
	defer func() { qwSiteReset = old }()
	qwSiteReset = func() (int, []byte, error) { return 429, []byte(`{"error":"rate_limited","message":"x"}`), nil }
	if _, err := qwResetDevices(); err == nil || !strings.Contains(err.Error(), "3 раз в час") {
		t.Fatalf("429: %v", err)
	}
	qwSiteReset = func() (int, []byte, error) { return 418, []byte(`{"error":"teapot","message":"чайник"}`), nil }
	if _, err := qwResetDevices(); err == nil || !strings.Contains(err.Error(), "чайник") {
		t.Fatalf("other: %v", err)
	}
}
