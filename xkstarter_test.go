package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 47.1: свежий XKeen 2.2 оставил заготовки вместо 04/05 — ключ подписки ставится вместе с маршрутизацией
// и SOCKS-входом; файлы со своими настройками не трогаются.
func TestXKeenStarterConfigs(t *testing.T) {
	tpl4 := "{ // Создайте файл по ссылке https://zxc-rv.github.io/XKeen-UI/Outbound_Generator/ }\n"
	tpl5 := "{\n  // Создайте файл по ссылке https://zxc-rv.github.io/XKeen-UI/xray-routing-generator/\n}\n"
	if !xrayTemplate([]byte(tpl4), "outbounds") || !xrayTemplate([]byte(tpl5), "routing") || !xrayTemplate([]byte(`{"outbounds":[]}`), "outbounds") {
		t.Fatal("template not detected")
	}
	if xrayTemplate([]byte(`{"outbounds":[{"tag":"x","protocol":"vless","settings":{"address":"https://a"}}]}`), "outbounds") ||
		xrayTemplate([]byte(`{"routing":{"rules":[{"outboundTag":"x"}]}}`), "routing") || xrayTemplate([]byte(`{ "outbounds": [ // broken`), "outbounds") {
		t.Fatal("real config taken for a template")
	}

	d := t.TempDir()
	oldConfs, oldBin, oldTest, oldRestart, oldRun, oldWin := xrayConfs, xkeenBin, xkwXrayTest, xkRestart, xkRunning, xkWindow
	defer func() {
		xrayConfs, xkeenBin, xkwXrayTest, xkRestart, xkRunning, xkWindow = oldConfs, oldBin, oldTest, oldRestart, oldRun, oldWin
		devMu.Lock()
		devState.cfg = nil
		devMu.Unlock()
	}()
	xrayConfs, xkeenBin = d, filepath.Join(d, "xkeen")
	os.WriteFile(xkeenBin, nil, 0755)
	restarts := 0
	xkRestart = func() error { restarts++; return nil }
	xkRunning = func() bool { return true }
	xkWindow = func(time.Time) error { return nil }
	xkwXrayTest = func() error { return nil }
	os.WriteFile(filepath.Join(d, "03_inbounds.json"), []byte(`{"inbounds":[{"tag":"redirect","port":61219,"protocol":"dokodemo-door"}]}`), 0644)
	os.WriteFile(filepath.Join(d, "04_outbounds.json"), []byte(tpl4), 0644)
	os.WriteFile(filepath.Join(d, "05_routing.json"), []byte(tpl5), 0644)
	var c SiteConfig
	json.Unmarshal([]byte(`{"version":1,"xkeen":{"enabled":true,"keys":[{"code":"cdn","outbound":{"tag":"VLESS #1 CDN","protocol":"vless","settings":{"address":"cdn.example.com","port":443,"id":"U","encryption":"none"}}}]}}`), &c)
	devMu.Lock()
	devState.cfg = &c
	devMu.Unlock()

	msg, err := xkApplyInJob()
	if err != nil || restarts != 1 || !strings.Contains(msg, "заготовкой") {
		t.Fatalf("%q %v restarts=%d", msg, err, restarts)
	}
	var o struct{ Outbounds []map[string]any }
	b4, _ := os.ReadFile(filepath.Join(d, "04_outbounds.json"))
	if json.Unmarshal(b4, &o) != nil || len(o.Outbounds) != 3 || o.Outbounds[0]["tag"] != "VLESS #1 CDN" || o.Outbounds[1]["protocol"] != "freedom" {
		t.Fatalf("04: %s", b4)
	}
	b5, _ := os.ReadFile(filepath.Join(d, "05_routing.json"))
	if !strings.Contains(string(b5), `"outboundTag": "VLESS #1 CDN"`) || !strings.Contains(string(b5), `"tcp,udp"`) {
		t.Fatalf("05: %s", b5)
	}
	b3, _ := os.ReadFile(filepath.Join(d, "03_inbounds.json"))
	var in struct{ Inbounds []xrayInbound }
	json.Unmarshal(b3, &in)
	if xraySocks(in.Inbounds) != "127.0.0.1:1087" || !strings.Contains(string(b3), "redirect") {
		t.Fatalf("03: %s", b3)
	}
	if _, err := os.Stat(filepath.Join(d, "04_outbounds.json.prev")); err != nil {
		t.Fatal("template not kept as .prev")
	}

	// 05 со своими правилами не переписывается
	os.WriteFile(filepath.Join(d, "04_outbounds.json"), []byte(tpl4), 0644)
	own5 := `{"routing":{"rules":[{"type":"field","domain":["geosite:x"],"outboundTag":"VLESS #1 CDN"}]}}`
	os.WriteFile(filepath.Join(d, "05_routing.json"), []byte(own5), 0644)
	if _, err := xkApplyInJob(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "05_routing.json")); string(b) != own5 {
		t.Fatalf("own routing changed: %s", b)
	}
}
