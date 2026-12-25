package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestXKeenKeys(t *testing.T) {
	d := t.TempDir()
	oldConfs, oldBin, oldTest, oldRestart := xrayConfs, xkeenBin, xkwXrayTest, xkRestart
	defer func() {
		xrayConfs, xkeenBin, xkwXrayTest, xkRestart = oldConfs, oldBin, oldTest, oldRestart
		devMu.Lock()
		devState.cfg = nil
		devMu.Unlock()
	}()
	xrayConfs, xkeenBin = d, filepath.Join(d, "xkeen")
	os.WriteFile(xkeenBin, nil, 0755)
	restarts := 0
	xkRestart = func() error { restarts++; return nil }
	testErr := error(nil)
	xkwXrayTest = func() error { return testErr }
	p := filepath.Join(d, "04_outbounds.json")
	orig := `{"outbounds":[{"tag":"VLESS #1 CDN","protocol":"vless","settings":{"vnext":[{"address":"188.72.112.1","port":443,"users":[{"id":"OLD"}]}]}},{"tag":"direct","protocol":"freedom","settings":{}}]}`
	os.WriteFile(p, []byte(orig), 0644)
	set := func(js string) {
		var c SiteConfig
		if err := json.Unmarshal([]byte(`{"version":1,"xkeen":`+js+`}`), &c); err != nil {
			t.Fatal(err)
		}
		devMu.Lock()
		devState.cfg = &c
		devMu.Unlock()
	}
	key := `{"enabled":true,"keys":[{"code":"cdn","link":"vless://x","outbound":{"tag":"VLESS #1 CDN","protocol":"vless","settings":{"vnext":[{"address":"cdn.vkname.com","port":443,"users":[{"id":"NEW","encryption":"none"}]}]},"streamSettings":{"network":"xhttp"}}}]}`
	set(key)
	msg, err := xkApplyKeys()
	b, _ := os.ReadFile(p)
	if err != nil || restarts != 1 || !strings.Contains(string(b), `"NEW"`) || strings.Contains(string(b), `"OLD"`) ||
		!strings.Contains(string(b), `"188.72.112.1"`) || !strings.Contains(string(b), `"direct"`) {
		t.Fatalf("%v %s\n%s", err, msg, b)
	}
	// повтор — совпадает, без перезапуска
	if msg, _ := xkApplyKeys(); restarts != 1 || !strings.Contains(msg, "совпадает") {
		t.Fatal(msg, restarts)
	}
	// xray не принял — прежний конфиг
	set(strings.Replace(key, "NEW", "NEW2", 1))
	testErr = errors.New("bad")
	before, _ := os.ReadFile(p)
	if _, err := xkApplyKeys(); err == nil {
		t.Fatal("bad config accepted")
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Fatal("not restored")
	}
	// нет в тарифе / квота — файл не трогается
	testErr = nil
	set(`null`)
	if msg, err := xkApplyKeys(); err != nil || !strings.Contains(msg, "нет в подписке") {
		t.Fatal(msg, err)
	}
	set(`{"enabled":true,"quotaBlocked":true,"keys":[]}`)
	if msg, _ := xkApplyKeys(); !strings.Contains(msg, "квота") {
		t.Fatal(msg)
	}
	set(`{"enabled":true,"keys":[{"outbound":{"tag":"x","protocol":"trojan"}}]}`)
	if _, err := xkApplyKeys(); err == nil {
		t.Fatal("non-vless accepted")
	}
}
