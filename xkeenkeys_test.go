package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestXKeenKeys(t *testing.T) {
	d := t.TempDir()
	oldConfs, oldBin, oldTest, oldRestart, oldRun, oldWin := xrayConfs, xkeenBin, xkwXrayTest, xkRestart, xkRunning, xkWindow
	xkRunning, xkWindow = func() bool { return true }, func(time.Time) error { return nil }
	defer func() {
		xkRunning, xkWindow = oldRun, oldWin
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
	msg, err := xkApplyKeys(true)
	b, _ := os.ReadFile(p)
	if err != nil || restarts != 1 || !strings.Contains(string(b), `"NEW"`) || strings.Contains(string(b), `"OLD"`) ||
		!strings.Contains(string(b), `"188.72.112.1"`) || !strings.Contains(string(b), `"direct"`) {
		t.Fatalf("%v %s\n%s", err, msg, b)
	}
	if strings.Contains(string(b), `"vnext"`) { // ключ с сайта приведён к плоскому формату (Xray 26.12+)
		t.Fatalf("vnext left: %s", b)
	}
	if tg, ok := xkwEdgeTarget(b); !ok && tg.active != "188.72.112.1" {
		t.Fatalf("edge not read from flat format: %+v", tg)
	}
	// повтор — совпадает, без перезапуска
	if msg, _ := xkApplyKeys(true); restarts != 1 || !strings.Contains(msg, "совпадает") {
		t.Fatal(msg, restarts)
	}
	// xray не принял — прежний конфиг
	set(strings.Replace(key, "NEW", "NEW2", 1))
	testErr = errors.New("bad")
	before, _ := os.ReadFile(p)
	if _, err := xkApplyKeys(true); err == nil {
		t.Fatal("bad config accepted")
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Fatal("not restored")
	}
	// своего исходящего нет — ключ встаёт вместо первого VLESS, маршрутизация переводится на его тег
	testErr = nil
	os.WriteFile(p, []byte(`{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"WHITELIST #1","protocol":"vless","settings":{"address":"1.2.3.4","id":"OLDW"}}]}`), 0644)
	rp := filepath.Join(d, "05_routing.json")
	os.WriteFile(rp, []byte(`{"routing":{"rules":[{"inboundTag":["dns-direct"],"outboundTag":"direct"},{"network":"tcp,udp","outboundTag":"WHITELIST #1"}]}}`), 0644)
	set(key)
	// без согласия — другой ключ не трогается, панель говорит, какой стоит
	if f := xkForeign(); f != "WHITELIST #1" {
		t.Fatal("foreign:", f)
	}
	var fe errXKForeign
	if _, err := xkApplyKeys(false); !errors.As(err, &fe) || fe.Old != "WHITELIST #1" {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "OLDW") {
		t.Fatal("replaced without consent")
	}
	if msg, err := xkApplyKeys(true); err != nil || !strings.Contains(msg, "WHITELIST #1") {
		t.Fatal(err, msg)
	}
	if f := xkForeign(); f != "" {
		t.Fatal("still foreign after replace:", f)
	}
	b, _ = os.ReadFile(p)
	rb, _ := os.ReadFile(rp)
	if strings.Contains(string(b), "WHITELIST") || !strings.Contains(string(b), "VLESS #1 CDN") || strings.Contains(string(b), "OLDW") ||
		strings.Contains(string(b), `"1.2.3.4"`) || !strings.Contains(string(b), `"cdn.vkname.com"`) || strings.Contains(string(rb), "WHITELIST") || !strings.Contains(string(rb), `"outboundTag": "VLESS #1 CDN"`) ||
		!strings.Contains(string(rb), `"outboundTag": "direct"`) {
		t.Fatalf("%s\n%s", b, rb)
	}
	// подтверждали замену одного ключа, а стоит уже другой — вопрос заново
	os.WriteFile(p, []byte(`{"outbounds":[{"tag":"MINE","protocol":"vless","settings":{"address":"9.9.9.9"}}]}`), 0644)
	if _, err := xkApplyKeysAs(true, "WHITELIST #1"); !errors.As(err, &fe) || fe.Old != "MINE" {
		t.Fatal(err)
	}
	// на прежний тег ссылается ещё что-то (dialerProxy) — ключ не ставится
	os.WriteFile(p, []byte(`{"outbounds":[{"tag":"MINE","protocol":"vless","settings":{"address":"9.9.9.9"}},{"tag":"chain","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"MINE"}}}]}`), 0644)
	if _, err := xkApplyKeysAs(true, "MINE"); err == nil || !strings.Contains(err.Error(), "ссылаются") {
		t.Fatal(err)
	}
	// префиксный селектор балансировщика выбирал прежний ключ — отказ
	os.WriteFile(p, []byte(`{"outbounds":[{"tag":"MINE-1","protocol":"vless","settings":{"address":"9.9.9.9"}}]}`), 0644)
	os.WriteFile(rp, []byte(`{"routing":{"balancers":[{"tag":"b","selector":["MINE-"]}],"rules":[{"balancerTag":"b"}]}}`), 0644)
	if _, err := xkApplyKeysAs(true, "MINE-1"); err == nil || !strings.Contains(err.Error(), "селектор") {
		t.Fatal(err)
	}
	// xray не принял — оба файла как были
	os.WriteFile(p, []byte(`{"outbounds":[{"tag":"W2","protocol":"vless","settings":{"address":"5.5.5.5"}}]}`), 0644)
	os.WriteFile(rp, []byte(`{"routing":{"rules":[{"outboundTag":"W2"}]}}`), 0644)
	testErr = errors.New("bad")
	if _, err := xkApplyKeys(true); err == nil {
		t.Fatal("accepted")
	}
	if b, _ := os.ReadFile(rp); !strings.Contains(string(b), "W2") {
		t.Fatal("routing not restored")
	}
	testErr = nil
	os.WriteFile(p, []byte(`{"outbounds":[{"tag":"direct","protocol":"freedom"}]}`), 0644)
	if _, err := xkApplyKeys(true); err == nil {
		t.Fatal("no vless outbound accepted")
	}
	// нет в тарифе / квота — файл не трогается
	testErr = nil
	set(`null`)
	if msg, err := xkApplyKeys(true); err != nil || !strings.Contains(msg, "нет в подписке") {
		t.Fatal(msg, err)
	}
	set(`{"enabled":true,"quotaBlocked":true,"keys":[]}`)
	if msg, _ := xkApplyKeys(true); !strings.Contains(msg, "квота") {
		t.Fatal(msg)
	}
	set(`{"enabled":true,"keys":[{"outbound":{"tag":"x","protocol":"trojan"}}]}`)
	if _, err := xkApplyKeys(true); err == nil {
		t.Fatal("non-vless accepted")
	}
}

func TestFlattenOutbounds(t *testing.T) {
	in := `{"outbounds":[{"tag":"A","protocol":"vless","settings":{"vnext":[{"address":"cdn.x","port":443,"users":[{"id":"U","encryption":"none","flow":""}]}]},"streamSettings":{"network":"xhttp"}},{"tag":"direct","protocol":"freedom","settings":{}}]}`
	out, ch, err := flattenOutbounds([]byte(in))
	if err != nil || !ch {
		t.Fatal(err, ch)
	}
	var d struct {
		Outbounds []struct {
			Tag      string         `json:"tag"`
			Settings map[string]any `json:"settings"`
		} `json:"outbounds"`
	}
	json.Unmarshal(out, &d)
	s := d.Outbounds[0].Settings
	if _, ok := s["vnext"]; ok || s["address"] != "cdn.x" || s["port"] != 443.0 || s["id"] != "U" || s["encryption"] != "none" || d.Outbounds[1].Tag != "direct" {
		t.Fatalf("%s", out)
	}
	if _, ch, _ := flattenOutbounds(out); ch {
		t.Fatal("flat flattened again")
	}
	if tg, ok := xkwEdgeTarget([]byte(strings.Replace(string(out), `"network": "xhttp"`, `"network":"xhttp","tlsSettings":{"serverName":"cdn.x"}`, 1))); !ok || tg.active != "cdn.x" {
		t.Fatalf("%+v", tg)
	}
}
