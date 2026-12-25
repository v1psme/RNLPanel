package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func TestKeysPinning(t *testing.T) {
	oldDir, oldRestart := rnDir, keysRestart
	defer func() {
		rnDir, keysRestart = oldDir, oldRestart
		devMu.Lock()
		liveRaw, devState.cfg = nil, nil
		devMu.Unlock()
	}()
	rnDir = t.TempDir()
	var restarted []string
	keysRestart = func(ch string) (string, error) { restarted = append(restarted, ch); return "", nil }
	v1 := []byte(`{"version":1,"qwdtt":{"enabled":true,"nodes":[{"code":"a","link":"qwdtt://one"}]},"masterdns":{"enabled":true,"link":"m1"}}`)
	v2 := []byte(`{"version":1,"qwdtt":{"enabled":true,"nodes":[{"code":"a","link":"qwdtt://two"}]},"masterdns":{"enabled":true,"link":"m2"}}`)

	// автопроверка включена (по умолчанию): берётся свежее, смена ключей qwdtt — перезапуск
	c, err := effectiveConfig(v1)
	if err != nil || c.QWDTT.Nodes[0].Link != "qwdtt://one" {
		t.Fatal(err)
	}
	if ch := keysChanged(v1, v2); !slices.Equal(ch, []string{"masterdns", "qwdtt"}) {
		t.Fatal(ch)
	}
	keysAfterPoll(keysChanged(v1, v2))
	if !slices.Equal(restarted, []string{"qwdtt"}) {
		t.Fatal(restarted) // MasterDNS применяет applySiteConfig, не перезапуск
	}
	// автопроверку сняли — канал держится на ключах v1, хотя сайт прислал v2
	devMu.Lock()
	liveRaw = v1
	devMu.Unlock()
	if _, err := handleKeys(keysInput{Action: "auto", Ch: "qwdtt", On: false}); err != nil {
		t.Fatal(err)
	}
	c, _ = effectiveConfig(v2)
	if c.QWDTT.Nodes[0].Link != "qwdtt://one" || *c.MasterDNS.Link != "m2" {
		t.Fatalf("pinned: %s %s", c.QWDTT.Nodes[0].Link, *c.MasterDNS.Link)
	}
	restarted = nil
	if ch := keysChanged(v1, v2); slices.Contains(ch, "qwdtt") {
		t.Fatal("auto-off channel restarted", ch)
	}
	if fi, _ := os.Stat(keysPath()); fi.Mode().Perm() != 0600 {
		t.Fatal("keys.json not private")
	}
	// включили снова — свежие ключи (на сайте уже v2 — перезапуск)
	devMu.Lock()
	liveRaw = v2
	devMu.Unlock()
	if _, err := handleKeys(keysInput{Action: "auto", Ch: "qwdtt", On: true}); err != nil {
		t.Fatal(err)
	}
	c, _ = effectiveConfig(v2)
	if c.QWDTT.Nodes[0].Link != "qwdtt://two" || !slices.Equal(restarted, []string{"qwdtt"}) {
		t.Fatal(c.QWDTT.Nodes[0].Link, restarted)
	}
	// без привязки загрузить нельзя; чужой канал — ошибка
	devMu.Lock()
	dev.Token = ""
	devMu.Unlock()
	if _, err := keysLoadFromSub([]string{"qwdtt"}, false); err == nil || !strings.Contains(err.Error(), "привяжите") {
		t.Fatal(err)
	}
	if _, err := handleKeys(keysInput{Action: "auto", Ch: "xx"}); err == nil {
		t.Fatal("unknown channel accepted")
	}
}
