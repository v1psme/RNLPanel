package main

import (
	"os"
	"strings"
	"testing"
)

func TestMhUninstallModes(t *testing.T) {
	dir := t.TempDir()
	oldDir, oldNdm := mhDir, ndm
	defer func() { mhDir, ndm = oldDir, oldNdm; mhSt = mhState{}; mhLoaded = false }()
	mhDir = func() string { return dir }
	var cmds []string
	ndm = func(c string) (string, error) {
		cmds = append(cmds, c)
		if c == "show running-config" {
			return "interface Proxy7\n    description \"RN test\"\n    proxy protocol socks5\n    proxy upstream 127.0.0.1 12001\n    up\n!\n", nil
		}
		return "", nil
	}
	setup := func() {
		mhSt = mhState{Core: "singbox", Items: []*MhItem{{ID: "a", Kind: "url", Label: "sub", Port: 12001, Proxy: "Proxy7"}}}
		mhLoaded = true
		if err := mhSave(); err != nil {
			t.Fatal(err)
		}
		cmds = nil
	}

	// «Удалить ядро»: Proxy-соединения не трогаются, туннели остаются
	setup()
	msg, err := mhUninstall("singbox", false)
	if err != nil || !strings.Contains(msg, "сохранены") {
		t.Fatalf("core: %q %v", msg, err)
	}
	for _, c := range cmds {
		if strings.Contains(c, "Proxy7") {
			t.Fatalf("«Удалить ядро» тронуло Proxy-соединение: %q", c)
		}
	}
	if len(mhSt.Items) != 1 || mhSt.Items[0].Proxy != "Proxy7" {
		t.Fatalf("туннель/соединение потеряны: %+v", mhSt.Items)
	}
	if _, err := os.Stat(mhStatePath()); err != nil {
		t.Fatal("state.json удалён")
	}

	// «Удалить всё»: соединение удалено, настройки вкладки стёрты
	setup()
	msg, err = mhUninstall("", true)
	if err != nil || !strings.Contains(msg, "Удалено всё") {
		t.Fatalf("all: %q %v", msg, err)
	}
	if !strings.Contains(strings.Join(cmds, "\n"), "no interface Proxy7") {
		t.Fatalf("Proxy-соединение не удалено: %v", cmds)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("папка настроек вкладки не удалена")
	}
	mhLoad()
	if len(mhSt.Items) != 0 {
		t.Fatal("туннели остались после «Удалить всё»")
	}
}
