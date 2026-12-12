package main

import (
	"errors"
	"strings"
	"testing"
)

// Случай 96.1: running-config пришёл без блока Wireguard2, а интерфейс в Keenetic есть.
// Новый интерфейс не должен занять Wireguard2, а в чужой интерфейс панель не пишет.
func TestEnsureWGNeverTakesExistingIface(t *testing.T) {
	old := ndm
	defer func() { ndm = old }()
	live := map[string]string{"Wireguard0": "central", "Wireguard1": "SPb", "Wireguard2": "192.168.96.1-germany"}
	var wrote []string
	ndm = func(cmd string) (string, error) {
		switch {
		case cmd == "show running-config":
			return "interface Wireguard0\n    description central\n!\ninterface Wireguard1\n    description SPb\n!\n", nil // Wireguard2 «потерялся»
		case strings.HasPrefix(cmd, "show interface "):
			n := strings.TrimPrefix(cmd, "show interface ")
			if d, ok := live[n]; ok {
				return "               id: " + n + "\n      description: " + d + "\n", nil
			}
			return "Command::Base error[7405602]: argument parse error.", errors.New("exit status 123")
		}
		wrote = append(wrote, cmd)
		if strings.HasPrefix(cmd, "interface ") {
			n := strings.Fields(cmd)[1]
			if len(strings.Fields(cmd)) == 2 {
				live[n] = ""
			}
		}
		return "", nil
	}
	c, _ := parseWGConf(testWGConf)
	got, err := ensureWG("", "RN qwdtt test", c, 9102)
	if err != nil || got != "Wireguard3" {
		t.Fatalf("got %q %v", got, err)
	}
	for _, w := range wrote {
		if strings.Contains(w, "Wireguard2") {
			t.Fatalf("wrote to foreign Wireguard2: %s", w)
		}
	}
	// обновление по сохранённому имени, которое теперь чужое, — отказ
	live["Wireguard3"] = "someone else"
	ndm2 := ndm
	ndm = func(cmd string) (string, error) {
		if cmd == "show running-config" {
			return "interface Wireguard3\n    description \"RN qwdtt test\"\n!\n", nil
		}
		return ndm2(cmd)
	}
	wrote = nil
	if _, err := ensureWG("Wireguard3", "RN qwdtt test", c, 9102); err == nil {
		t.Fatal("updated an interface whose live description is not RN")
	}
	if len(wrote) != 0 {
		t.Fatalf("commands sent: %v", wrote)
	}
}
