package main

import (
	"strings"
	"testing"
)

// 22.1: подписка переключена 1.5 → 3.1, у нового конфига другой ключ сервера; прежнее ручное
// подключение (тот же сервер, другой порт) стоит в Policy0 — новое должно встать первым там же.
func TestAmneziaTakesPrevPolicies(t *testing.T) {
	wgs := []ndmWG{
		{Name: "Wireguard1", Desc: "awg1.5-Netherlands", Peers: []string{"OLDKEY"}, Endpoint: "nl.example.com:51820"},
		{Name: "Wireguard3", Desc: "other", Peers: []string{"X"}, Endpoint: "de.example.com:443"},
		{Name: "Wireguard2", Desc: wgDescPfx + "Amnezia Нидерланды 3.1", Peers: []string{"NEWKEY"}, Endpoint: "nl.example.com:443"},
	}
	c := awgConf{Endpoint: "nl.example.com:443"}
	c.PublicKey = "NEWKEY"
	prev := amPrevWGs(wgs, c)
	if len(prev) != 1 || prev[0] != "Wireguard1" {
		t.Fatalf("prev: %v", prev)
	}

	oldNdm, oldDir := ndm, rnDir
	defer func() { ndm, rnDir = oldNdm, oldDir; am = amState{} }()
	rnDir = t.TempDir()
	amLd, am = true, amState{}
	var wrote []string
	ndm = func(cmd string) (string, error) {
		if cmd == "show running-config" {
			return "ip policy Policy0\n    description miners\n    permit global Wireguard1\n!\n" +
				"ip policy Policy3\n    description other\n    permit global Wireguard3\n!\n", nil
		}
		wrote = append(wrote, cmd)
		return "", nil
	}
	amPinFirst("Wireguard2", prev...)
	j := strings.Join(wrote, "\n")
	if !strings.Contains(j, "ip policy Policy0 permit global Wireguard2 order 0") || strings.Contains(j, "Policy3") {
		t.Fatalf("commands: %v", wrote)
	}
	if len(am.Policies) != 1 || am.Policies[0] != "Policy0" {
		t.Fatalf("policies: %v", am.Policies)
	}

	// политики выбраны пользователем — прежнее подключение не влияет
	am = amState{PolSet: true}
	wrote = nil
	amPinFirst("Wireguard2", prev...)
	if len(wrote) != 0 {
		t.Fatalf("PolSet: %v", wrote)
	}
}
