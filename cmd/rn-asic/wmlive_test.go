package main

import (
	"encoding/json"
	"os"
	"testing"
)

// Живая проверка шифрованного API: WM_IP=… WM_CMD='{"cmd":"set_led","param":"auto"}' go test -run WMLive
func TestWMLive(t *testing.T) {
	ip, c := os.Getenv("WM_IP"), os.Getenv("WM_CMD")
	if ip == "" || c == "" {
		t.Skip("WM_IP / WM_CMD не заданы")
	}
	var cmd map[string]any
	if err := json.Unmarshal([]byte(c), &cmd); err != nil {
		t.Fatal(err)
	}
	pass := os.Getenv("WM_PASS")
	if pass == "" {
		pass = wmDefaultPass
	}
	out, err := wmEncCmd(ip, pass, cmd)
	b, _ := json.Marshal(out)
	t.Logf("resp=%s err=%v", b, err)
	if out != nil {
		t.Logf("code=%v msg=%v", out["Code"], out["Msg"])
	}
	if err != nil {
		t.Fatal(err)
	}
}
