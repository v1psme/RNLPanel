package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const testXhttpLink = "vless://4a891f57-8cb3-4410-83e1-c87d9e48b304@example.com:443?encryption=none&extra=%7B%22mode%22%3A%22packet-up%22%2C%22xPaddingBytes%22%3A%22100-1000%22%7D&fp=chrome&host=example.com&mode=packet-up&path=%2Fv2%2Fapi%2Fuploads&pbk=_egyoB-yb7kBTHEW-u5W57cIsG2BmSsfXxQMR2oKDyw&security=reality&sid=cfe2147ff9d35a&sni=example.com&spx=%2F&support-x25519mlkem768=true&type=xhttp&x_padding_bytes=100-1000#SPb%20Reality"

// Конфиг sing-box: теги, группы, входы, сводная группа, выключенный туннель; если задан SINGBOX_BIN —
// проверка настоящим awgm-box (`check`).
func TestSbConfig(t *testing.T) {
	dir := t.TempDir()
	old := mhDir
	mhDir = func() string { return dir }
	defer func() { mhDir = old }()
	os.MkdirAll(dir+"/providers", 0700)
	os.WriteFile(dir+"/providers/sub1.txt", []byte(testHy2+"\n"+testTrojan+"\n"), 0600)
	st := mhState{Core: "singbox", Secret: "s", Items: []*MhItem{
		{ID: "one", Kind: "single", Label: "SPb", Links: []string{testXhttpLink}, Mode: "select", Port: 12500},
		{ID: "sub1", Kind: "url", Label: "sub", URL: "https://example.com/s", Mode: "url-test", Port: 12501},
		{ID: "agg1", Kind: "agg", Label: "all", Uses: []string{"one", "sub1"}, Mode: "fallback", Port: 12502, Filter: "DE|SPb"},
		{ID: "off", Kind: "single", Label: "off", Links: []string{testTrojan}, Mode: "select", Port: 12503, Disabled: true},
	}}
	b, _, err := sbConfig(st)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Inbounds  []map[string]any `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
	}
	json.Unmarshal(b, &cfg)
	tags := map[string]map[string]any{}
	for _, o := range cfg.Outbounds {
		tags[o["tag"].(string)] = o
	}
	if tags["SPb Reality"] == nil || tags["g-one"]["type"] != "selector" || tags["g-sub1"]["type"] != "urltest" || tags["rn-speed"] == nil {
		t.Fatalf("tags: %v", keys(tags))
	}
	agg := tags["g-agg1"]["outbounds"].([]any)
	if len(agg) != 2 { // SPb Reality + DE Hy2
		t.Fatalf("agg members %v", agg)
	}
	for _, in := range cfg.Inbounds {
		if in["tag"] == "in-off" {
			t.Fatal("disabled item has inbound")
		}
	}
	if !strings.Contains(string(b), `"xhttp"`) {
		t.Fatal("no xhttp transport")
	}
	bin := os.Getenv("SINGBOX_BIN")
	if bin == "" {
		t.Skip("SINGBOX_BIN не задан")
	}
	os.WriteFile(dir+"/singbox.json", b, 0600)
	if out, err := exec.Command(bin, "check", "-c", dir+"/singbox.json", "-D", dir).CombinedOutput(); err != nil {
		t.Fatalf("check: %v\n%s", err, out)
	}
}

func keys(m map[string]map[string]any) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}
