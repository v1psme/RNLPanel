package main

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const testVless = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=6ba85179e30d4fc2&type=tcp&flow=xtls-rprx-vision#NL%20Amsterdam"
const testHy2 = "hysteria2://pass@example.org:8443?sni=example.org#DE%20Hy2"
const testTrojan = "trojan://pw@example.net:443?security=tls&type=ws&path=%2Fws&sni=example.net#trojan-ws"

func TestMhLinks(t *testing.T) {
	l, err := mhLinks("# comment\n\n" + testVless + "\n" + testHy2 + "\n")
	if err != nil || len(l) != 2 {
		t.Fatal(l, err)
	}
	if _, err := mhLinks("hello world"); err == nil {
		t.Fatal("prose accepted")
	}
	if mhLinkName(testVless) != "NL Amsterdam" {
		t.Fatal(mhLinkName(testVless))
	}
	if mhMaskURL("https://sub.example.com/api/v1/client/subscribe?token=SECRET") != "https://sub.example.com/…" {
		t.Fatal("mask")
	}
	if mhPublicURL("http://192.168.1.1/sub") == nil || mhPublicURL("https://127.0.0.1/") == nil || mhPublicURL("https://sub.example.com/x") != nil {
		t.Fatal("url check")
	}
	if mhAssetName("arm64", "v1.19.35") != "mihomo-linux-arm64-v1.19.35.gz" || mhAssetName("mipsle", "v1") != "mihomo-linux-mipsle-softfloat-v1.gz" {
		t.Fatal("asset")
	}
	if d := mhDesc(`My "sub" ; rm -rf`); strings.ContainsAny(d, `";`) || !strings.HasPrefix(d, mhDescPfx) {
		t.Fatal(d)
	}
}

func TestParseProxies(t *testing.T) {
	rc := `interface Proxy0
    description MasterDNS
    proxy protocol socks5
    proxy upstream 127.0.0.1 18000
    up
!
interface Proxy3
    description "Mihomo: NL"
    proxy upstream 127.0.0.1 12000
!
interface Wireguard0
!`
	l := parseProxies(rc)
	if len(l) != 2 || l[1].Name != "Proxy3" || l[1].Desc != "Mihomo: NL" || l[1].Upstream != "127.0.0.1:12000" {
		t.Fatalf("%+v", l)
	}
	if freeProxyName(l) != "Proxy1" {
		t.Fatal(freeProxyName(l))
	}
	st := mhState{Items: []*MhItem{{Port: 12000}}}
	p, _ := mhFreePort(st, func(p int) bool { return p == 12001 })
	if p != 12002 {
		t.Fatal(p)
	}
}

// TestMhConfigReal — конфиг проверяется настоящим mihomo, если задан MIHOMO_BIN (иначе пропуск).
func TestMhConfigReal(t *testing.T) {
	bin := os.Getenv("MIHOMO_BIN")
	if bin == "" {
		t.Skip("MIHOMO_BIN не задан")
	}
	dir := t.TempDir()
	old := mhDir
	mhDir = func() string { return dir }
	defer func() { mhDir = old }()
	st := mhState{Secret: "s3cret", Items: []*MhItem{
		{ID: "aaaa1111", Kind: "single", Label: "NL", Links: []string{testVless}, Mode: "select", Port: 12500},
		{ID: "bbbb2222", Kind: "inline", Label: "grp", Links: []string{testHy2, testTrojan}, Mode: "url-test", Port: 12501, Filter: "DE|trojan"},
		{ID: "cccc3333", Kind: "agg", Label: "all", Uses: []string{"aaaa1111", "bbbb2222", "dddd4444"}, Mode: "fallback", Port: 12502, TestURL: "https://cp.cloudflare.com/", IntervalSec: 120},
		{ID: "dddd4444", Kind: "inline", Label: "off", Links: []string{testTrojan}, Mode: "url-test", Port: 12503, Disabled: true, Iface: "lo"},
		{ID: "eeee5555", Kind: "inline", Label: "iface", Links: []string{testTrojan}, Mode: "url-test", Port: 12504, Iface: "lo", ToleranceMs: 150},
	}}
	if err := mhWriteFiles(st); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "-t", "-d", dir, "-f", dir+"/config.yaml").CombinedOutput()
	if err != nil {
		t.Fatalf("mihomo -t: %v\n%s", err, out)
	}
	// запуск и проверка, что ссылки разобраны в серверы и входы слушают
	cfg, _ := os.ReadFile(dir + "/config.yaml")
	cfg = []byte(strings.Replace(string(cfg), mhAPIAddr, "127.0.0.1:19190", 1))
	os.WriteFile(dir+"/config.yaml", cfg, 0600)
	cmd := exec.Command(bin, "-d", dir, "-f", dir+"/config.yaml")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	var provs map[string]mhProviderInfo
	for i := 0; i < 40; i++ {
		time.Sleep(250 * time.Millisecond)
		req, _ := newReq("http://127.0.0.1:19190/providers/proxies", "s3cret")
		r, err := mhHTTP.Do(req)
		if err != nil {
			continue
		}
		var j struct{ Providers map[string]mhProviderInfo }
		json.NewDecoder(r.Body).Decode(&j)
		r.Body.Close()
		provs = j.Providers
		break
	}
	if len(provs["p-aaaa1111"].Proxies) != 1 || len(provs["p-bbbb2222"].Proxies) != 2 {
		t.Fatalf("providers: single=%d inline=%d", len(provs["p-aaaa1111"].Proxies), len(provs["p-bbbb2222"].Proxies))
	}
	if n := provs["p-aaaa1111"].Proxies[0].Name; n != "NL Amsterdam" {
		t.Fatalf("name %q", n)
	}
	req, _ := newReq("http://127.0.0.1:19190/proxies/"+url.PathEscape("g-bbbb2222"), "s3cret")
	r, err := mhHTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var g mhProxyInfo
	json.NewDecoder(r.Body).Decode(&g)
	r.Body.Close()
	if g.Type != "URLTest" || len(g.All) != 2 {
		t.Fatalf("group %+v", g)
	}
	for _, p := range []int{12500, 12501, 12502, 12504, mhSpeedPort} {
		if !portListening(p) {
			t.Fatalf("port %d not listening", p)
		}
	}
	if portListening(12503) {
		t.Fatal("disabled item still listening")
	}
	if _, ok := provs["p-dddd4444"]; ok {
		t.Fatal("disabled provider loaded")
	}
}

func TestMhHeaders(t *testing.T) {
	h, err := mhParseHeaders("user-agent: Happ/4.6\nX-HWID: abc\nHost: evil\n")
	if err != nil || h["User-Agent"] != "Happ/4.6" || h["X-Hwid"] != "abc" || h["Host"] != "" {
		t.Fatal(h, err)
	}
	if _, err := mhParseHeaders("no colon"); err == nil {
		t.Fatal("bad header accepted")
	}
	if h, _ := mhParseHeaders("-"); h != nil {
		t.Fatal("dash must clear")
	}
}
