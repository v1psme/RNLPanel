package main

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseResolverList(t *testing.T) {
	got, err := parseResolverList([]string{" 77.88.8.8", "77.88.8.8:53", "1.1.1.1:5353", ""})
	if err != nil || strings.Join(got, ",") != "77.88.8.8:53,1.1.1.1:5353" {
		t.Fatal(got, err)
	}
	for _, bad := range [][]string{{}, {"dns.google"}, {"1.2.3.4; rm"}} {
		if _, err := parseResolverList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

const dpVersion = `           release: 5.02.B.2.0-2
        components: base,dhcpd,dns-
                    filter,dns-https,dns-tls,dot1x,
                    ntfs
             model: Giga
`

const dpRC = `system
    hostname x
!
dns-proxy
    tls upstream 1.1.1.1 853 sni cloudflare-dns.com
    tls upstream 8.8.8.8
    https upstream https://dns.google/dns-query dnsm
    https upstream https://old.example.com/dns-query dnsm
!
interface Proxy1
!
`

func fakeDNSNdm(t *testing.T, version, rc string) *[]string {
	var cmds []string
	old := ndm
	ndm = func(cmd string) (string, error) {
		switch cmd {
		case "show version":
			return version, nil
		case "show running-config":
			return rc, nil
		}
		cmds = append(cmds, cmd)
		return "ok", nil
	}
	t.Cleanup(func() { ndm = old })
	return &cmds
}

func TestDNSComponents(t *testing.T) {
	fakeDNSNdm(t, dpVersion, "")
	if m := dnsMissingComponents(); m != "" {
		t.Fatal("wrapped list:", m)
	}
	fakeDNSNdm(t, strings.Replace(dpVersion, "dns-tls,", "", 1), "")
	if m := dnsMissingComponents(); !strings.Contains(m, "DNS-over-TLS") || strings.Contains(m, "HTTPS") {
		t.Fatal(m)
	}
}

func TestDNSProfileValidate(t *testing.T) {
	p := dnsProfile{Version: 1, Rev: "r-1", DoT: []dpDoT{{Address: "1.2.3.4", SNI: "dns.example.com"}}, DoH: []dpDoH{{URL: "https://dns.example.com/dns-query"}}}
	if err := p.validate(); err != nil || p.DoT[0].Port != 853 || p.DoH[0].Format != "dnsm" {
		t.Fatal(err, p)
	}
	for _, bad := range []dnsProfile{
		{Version: 2, DoT: p.DoT},
		{Version: 1},
		{Version: 1, DoT: []dpDoT{{Address: "dns.example.com"}}},
		{Version: 1, DoT: []dpDoT{{Address: "1.2.3.4", SNI: "a b"}}},
		{Version: 1, DoT: []dpDoT{{Address: "1.2.3.4"}}},
		{Version: 1, Rev: "bad rev\n", DoT: []dpDoT{{Address: "1.2.3.4", SNI: "dns.example.com"}}},
		{Version: 1, DoH: []dpDoH{{URL: "http://dns.example.com/q"}}},
		{Version: 1, DoH: []dpDoH{{URL: "https://dns.example.com/q; reboot"}}},
		{Version: 1, DoH: []dpDoH{{URL: "https://dns.example.com/q", Format: "xml"}}},
	} {
		if bad.validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestApplyDNSProfile(t *testing.T) {
	p := dnsProfile{Version: 1, DoT: []dpDoT{{Address: "1.1.1.1", Port: 853, SNI: "cloudflare-dns.com"}, {Address: "9.9.9.9", Port: 853, SNI: "dns.quad9.net"}},
		DoH: []dpDoH{{URL: "https://dns.google/dns-query", Format: "dnsm"}}}
	prev := dpState{DoH: []dpDoH{{URL: "https://old.example.com/dns-query"}}}

	cmds := fakeDNSNdm(t, dpVersion, dpRC)
	add, rm, err := applyDNSProfile(p, prev, false, false)
	want := "dns-proxy tls upstream 9.9.9.9 853 sni dns.quad9.net|dns-proxy no https upstream https://old.example.com/dns-query|system configuration save"
	if err != nil || add != 1 || rm != 1 || strings.Join(*cmds, "|") != want {
		t.Fatal(add, rm, err, *cmds)
	}

	cmds = fakeDNSNdm(t, dpVersion, dpRC)
	add, rm, err = applyDNSProfile(p, dpState{}, true, false)
	want = "dns-proxy tls upstream 9.9.9.9 853 sni dns.quad9.net|dns-proxy no tls upstream 8.8.8.8 853|dns-proxy no https upstream https://old.example.com/dns-query|system configuration save"
	if err != nil || add != 1 || rm != 2 || strings.Join(*cmds, "|") != want {
		t.Fatal(add, rm, err, *cmds)
	}

	cmds = fakeDNSNdm(t, dpVersion, dpRC)
	p2 := dnsProfile{Version: 1, DoT: []dpDoT{{Address: "1.1.1.1", Port: 853}, {Address: "8.8.8.8", Port: 853}}, DoH: []dpDoH{{URL: "https://dns.google/dns-query"}, {URL: "https://old.example.com/dns-query"}}}
	if add, rm, err = applyDNSProfile(p2, dpState{}, true, false); err != nil || add+rm != 0 || len(*cmds) != 0 {
		t.Fatal("no-op:", add, rm, err, *cmds)
	}
}

func TestDNSProfileSettings(t *testing.T) {
	tmp := t.TempDir()
	oldUI := uiPath
	uiPath = filepath.Join(tmp, "ui.json")
	setMu.Lock()
	oldSet := settings
	setMu.Unlock()
	t.Cleanup(func() { uiPath = oldUI; setMu.Lock(); settings = oldSet; setMu.Unlock() })
	call := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/settings", strings.NewReader(body))
		r.Header.Set("X-Requested-With", "mdui")
		handleAPI(w, r)
		return w
	}
	fakeDNSNdm(t, strings.Replace(dpVersion, "dns-https,", "", 1), "")
	if w := call(`{"dnsProfileAuto":true}`); w.Code != 400 || !strings.Contains(w.Body.String(), "DNS-over-HTTPS") || getSettings().DNSProfileAuto {
		t.Fatal(w.Code, w.Body.String())
	}
	fakeDNSNdm(t, dpVersion, "")
	if w := call(`{"dnsProfileAuto":true}`); w.Code != 200 || !getSettings().DNSProfileAuto {
		t.Fatal(w.Code, w.Body.String())
	}
	if b, _ := os.ReadFile(uiPath); !strings.Contains(string(b), `"dnsProfileAuto":true`) {
		t.Fatal(string(b))
	}
}

const dpWanRC = `interface GigabitEthernet1
    ip address dhcp
    ip global 56784
!
interface PPPoE0
    ip global 1000
    ip no name-servers
!
interface Wireguard4
    ip global 26208
!
interface Bridge0
    ip dhcp client dns-routes
!
dns-proxy
    tls upstream 1.1.1.1 853 sni cloudflare-dns.com
!
`

func TestWanDNS(t *testing.T) {
	w := wanDNS(dpWanRC)
	if len(w) != 2 || w["GigabitEthernet1"] || !w["PPPoE0"] {
		t.Fatal(w)
	}
}

func TestNoISPGated(t *testing.T) {
	st := dpState{DoT: []dpDoT{{Address: "1.1.1.1", Port: 853}}}
	cmds := fakeDNSNdm(t, dpVersion, dpWanRC)
	if ok, err := dpProfilePresent(st); err != nil || !ok {
		t.Fatal("present", ok, err)
	}
	if ok, _ := dpProfilePresent(dpState{DoT: []dpDoT{{Address: "9.9.9.9", Port: 853}}}); ok {
		t.Fatal("missing server reported present")
	}
	n, err := applyNoISP(&st)
	want := "interface GigabitEthernet1 no ip name-servers|interface GigabitEthernet1 no ipv6 name-servers|system configuration save"
	if err != nil || n != 1 || strings.Join(*cmds, "|") != want || strings.Join(st.NoISP, ",") != "GigabitEthernet1" {
		t.Fatal(n, err, *cmds, st.NoISP)
	}

	tmp := t.TempDir()
	oldSP := dpStatePath
	dpStatePath = filepath.Join(tmp, "dp.json")
	t.Cleanup(func() { dpStatePath = oldSP })
	b, _ := json.Marshal(st)
	os.WriteFile(dpStatePath, b, 0600)
	cmds = fakeDNSNdm(t, dpVersion, dpWanRC)
	if n, err := restoreISP(); err != nil || n != 1 || !strings.HasPrefix(strings.Join(*cmds, "|"), "interface GigabitEthernet1 ip name-servers|") {
		t.Fatal(n, err, *cmds) // PPPoE0 отключил не панель — не трогаем
	}
	if loadDPState().NoISP != nil {
		t.Fatal("state not cleared")
	}
}

func TestNoISPNeedsProfile(t *testing.T) {
	tmp := t.TempDir()
	oldUI := uiPath
	uiPath = filepath.Join(tmp, "ui.json")
	setMu.Lock()
	oldSet := settings
	settings.DNSProfileAuto = false
	setMu.Unlock()
	t.Cleanup(func() { uiPath = oldUI; setMu.Lock(); settings = oldSet; setMu.Unlock() })
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/settings", strings.NewReader(`{"dnsNoIsp":true}`))
	r.Header.Set("X-Requested-With", "mdui")
	handleAPI(w, r)
	if w.Code != 400 || getSettings().DNSNoISP {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestDNSFallback(t *testing.T) {
	tmp := t.TempDir()
	oldSP := dpStatePath
	dpStatePath = filepath.Join(tmp, "dp.json")
	setMu.Lock()
	oldSet := settings
	settings.DNSProfileAuto, settings.DNSProfilePrune = true, false
	setMu.Unlock()
	oldT, oldH := dpProbeDoT, dpProbeDoH
	t.Cleanup(func() {
		dpStatePath = oldSP
		dpProbeDoT, dpProbeDoH = oldT, oldH
		setMu.Lock()
		settings = oldSet
		setMu.Unlock()
	})

	p := dnsProfile{Version: 1, DoT: []dpDoT{{Address: "1.1.1.1", SNI: "cloudflare-dns.com"}, {Address: "77.88.8.8", SNI: "common.dot.dns.yandex.net", Fallback: true}},
		DoH: []dpDoH{{URL: "https://yandex.example.com/dns-query", Fallback: true}}}
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	if (&dnsProfile{Version: 1, DoT: []dpDoT{{Address: "77.88.8.8", Fallback: true}}}).validate() == nil {
		t.Fatal("fallback-only profile accepted")
	}
	// обычный режим: резервных в Keenetic нет (чужой 8.8.8.8 не трогаем)
	cmds := fakeDNSNdm(t, dpVersion, dpRC)
	if _, _, err := applyDNSProfile(p, dpState{}, false, false); err != nil || strings.Contains(strings.Join(*cmds, "|"), "77.88.8.8") {
		t.Fatal(err, *cmds)
	}
	b, _ := json.Marshal(dpState{DoT: p.DoT, DoH: p.DoH})
	os.WriteFile(dpStatePath, b, 0600)
	down := true
	dpProbeDoT = func(d dpDoT, _ time.Duration) error {
		if d.Fallback {
			t.Fatal("fallback probed")
		}
		if down {
			return errors.New("timeout")
		}
		return nil
	}
	dpProbeDoH = func(dpDoH, time.Duration) error { t.Fatal("fallback DoH probed"); return nil }
	dpHealth.fails, dpHealth.oks = 0, 0
	cmds = fakeDNSNdm(t, dpVersion, dpRC)
	for i := 0; i < 2; i++ {
		dpHealthStep()
	}
	if len(*cmds) != 0 || loadDPState().FallbackOn {
		t.Fatal("switched too early", *cmds)
	}
	dpHealthStep()
	if !loadDPState().FallbackOn || !strings.Contains(strings.Join(*cmds, "|"), "dns-proxy tls upstream 77.88.8.8 853 sni common.dot.dns.yandex.net") ||
		!strings.Contains(strings.Join(*cmds, "|"), "dns-proxy https upstream https://yandex.example.com/dns-query dnsm") {
		t.Fatal("fallback not added", *cmds)
	}
	// основные вернулись: после 3 удач резерв убирается
	down = true
	rc := strings.Replace(dpRC, "!\ninterface Proxy1", "    tls upstream 77.88.8.8 853 sni common.dot.dns.yandex.net\n    https upstream https://yandex.example.com/dns-query dnsm\n!\ninterface Proxy1", 1)
	cmds = fakeDNSNdm(t, dpVersion, rc)
	down = false
	for i := 0; i < 3; i++ {
		dpHealthStep()
	}
	j := strings.Join(*cmds, "|")
	if loadDPState().FallbackOn || !strings.Contains(j, "dns-proxy no tls upstream 77.88.8.8 853") || !strings.Contains(j, "dns-proxy no https upstream https://yandex.example.com/dns-query") || strings.Contains(j, "8.8.8.8 853|") && strings.Contains(j, "no tls upstream 8.8.8.8") {
		t.Fatal("fallback not removed", *cmds)
	}
}

func TestDNSISPBack(t *testing.T) {
	tmp := t.TempDir()
	oldSP := dpStatePath
	dpStatePath = filepath.Join(tmp, "dp.json")
	setMu.Lock()
	oldSet := settings
	settings.DNSProfileAuto, settings.DNSNoISP = true, true
	setMu.Unlock()
	oldT := dpProbeDoT
	t.Cleanup(func() { dpStatePath = oldSP; dpProbeDoT = oldT; setMu.Lock(); settings = oldSet; setMu.Unlock() })
	b, _ := json.Marshal(dpState{DoT: []dpDoT{{Address: "1.1.1.1", Port: 853, SNI: "x.example.com"}}, NoISP: []string{"GigabitEthernet1"}})
	os.WriteFile(dpStatePath, b, 0600)
	down := true
	dpProbeDoT = func(dpDoT, time.Duration) error {
		if down {
			return errors.New("timeout")
		}
		return nil
	}
	dpHealth.fails, dpHealth.oks = 0, 0
	cmds := fakeDNSNdm(t, dpVersion, dpWanRC)
	for i := 0; i < 3; i++ {
		dpHealthStep()
	}
	if st := loadDPState(); !st.ISPBack || !strings.HasPrefix(strings.Join(*cmds, "|"), "interface GigabitEthernet1 ip name-servers|") {
		t.Fatal("ISP DNS not restored", st, *cmds)
	}
	down = false
	cmds = fakeDNSNdm(t, dpVersion, dpWanRC)
	for i := 0; i < 3; i++ {
		dpHealthStep()
	}
	if st := loadDPState(); st.ISPBack || !strings.HasPrefix(strings.Join(*cmds, "|"), "interface GigabitEthernet1 no ip name-servers|") || len(st.NoISP) != 1 {
		t.Fatal("ISP DNS not disabled again", st, *cmds)
	}
}

func TestDNSWire(t *testing.T) {
	q, id := dnsQuery("ya.ru")
	if len(q) != 12+1+2+1+2+1+4 {
		t.Fatal(len(q))
	}
	resp := append([]byte{byte(id >> 8), byte(id), 0x81, 0x80}, q[4:]...)
	if !dnsAnswerOK(resp, id) || dnsAnswerOK(resp, id+1) || dnsAnswerOK(q, id) {
		t.Fatal("answer check")
	}
}

func TestSubHeaders(t *testing.T) {
	subHdrOnce = sync.Once{}
	devMu.Lock()
	dev.ID = "0123456789abcdef0123456789abcdef"
	devMu.Unlock()
	h := subHeaders(map[string]string{"x-device-model": "Mine"})
	if len(h["X-Hwid"]) != 16 || strings.Contains(dev.ID, h["X-Hwid"]) || h["X-Device-Model"] != "Mine" || h["X-Device-Os"] != "Linux" {
		t.Fatal(h)
	}
	if subHeaders(nil)["X-Hwid"] != h["X-Hwid"] {
		t.Fatal("hwid not stable")
	}
}

func TestAuditFixes(t *testing.T) {
	// L2: ключ с отступом и [таблица] в конце — защищённые значения всё равно наверху
	txt := fixLocal(" LISTEN_IP = \"0.0.0.0\"\nDOMAINS = [\"t.example.com\"]\n[extra]\nfoo = 1\n")
	if strings.Contains(txt, "0.0.0.0") || strings.Index(txt, `LISTEN_IP = "127.0.0.1"`) > strings.Index(txt, "[extra]") ||
		strings.Index(txt, "LISTEN_PORT") > strings.Index(txt, "[extra]") {
		t.Fatal(txt)
	}
	// H3: workers — только число
	if _, err := parseQWDTTLink("qwdtt://x?workers=%3Cimg%20src%3Dx%3E"); err == nil {
		t.Fatal("html workers accepted")
	}
	// L3: локальные адреса
	if !localIP(net.ParseIP("127.0.0.1")) || !localIP(net.ParseIP("192.168.1.1")) || localIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("localIP")
	}
	if subCheckRedirect(httptest.NewRequest("GET", "http://192.168.1.1/x", nil), nil) == nil {
		t.Fatal("redirect to LAN allowed")
	}
	// L1: /api/test — только POST, метод PUT отклоняется
	for _, m := range []string{"GET", "PUT"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(m, "/api/test", nil)
		r.Header.Set("X-Requested-With", "mdui")
		handleAPI(w, r)
		if w.Code != 405 {
			t.Fatal(m, w.Code)
		}
	}
}

func TestLoginChallenge(t *testing.T) {
	const realm, ch, pass = "Keenetic Giga", "CHAL123", "s3cr:et"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			http.SetCookie(w, &http.Cookie{Name: "sess", Value: "k1"})
			w.Header().Set("X-NDM-Realm", realm)
			w.Header().Set("X-NDM-Challenge", ch)
			w.WriteHeader(401)
			return
		}
		var in struct{ Login, Password string }
		json.NewDecoder(r.Body).Decode(&in)
		m := md5.Sum([]byte(in.Login + ":" + realm + ":" + pass))
		want := sha256.Sum256([]byte(ch + hex.EncodeToString(m[:])))
		if c, err := r.Cookie("sess"); err != nil || c.Value != "k1" || in.Password != hex.EncodeToString(want[:]) {
			w.WriteHeader(401)
			return
		}
	}))
	defer srv.Close()
	old := authURL
	authURL = srv.URL
	t.Cleanup(func() { authURL = old })
	post := func(h http.HandlerFunc, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("X-Requested-With", "mdui")
		r.RemoteAddr = "192.168.1.50:1234"
		h(w, r)
		return w
	}
	login := func(p string) (*httptest.ResponseRecorder, string) {
		w := post(handleLoginChallenge, "/login/challenge", "")
		var c struct{ ID, Realm, Challenge string }
		json.Unmarshal(w.Body.Bytes(), &c)
		if c.Realm != realm || c.Challenge != ch || c.ID == "" {
			t.Fatal("challenge", w.Code, w.Body.String())
		}
		m := md5.Sum([]byte("admin:" + c.Realm + ":" + p))
		hs := sha256.Sum256([]byte(c.Challenge + hex.EncodeToString(m[:])))
		return post(handleLogin, "/login", `{"login":"admin","id":"`+c.ID+`","hash":"`+hex.EncodeToString(hs[:])+`"}`), c.ID
	}
	w, id := login(pass)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Set-Cookie"), "mdui=") {
		t.Fatal("login", w.Code, w.Body.String())
	}
	// повтор того же challenge и пароль открытым текстом не принимаются
	if w := post(handleLogin, "/login", `{"login":"admin","id":"`+id+`","hash":"`+strings.Repeat("a", 64)+`"}`); w.Code != 400 {
		t.Fatal("replay", w.Code)
	}
	if w := post(handleLogin, "/login", `{"login":"admin","password":"`+pass+`"}`); w.Code != 400 {
		t.Fatal("plain password accepted", w.Code)
	}
	if w, _ := login("wrong"); w.Code != 401 {
		t.Fatal("wrong pass", w.Code)
	}
}
