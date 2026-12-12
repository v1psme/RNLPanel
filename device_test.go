package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSite — минимальная имитация /api/device/* по контракту v1 (PLAN раздел 6).
type fakeSite struct {
	mu        sync.Mutex
	token     string
	revoked   bool
	rev       string
	events    []siteEvent
	pairBody  map[string]string
	lastAuth  string
	lastIfNM  string
	eventHits int
}

func (f *fakeSite) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if !strings.HasPrefix(r.UserAgent(), "RNKeenPanel/") || r.Header.Get("X-Device-Id") == "" {
			t.Errorf("%s: missing UA/X-Device-Id", r.URL.Path)
		}
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		f.lastAuth = auth
		if r.URL.Path != "/api/device/pair" && (auth != f.token || f.revoked) {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":"unauthorized"}`)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/device/pair":
			json.NewDecoder(r.Body).Decode(&f.pairBody)
			if f.pairBody["code"] != "ABCD-EFGH" {
				w.WriteHeader(404)
				io.WriteString(w, `{"error":"invalid_code","message":"x"}`)
				return
			}
			f.token = "tok-123"
			io.WriteString(w, `{"token":"tok-123","subscriptionId":"sub1","deviceName":"Test","pollSeconds":900}`)
		case "GET /api/device/config":
			f.lastIfNM = r.Header.Get("If-None-Match")
			if f.lastIfNM == `"`+f.rev+`"` {
				w.WriteHeader(304)
				return
			}
			w.Header().Set("ETag", `"`+f.rev+`"`)
			io.WriteString(w, `{"version":1,"rev":"`+f.rev+`","pollSeconds":600,
			 "subscription":{"id":"sub1","active":true,"expiresAt":"2027-01-01T00:00:00Z"},
			 "masterdns":{"enabled":false,"link":null,"readyAt":null},
			 "freeturn":{"enabled":false,"quotaBlocked":true,"defaultProvider":null,"providers":{"vk":{"links":["https://vk.ru/call/join/x"]}},
			   "locations":[{"code":"estonia","nameRu":"Эстония","online":true,"link":"freeturn://secret","wg":{"privateKey":"SECRETKEY"}}]},
			 "qwdtt":{"enabled":false,"lockedNode":null,"nodes":[{"code":"amster","nameRu":"Амстердам","blocked":false,"link":"qwdtt://secretpass"}]}}`)
		case "POST /api/device/events":
			f.eventHits++
			var in struct{ Events []siteEvent }
			json.NewDecoder(r.Body).Decode(&in)
			f.events = append(f.events, in.Events...)
			w.WriteHeader(202)
			io.WriteString(w, `{"accepted":1}`)
		case "DELETE /api/device/self":
			f.revoked = true
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	})
}

func setupDevice(t *testing.T) *fakeSite {
	t.Helper()
	d := t.TempDir()
	rnDir, devPath, siteCfgPath = d+"/rn", d+"/rn/device.json", d+"/rn/site-config.json"
	f := &fakeSite{rev: "r1"}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	site = srv.Client()
	dev = Device{}
	devState.cfg = nil
	devState.lastErr, devState.subNote, devState.mdnsNote = "", "", ""
	evQueue, evLastAt = nil, time.Time{}
	loadDevice()
	dev.Site = srv.URL
	return f
}

func TestNormCode(t *testing.T) {
	for in, want := range map[string]string{"abcd-efgh": "ABCD-EFGH", " ABCDEFGH ": "ABCD-EFGH", "ab cd ef gh": "ABCD-EFGH"} {
		if got, err := normCode(in); err != nil || got != want {
			t.Errorf("normCode(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "ABC", "ABCD-EFG!", "ABCDEFGHI"} {
		if _, err := normCode(bad); err == nil {
			t.Errorf("normCode(%q) accepted", bad)
		}
	}
}

func TestPairPollUnpair(t *testing.T) {
	f := setupDevice(t)
	if len(dev.ID) != 32 {
		t.Fatalf("deviceId %q", dev.ID)
	}
	id := dev.ID

	if _, err := pairDevice("wxyz-0000"); err == nil || !strings.Contains(err.Error(), "код не подошёл") {
		t.Fatalf("bad code: %v", err)
	}
	msg, err := pairDevice("abcdefgh")
	if err != nil {
		t.Fatalf("pair: %v", err)
	}
	if f.pairBody["deviceId"] != id || f.pairBody["panelVersion"] == "" {
		t.Errorf("pair body %v", f.pairBody)
	}
	if !strings.Contains(msg, "MasterDNS выключен на сайте") {
		t.Errorf("pair msg %q", msg)
	}
	if dev.Token != "tok-123" || dev.Poll != 600 || dev.ETag != `"r1"` {
		t.Errorf("dev after pair: token=%v poll=%d etag=%q", dev.Token != "", dev.Poll, dev.ETag)
	}
	st, _ := os.Stat(devPath)
	if st.Mode().Perm() != 0600 {
		t.Errorf("device.json mode %v", st.Mode())
	}
	st, _ = os.Stat(siteCfgPath)
	if st.Mode().Perm() != 0600 {
		t.Errorf("site-config.json mode %v", st.Mode())
	}

	// второй опрос — 304
	if m, err := pollConfig(); err != nil || m != "Изменений на сайте нет." || f.lastIfNM != `"r1"` {
		t.Errorf("304 poll: %q %v ifnm=%q", m, err, f.lastIfNM)
	}

	// статус не содержит секретов
	b, _ := json.Marshal(deviceStatus())
	for _, secret := range []string{"tok-123", "SECRETKEY", "freeturn://", "qwdtt://", "secretpass"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("status leaks %q: %s", secret, b)
		}
	}
	if !strings.Contains(string(b), `"quotaBlocked":true`) || !strings.Contains(string(b), "Эстония") {
		t.Errorf("status lacks freeturn summary: %s", b)
	}

	// события уходят пачкой
	queueEvent("client_down", "masterdns", strings.Repeat("x", 600))
	sendEvents()
	if len(f.events) != 1 || len(f.events[0].Detail) != 500 || f.events[0].Type != "client_down" {
		t.Fatalf("events %+v", f.events)
	}
	if _, err := time.Parse(time.RFC3339, f.events[0].TS); err != nil {
		t.Errorf("ts %q", f.events[0].TS)
	}
	queueEvent("client_up", "masterdns", "")
	sendEvents() // раньше 60 с — не шлём
	if f.eventHits != 1 {
		t.Errorf("events sent too often: %d", f.eventHits)
	}

	// отзыв на сайте → 401 → отвязан, последний конфиг остаётся
	f.mu.Lock()
	f.revoked = true
	f.mu.Unlock()
	if _, err := pollConfig(); err == nil || dev.Token != "" || dev.Unpaired == "" {
		t.Errorf("401: err=%v token=%v unpaired=%q", err, dev.Token != "", dev.Unpaired)
	}
	if _, err := os.Stat(siteCfgPath); err != nil {
		t.Errorf("last config dropped on 401")
	}

	// повторная привязка и отвязка из панели
	f.mu.Lock()
	f.revoked = false
	f.mu.Unlock()
	if _, err := pairDevice("ABCD-EFGH"); err != nil {
		t.Fatal(err)
	}
	if dev.ID != id {
		t.Errorf("deviceId changed")
	}
	unpairDevice()
	if !f.revoked || dev.Token != "" {
		t.Errorf("unpair: revoked=%v", f.revoked)
	}
	if _, err := os.Stat(siteCfgPath); !os.IsNotExist(err) {
		t.Errorf("site config kept after unpair")
	}

	// deviceId переживает перезапуск
	dev = Device{}
	loadDevice()
	if dev.ID != id {
		t.Errorf("deviceId not persisted")
	}
}

func TestManualMarksAndUseSite(t *testing.T) {
	setupDevice(t)
	markManual("masterdns")
	if !isManual("masterdns") {
		t.Fatal("not manual")
	}
	if _, err := pairDevice("ABCD-EFGH"); err != nil {
		t.Fatal(err)
	}
	if isManual("masterdns") {
		t.Error("pairing should reset manual flag")
	}
}

func TestNormKey(t *testing.T) {
	for in, want := range map[string]string{
		"https://conversion.example.com/invite/AbC_12-xyz9876543": "AbC_12-xyz9876543",
		"https://h/invite/AbC_12-xyz9876543/?x=1":                 "AbC_12-xyz9876543",
		" AbC_12-xyz9876543 ":                                     "AbC_12-xyz9876543",
	} {
		if got, err := normKey(in); err != nil || got != want {
			t.Errorf("normKey(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "short", "https://h/invite/", "vless://abc@host:443"} {
		if _, err := normKey(bad); err == nil {
			t.Errorf("normKey(%q) accepted", bad)
		}
	}
}

func TestManualLinks(t *testing.T) {
	setupDevice(t)
	ft := "freeturn://" + base64URL(`{"v":1,"provider":"vk","peer":"1.2.3.4:56100","name":"Эстония #1","vk":"https://vk.com/call/join/a,https://vk.com/call/join/b","wg":"[Interface]\nPrivateKey = SECRETWG\n"}`)
	if _, err := setManual("freeturn", ft+"\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := setManual("qwdtt", "qwdtt://config?name=amster&pass=SECRETPASS&peer=h.example&workers=18&mode=wg&vk=a,b"); err != nil {
		t.Fatal(err)
	}
	if _, err := setManual("qwdtt", "qwdtt://config?name=x"); err == nil {
		t.Error("qwdtt without peer accepted")
	}
	b, _ := json.Marshal(manualStatus())
	for _, sec := range []string{"SECRETWG", "SECRETPASS", "vk.com/call"} {
		if strings.Contains(string(b), sec) {
			t.Errorf("status leaks %q: %s", sec, b)
		}
	}
	if !isManual("freeturn") || !isManual("qwdtt") {
		t.Error("manual flags not set")
	}
	st, _ := os.Stat(manualPath())
	if st.Mode().Perm() != 0600 {
		t.Errorf("mode %v", st.Mode())
	}
	clearManual("qwdtt")
	if isManual("qwdtt") || loadManual().QWDTT != "" {
		t.Error("clear failed")
	}
}

func base64URL(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestSubLabel(t *testing.T) {
	for _, c := range [][3]string{
		{"Семейная", "cmx39hpe300cgps07uf2x3ee6", "Семейная"},
		{"  ", "cmx39hpe300cgps07uf2x3ee6", "подписка …2x3ee6"},
		{"", "abc", "подписка …abc"},
		{"", "", ""},
	} {
		if got := subLabel(c[0], c[1]); got != c[2] {
			t.Errorf("subLabel(%q,%q)=%q want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestQWDTTAuth(t *testing.T) {
	q, err := parseQWDTTLink("qwdtt://config?name=a&pass=p&peer=cdn02.vkname.com:443&workers=4&auth=teams")
	if err != nil || q.Auth != "teams" || len(q.VK) != 0 {
		t.Fatalf("parse: %+v %v", q, err)
	}
	if a := qwdttAuthArgs(q); len(a) != 2 || a[0] != "-vk-auth" || a[1] != "teams" {
		t.Fatalf("args %v", a)
	}
	if _, err := parseQWDTTLink("qwdtt://config?pass=p&peer=x:1&auth=$(rm)"); err == nil {
		t.Fatal("bad auth accepted")
	}
	if vkCount("") != 0 || vkCount("a,,b") != 2 {
		t.Fatal("vkCount")
	}
}
