package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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

func TestResolversFromSite(t *testing.T) {
	setupDevice(t)
	tmp := t.TempDir()
	oldRes, oldUI := resPath, uiPath
	resPath, uiPath = filepath.Join(tmp, "res.txt"), filepath.Join(tmp, "ui.json")
	setMu.Lock()
	oldSet := settings
	settings.ResolversAuto = true
	setMu.Unlock()
	t.Cleanup(func() { resPath, uiPath = oldRes, oldUI; setMu.Lock(); settings = oldSet; setMu.Unlock() })
	os.WriteFile(resPath, []byte("77.88.8.8:53\n"), 0600)

	body, hits := `{"version":1,"rev":"r1","resolvers":["8.8.8.8","9.9.9.9:53"]}`, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != resSitePath || r.Header.Get("Authorization") != "" {
			http.NotFound(w, r)
			return
		}
		hits++
		if r.Header.Get("If-None-Match") == `"r1"` {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", `"r1"`)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	devMu.Lock()
	dev.Site = srv.URL
	devMu.Unlock()
	site = srv.Client()
	rsMu.Lock()
	resState.ETag, resState.Err = "", ""
	rsMu.Unlock()

	if m, err := syncResolvers(false); err != nil || !strings.Contains(m, "обновлены") {
		t.Fatal(m, err)
	}
	if b, _ := os.ReadFile(resPath); string(b) != "8.8.8.8:53\n9.9.9.9:53\n" {
		t.Fatalf("file: %q", b)
	}
	if m, err := syncResolvers(false); err != nil || !strings.Contains(m, "не изменились") {
		t.Fatal("304:", m, err)
	}
	body = `{"version":1,"resolvers":["bad host"]}`
	if _, err := syncResolvers(true); err == nil {
		t.Fatal("bad list accepted")
	}
	if b, _ := os.ReadFile(resPath); string(b) != "8.8.8.8:53\n9.9.9.9:53\n" {
		t.Fatal("bad list overwrote file")
	}
	if hits != 3 {
		t.Fatal("hits", hits)
	}

	// ручное сохранение выключает автообновление
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/resolvers", strings.NewReader(`{"list":"1.1.1.1"}`))
	r.Header.Set("X-Requested-With", "mdui")
	handleAPI(w, r)
	if w.Code != 200 || getSettings().ResolversAuto || !strings.Contains(w.Body.String(), "выключено") {
		t.Fatal(w.Code, w.Body.String(), getSettings().ResolversAuto)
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
