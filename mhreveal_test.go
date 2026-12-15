package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMihomoReveal(t *testing.T) {
	mhMu.Lock()
	old, oldLoaded := mhSt, mhLoaded
	mhLoaded = true
	mhSt = mhState{Items: []*MhItem{{ID: "s1", Kind: "url", URL: "https://sub.example/abc?token=x"}, {ID: "t1", Kind: "single"}}}
	mhMu.Unlock()
	defer func() { mhMu.Lock(); mhSt, mhLoaded = old, oldLoaded; mhMu.Unlock() }()
	call := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handleMihomo(w, httptest.NewRequest(http.MethodPost, "/api/mihomo/reveal", strings.NewReader(body)))
		return w
	}
	if w := call(`{"id":"s1"}`); w.Code != 200 || !strings.Contains(w.Body.String(), "token=x") {
		t.Fatalf("reveal: %d %s", w.Code, w.Body)
	}
	for _, b := range []string{`{"id":"t1"}`, `{"id":"nope"}`} {
		if w := call(b); w.Code != 404 {
			t.Fatalf("%s: want 404, got %d", b, w.Code)
		}
	}
	w := httptest.NewRecorder()
	handleMihomo(w, httptest.NewRequest(http.MethodGet, "/api/mihomo/reveal?id=s1", nil))
	if w.Code != 405 {
		t.Fatalf("GET must be refused, got %d", w.Code)
	}
}
