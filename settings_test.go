package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Роутер без MasterDNS (нет /opt/etc/masterdns) и без модуля ASIC.
func TestSettingsASICShare(t *testing.T) {
	oldPath, oldBin, oldSet := uiPath, asicSpec.Bin, getSettings()
	defer func() {
		uiPath, asicSpec.Bin = oldPath, oldBin
		setMu.Lock()
		settings = oldSet
		setMu.Unlock()
	}()
	tmp := t.TempDir()
	uiPath = filepath.Join(tmp, "masterdns", "ui.json")
	asicSpec.Bin = filepath.Join(tmp, "rn-asic")
	setMu.Lock()
	settings = Settings{}
	setMu.Unlock()
	call := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body))
		r.Header.Set("X-Requested-With", "mdui")
		handleAPI(w, r)
		return w
	}
	for _, b := range []string{`{"asicShare":true}`, `{"asicTgControl":true}`} {
		if w := call(b); w.Code != 400 || !strings.Contains(w.Body.String(), "установите модуль") {
			t.Fatalf("%s without module: %d %s", b, w.Code, w.Body)
		}
	}
	if s := getSettings(); s.ASICShare || s.ASICTgControl {
		t.Fatal("enabled without module")
	}
	if w := call(`{"asicShare":false}`); w.Code != 200 { // выключить можно и без модуля; каталог создаётся
		t.Fatalf("off: %d %s", w.Code, w.Body)
	}
	if err := os.WriteFile(asicSpec.Bin, []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	if w := call(`{"asicShare":true}`); w.Code != 200 {
		t.Fatalf("on: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(uiPath); !strings.Contains(string(b), `"asicShare":true`) {
		t.Fatalf("not saved: %s", b)
	}
	uiPath = filepath.Join(asicSpec.Bin, "ui.json") // «каталог» — файл: запись невозможна
	if w := call(`{"asicTgControl":true}`); w.Code != 500 {
		t.Fatalf("want 500, got %d", w.Code)
	}
	if getSettings().ASICTgControl {
		t.Fatal("failed save must not change settings")
	}
}
