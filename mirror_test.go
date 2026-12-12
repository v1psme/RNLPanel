package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMirrorPreferredWhenPaired(t *testing.T) {
	body := "binary-bytes"
	sum := sha256.Sum256([]byte(body))
	var gotAuth, gotFile string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/dl/manifest.json":
			io.WriteString(w, `{"freeturn":{"repo":"hackdiaz-dev/free-turn-proxy","latest":"v5.1.0","versions":{"v5.1.0":[
			 {"name":"`+freeturnAsset()+`","arch":null,"size":12,"sha256":"`+hex.EncodeToString(sum[:])+`","verified":true}]}}}`)
		case "/dl/freeturn/v5.1.0/" + freeturnAsset():
			gotFile = r.URL.Path
			io.WriteString(w, body)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	dev = Device{Token: "tok", Site: srv.URL, ID: "id1"}
	mfAt = time.Time{}
	defer func() { dev = Device{}; mfAt = time.Time{} }()

	rel := mirrorRelease(freeturnRepo, []string{freeturnAsset()})
	if rel == nil || rel.Tag != "v5.1.0" || rel.Source != "зеркало" {
		t.Fatalf("mirror release %+v", rel)
	}
	a := rel.find(freeturnAsset())
	s, err := rel.sum(a)
	if err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	if err := download(a, s, func(r io.Reader) error { _, err := io.Copy(&got, r); return err }); err != nil {
		t.Fatal(err)
	}
	if got.String() != body || gotFile == "" || gotAuth == "" {
		t.Errorf("download via mirror: %q %q", got.String(), gotFile)
	}
	// в зеркале нет нужной сборки — nil (дальше GitHub)
	if mirrorRelease(freeturnRepo, []string{"client-linux-nope"}) != nil {
		t.Error("missing asset should fall back")
	}
	if mirrorRelease(mdnsRepo, nil) != nil {
		t.Error("unknown tool should fall back")
	}
	// подменённый файл — контрольная сумма не совпадает
	if err := download(a, strings.Repeat("0", 64), func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }); err == nil {
		t.Error("bad sum accepted")
	}
	// не привязан — зеркало не трогаем, токен не уходит
	dev = Device{}
	if mirrorRelease(freeturnRepo, nil) != nil {
		t.Error("unpaired must not use mirror")
	}
}

func TestSameRepo(t *testing.T) {
	if !sameRepo("v1psme/RNKeenPanel", "v1psme/RNLPanel") || !sameRepo("v1psme/masterdns-ui", "V1PSME/rnlpanel") || sameRepo("v1psme/RNLPanel", "XTLS/Xray-core") {
		t.Fatal("sameRepo")
	}
}

func TestToolAliases(t *testing.T) {
	m := mirrorTool{Repo: "v1psme/NewName", Aliases: []string{"v1psme/OldName"}}
	if !m.toolIs("v1psme/oldname") || !m.toolIs("v1psme/NewName") || m.toolIs("x/y") {
		t.Fatal("aliases")
	}
}
