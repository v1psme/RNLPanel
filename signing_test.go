package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReleasePubKey(t *testing.T) {
	if b, err := base64.StdEncoding.DecodeString(releasePubKey); err != nil || len(b) != ed25519.PublicKeySize {
		t.Fatal("embedded release key is not an ed25519 public key")
	}
}

func TestSignedSum(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	old := releasePub
	releasePub = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { releasePub = old })
	bin := []byte("panel binary")
	h := sha256.Sum256(bin)
	sums := hex.EncodeToString(h[:]) + "  masterdns-ui-linux-arm64\n"
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(sums)))
	files := map[string]string{"SHA256SUMS": sums, "SHA256SUMS.sig": sig}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(v))
	}))
	defer srv.Close()
	mk := func(names ...string) *release {
		rel := &release{Tag: "v9", Repo: ownRepo}
		for _, n := range append(names, "masterdns-ui-linux-arm64") {
			// поддельная сумма от зеркала: для своего репозитория её не слушаем
			rel.Assets = append(rel.Assets, asset{Name: n, URL: srv.URL + "/" + n, Digest: "sha256:" + strings.Repeat("0", 64)})
		}
		return rel
	}
	rel := mk("SHA256SUMS", "SHA256SUMS.sig")
	if got, err := rel.sum(rel.find("masterdns-ui-linux-arm64")); err != nil || got != hex.EncodeToString(h[:]) {
		t.Fatal(got, err)
	}
	if _, err := mk("SHA256SUMS").sum(rel.find("masterdns-ui-linux-arm64")); err == nil {
		t.Fatal("unsigned release accepted")
	}
	files["SHA256SUMS"] = strings.Replace(sums, "masterdns", "masterdnz", 1) + hex.EncodeToString(h[:]) + "  masterdns-ui-linux-arm64\n"
	if _, err := rel.sum(rel.find("masterdns-ui-linux-arm64")); err == nil || !strings.Contains(err.Error(), "подпись") {
		t.Fatal("tampered SHA256SUMS accepted", err)
	}
	// чужой репозиторий — как раньше, по digest
	other := &release{Repo: "MetaCubeX/mihomo", Assets: []asset{{Name: "x", Digest: "sha256:" + strings.Repeat("a", 64)}}}
	if got, _ := other.sum(&other.Assets[0]); got != strings.Repeat("a", 64) {
		t.Fatal("third-party digest", got)
	}
}
