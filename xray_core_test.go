package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestXrayAsset(t *testing.T) {
	if xrayAssetName("arm64") != "Xray-linux-arm64-v8a.zip" || xrayAssetName("mipsle") != "Xray-linux-mips32le.zip" || xrayAssetName("386") != "" {
		t.Fatal("asset names")
	}
	if !sameXrayVersion("v26.9.9", "26.9.9") || sameXrayVersion("v26.11.9", "26.9.9") || sameXrayVersion("v1", "") {
		t.Fatal("sameXrayVersion")
	}
}

func TestExtractZipFile(t *testing.T) {
	d := t.TempDir()
	zp := filepath.Join(d, "x.zip")
	f, _ := os.Create(zp)
	zw := zip.NewWriter(f)
	for name, body := range map[string]string{"LICENSE": "l", "xray": "BINARY", "geoip.dat": "g"} {
		w, _ := zw.Create(name)
		w.Write([]byte(body))
	}
	zw.Close()
	f.Close()
	dst := filepath.Join(d, "xray.new")
	if err := extractZipFile(zp, "xray", dst, 1<<20); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(dst)
	st, _ := os.Stat(dst)
	if string(b) != "BINARY" || st.Mode().Perm() != 0755 {
		t.Fatalf("got %q %v", b, st.Mode())
	}
	big := filepath.Join(d, "big.new")
	if err := extractZipFile(zp, "xray", big, 3); err == nil {
		t.Fatal("size cap not enforced")
	}
	if _, err := os.Stat(big); err == nil {
		t.Fatal("oversized file left behind")
	}
	if extractZipFile(zp, "nope", dst, 1<<20) == nil {
		t.Fatal("missing file accepted")
	}
}

func TestXrayBackupPrune(t *testing.T) {
	d := t.TempDir()
	p := xrayBackupPath("26.9.9", time.Date(2026, 12, 12, 21, 0, 0, 0, time.UTC))
	if filepath.Base(p) != "xray-26.9.9-20261212-210000" || filepath.Dir(p) != "/opt/var/backup-mig" {
		t.Fatalf("path %s", p)
	}
	src := filepath.Join(d, "a")
	os.WriteFile(src, []byte("x"), 0755)
	dst := filepath.Join(d, "b")
	if err := moveFile(src, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(src); err == nil {
		t.Fatal("source left")
	}
}
