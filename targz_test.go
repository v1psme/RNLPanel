package main

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestTarGzPaths(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "a", "b"), 0755)
	os.WriteFile(filepath.Join(d, "a", "b", "f.txt"), []byte("hello"), 0600)
	os.Symlink("b/f.txt", filepath.Join(d, "a", "ln"))
	os.WriteFile(filepath.Join(d, "one"), []byte("1"), 0644)
	out := filepath.Join(d, "x.tgz")
	if err := tarGzPaths(out, []string{filepath.Join(d, "a"), filepath.Join(d, "one")}); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(out)
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	got := map[string]byte{}
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		got[filepath.Base(h.Name)] = h.Typeflag
	}
	if got["f.txt"] != tar.TypeReg || got["ln"] != tar.TypeSymlink || got["one"] != tar.TypeReg || got["b"] != tar.TypeDir {
		t.Fatal(got)
	}
}
