package main

import "testing"

func TestPolicyCoreTitle(t *testing.T) {
	if d := showDesc(mhDescPfx+"NL sub", "SingBox"); d != "SingBox: NL sub" {
		t.Fatal(d)
	}
	if d := showDesc("RN qwdtt", "SingBox"); d != "RN qwdtt" {
		t.Fatal(d)
	}
	if p := panelOwned("Proxy3", mhDescPfx+"x", "SingBox"); p != "SingBox" {
		t.Fatal(p)
	}
}
