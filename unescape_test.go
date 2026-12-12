package main

import "testing"

func TestUnescapeHexBytes(t *testing.T) {
	in := `Proxy3 «Mihomo: \xd0\xa1\xd0\xbf\xd0\xb1 Reality»: нет выхода`
	if got := unescapeHexBytes(in); got != "Proxy3 «Mihomo: Спб Reality»: нет выхода" {
		t.Fatal(got)
	}
	if got := unescapeHexBytes(`bad \xff\xfe end`); got != `bad \xff\xfe end` {
		t.Fatal(got)
	}
}
