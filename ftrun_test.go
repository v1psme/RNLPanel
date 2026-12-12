package main

import "testing"

func TestFTParse(t *testing.T) {
	l, err := ftParseLinks("https://vk.com/call/join/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abc?x=1\nhttps://vk.ru/call/join/ZZZZZZZZZZZZ/ , https://vk.com/call/join/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abc")
	if err != nil || len(l) != 2 || l[1] != "https://vk.ru/call/join/ZZZZZZZZZZZZ" {
		t.Fatal(l, err)
	}
	if _, err := ftParseLinks("https://calls.myteam.mail.ru/join/abc"); err == nil {
		t.Fatal("workspace link accepted")
	}
	c, n, err := ftParseCookies("Cookie: remixlang=0; remixsid=abc123; remixstid=x; bad")
	if err != nil || n != 3 || c != "remixlang=0; remixsid=abc123; remixstid=x" {
		t.Fatal(c, n, err)
	}
	if _, _, err := ftParseCookies("remixlang=0; a=b"); err == nil {
		t.Fatal("no remixsid accepted")
	}
	if c, _, err := ftParseCookies(`{"cookies":"remixsid=1; u=2"}`); err != nil || c != "remixsid=1; u=2" {
		t.Fatal(c, err)
	}
}
