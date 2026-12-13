package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// мини-SOCKS5 (без авторизации): любой CONNECT ведёт на target
func testSocks(t *testing.T, target string) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 262)
				io.ReadFull(c, b[:2])
				io.ReadFull(c, b[:b[1]])
				c.Write([]byte{5, 0})
				io.ReadFull(c, b[:4])
				switch b[3] {
				case 1:
					io.ReadFull(c, b[:6])
				case 3:
					io.ReadFull(c, b[:1])
					io.ReadFull(c, b[:int(b[0])+2])
				case 4:
					io.ReadFull(c, b[:18])
				}
				u, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer u.Close()
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go io.Copy(u, c)
				io.Copy(c, u)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// Подписка недоступна напрямую (несуществующий хост) — скачивается через вход туннеля.
func TestSbGetFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	p := testSocks(t, srv.Listener.Addr().String())
	ports := []int{p}
	sbTunnelPorts.Store(&ports)
	defer sbTunnelPorts.Store(nil)
	req, _ := http.NewRequest("GET", "http://sub.invalid/x", nil)
	r, via, err := sbGet(req, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	if string(b) != "ok" || via != "127.0.0.1:"+strconv.Itoa(p) {
		t.Fatalf("body %q via %q", b, via)
	}
	// свой порт не используется
	if _, _, err := sbGet(req, p); err == nil {
		t.Fatal("ожидалась ошибка: единственный вход — свой")
	}
}
