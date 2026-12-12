// Тест соединения через конкретный интерфейс (WireGuard канала): задержка, адрес выхода, скорость.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"
)

// ifaceClient — HTTP-клиент, все соединения которого привязаны к интерфейсу dev (SO_BINDTODEVICE).
func ifaceClient(dev string, timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	tr := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: false,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return d.DialContext(ctx, "tcp4", addr) }}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// wgTest — 3 замера задержки (HTTP 204), адрес выхода и скачивание size байт через dev.
func wgTest(dev string, size int) resp {
	if !mhSpeedSizes[size] {
		size = 1048576
	}
	c := ifaceClient(dev, 25*time.Second)
	r := resp{"iface": dev}
	var pings []int64
	for i := 0; i < 3; i++ {
		t0 := time.Now()
		resp, err := c.Get(mhTestURL)
		if err != nil {
			r["pingErr"] = speedErr(err)
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		pings = append(pings, time.Since(t0).Milliseconds())
	}
	if len(pings) > 0 {
		min, sum := pings[0], int64(0)
		for _, p := range pings {
			sum += p
			if p < min {
				min = p
			}
		}
		r["pingMs"], r["pingAvg"], r["pings"] = min, sum/int64(len(pings)), len(pings)
	}
	if resp, err := c.Get("https://icanhazip.com"); err == nil {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		r["exit"] = strings.TrimSpace(string(b))
	}
	t0 := time.Now()
	resp, err := c.Get(mhSpeedURL + fmt.Sprint(size))
	if err != nil {
		r["speedErr"] = speedErr(err)
	} else {
		t1 := time.Now()
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, int64(size)+1024))
		resp.Body.Close()
		el := time.Since(t1)
		if el < 20*time.Millisecond {
			el = 20 * time.Millisecond
		}
		r["kbps"], r["bytes"], r["ttfbMs"] = int(float64(n*8)/el.Seconds()/1000), n, t1.Sub(t0).Milliseconds()
	}
	msg := "Задержка: "
	if p, ok := r["pingMs"]; ok {
		msg += fmt.Sprintf("%v мс (средняя %v)", p, r["pingAvg"])
	} else {
		msg += "нет ответа"
	}
	if e, ok := r["exit"]; ok {
		msg += fmt.Sprintf(" · выход %v", e)
	}
	if k, ok := r["kbps"].(int); ok {
		msg += " · скорость " + fmtKbps(k)
	} else if e, ok := r["speedErr"]; ok {
		msg += fmt.Sprintf(" · скорость: %v", e)
	}
	r["message"] = msg
	return r
}

func fmtKbps(k int) string {
	if k >= 1000 {
		return fmt.Sprintf("%.1f Мбит/с", float64(k)/1000)
	}
	return fmt.Sprintf("%d кбит/с", k)
}
