package main

// Резерв профиля DNS: раз в минуту настоящий DNS-запрос к основным серверам профиля
// (DoT — TLS на адрес:порт, DoH — POST application/dns-message). 3 неудачи подряд —
// в Keenetic добавляются резервные серверы, 3 удачи подряд — убираются.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	dpProbeName  = "ya.ru"
	dpProbeEvery = time.Minute
	dpFailAfter  = 3
	dpOKAfter    = 3
)

// dnsQuery — запрос A для name (без EDNS).
func dnsQuery(name string) ([]byte, uint16) {
	var id [2]byte
	rand.Read(id[:])
	q := []byte{id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	return q, binary.BigEndian.Uint16(id[:])
}

// dnsAnswerOK — ответ на наш запрос и сервер его обработал (NOERROR или NXDOMAIN).
func dnsAnswerOK(b []byte, id uint16) bool {
	if len(b) < 12 || binary.BigEndian.Uint16(b) != id || b[2]&0x80 == 0 {
		return false
	}
	rc := b[3] & 0x0f
	return rc == 0 || rc == 3
}

var dpProbeDoT = func(d dpDoT, timeout time.Duration) error {
	cfg := &tls.Config{ServerName: d.SNI, MinVersion: tls.VersionTLS12}
	dl := &net.Dialer{Timeout: timeout}
	c, err := tls.DialWithDialer(dl, "tcp", net.JoinHostPort(d.Address, strconv.Itoa(d.Port)), cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	q, id := dnsQuery(dpProbeName)
	msg := append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)
	if _, err := c.Write(msg); err != nil {
		return err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if !dnsAnswerOK(b, id) {
		return errors.New("неверный ответ DNS")
	}
	return nil
}

var dpProbeDoH = func(d dpDoH, timeout time.Duration) error {
	q, id := dnsQuery(dpProbeName)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", d.URL, bytes.NewReader(q))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	r, err := (&http.Client{Transport: transport4}).Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if r.StatusCode != 200 || !dnsAnswerOK(b, id) {
		return errors.New("неверный ответ DoH")
	}
	return nil
}

// dpServersOK — отвечает ли хотя бы один сервер профиля: основной (fallback=false) или резервный.
var dpServersOK = func(st dpState, fallback bool) (bool, string) {
	why := ""
	for _, d := range st.DoT {
		if d.Fallback != fallback {
			continue
		}
		if err := dpProbeDoT(d, 5*time.Second); err == nil {
			return true, ""
		} else {
			why = d.key() + ": " + shortErr(err)
		}
	}
	for _, d := range st.DoH {
		if d.Fallback != fallback {
			continue
		}
		if err := dpProbeDoH(d, 8*time.Second); err == nil {
			return true, ""
		} else {
			why = d.URL + ": " + shortErr(err)
		}
	}
	return false, why
}

func dpPrimaryOK(st dpState) (bool, string) { return dpServersOK(st, false) }

func dpHasFallback(st dpState) bool {
	for _, d := range st.DoT {
		if d.Fallback {
			return true
		}
	}
	for _, d := range st.DoH {
		if d.Fallback {
			return true
		}
	}
	return false
}

var dpHealth struct {
	fails, oks int
}

// dpHealthStep — одна проверка: резерв, а если не отвечают и резервные — временно DNS провайдера.
func dpHealthStep() {
	if !getSettings().DNSProfileAuto {
		dpHealth.fails, dpHealth.oks = 0, 0
		return
	}
	st := loadDPState()
	if !dpHasFallback(st) && len(st.NoISP) == 0 && !st.ISPBack {
		return
	}
	ok, why := dpPrimaryOK(st)
	if ok {
		dpHealth.fails, dpHealth.oks = 0, dpHealth.oks+1
	} else {
		dpHealth.fails, dpHealth.oks = dpHealth.fails+1, 0
	}
	switch {
	case !ok && dpHealth.fails >= dpFailAfter:
		if dpHasFallback(st) && !st.FallbackOn {
			if err := dpSetFallback(true); err != nil {
				log.Printf("dns profile: fallback on: %v", err)
				return
			}
			log.Printf("dns profile: primary servers do not answer (%s) — fallback servers added", why)
			dpNote("Основные серверы DNS не отвечают — добавлены резервные.")
			st = loadDPState()
		}
		if len(st.NoISP) > 0 && !st.ISPBack {
			if fb, _ := dpServersOK(st, true); dpHasFallback(st) && fb {
				return // резервные отвечают — DNS есть
			}
			if err := dpSetISPBack(true); err != nil {
				log.Printf("dns profile: ISP DNS back: %v", err)
				return
			}
			log.Printf("dns profile: no profile server answers (%s) — ISP DNS restored for now", why)
			dpNote("Серверы профиля DNS не отвечают — DNS провайдера временно возвращён.")
		}
	case ok && dpHealth.oks >= dpOKAfter:
		if st.FallbackOn {
			if err := dpSetFallback(false); err != nil {
				log.Printf("dns profile: fallback off: %v", err)
				return
			}
			log.Printf("dns profile: primary servers answer again — fallback servers removed")
			dpNote("Основные серверы DNS снова отвечают — резервные убраны.")
		}
		if st.ISPBack {
			if err := dpSetISPBack(false); err != nil {
				log.Printf("dns profile: ISP DNS off again: %v", err)
				return
			}
			log.Printf("dns profile: profile servers answer again — ISP DNS off again")
			dpNote("Серверы профиля DNS снова отвечают — DNS провайдера снова отключён.")
		}
	}
}

// dpSetISPBack — временно вернуть (on) или снова отключить DNS провайдера на подключениях,
// где его отключила панель; список подключений сохраняется.
func dpSetISPBack(on bool) error {
	dpMu.Lock()
	defer dpMu.Unlock()
	st := loadDPState()
	if !on && !getSettings().DNSNoISP {
		st.NoISP = nil // галочку сняли, пока DNS провайдера был возвращён
	}
	for _, name := range st.NoISP {
		var err error
		if on {
			if _, err = ndm("interface " + name + " ip name-servers"); err == nil {
				ndm("interface " + name + " ipv6 name-servers")
			}
		} else if _, err = ndm("interface " + name + " no ip name-servers"); err == nil {
			ndm("interface " + name + " no ipv6 name-servers")
		}
		if err != nil {
			return fmt.Errorf("%s: %s", name, shortErr(err))
		}
	}
	if len(st.NoISP) > 0 {
		ndm("system configuration save")
	}
	st.ISPBack = on
	b, _ := json.Marshal(st)
	return writeSecret(dpStatePath, b)
}

func dpNote(m string) {
	dpRun.Lock()
	dpRun.At, dpRun.Msg, dpRun.Err = time.Now(), m, ""
	dpRun.Unlock()
}

// dpSetFallback — добавить / убрать резервные серверы по сохранённому профилю.
func dpSetFallback(on bool) error {
	dpMu.Lock()
	defer dpMu.Unlock()
	st := loadDPState()
	p := dnsProfile{Version: 1, Rev: st.Rev, DoT: st.DoT, DoH: st.DoH}
	if _, _, err := applyDNSProfile(p, st, getSettings().DNSProfilePrune, on); err != nil {
		return err
	}
	st.FallbackOn = on
	b, _ := json.Marshal(st)
	return writeSecret(dpStatePath, b)
}

func dnsHealthLoop() {
	time.Sleep(2 * time.Minute)
	for {
		dpHealthStep()
		time.Sleep(dpProbeEvery)
	}
}
