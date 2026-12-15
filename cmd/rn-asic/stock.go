package main

// Заводская прошивка Antminer: /cgi-bin/*.cgi за HTTP Digest (по умолчанию root/root).
// Режим работы — bitmain-work-mode: 0 обычный, 1 сон (у части моделей 2 — пониженное потребление).

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const stockDefaultUser, stockDefaultPass = "root", "root"

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func digestParams(h string) map[string]string {
	out := map[string]string{}
	h = strings.TrimSpace(strings.TrimPrefix(h, "Digest"))
	for _, part := range splitQuoted(h) {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			out[strings.ToLower(k)] = strings.Trim(v, `"`)
		}
	}
	return out
}

// splitQuoted — по запятым вне кавычек.
func splitQuoted(s string) []string {
	var out []string
	in, start := false, 0
	for i, r := range s {
		switch r {
		case '"':
			in = !in
		case ',':
			if !in {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

func digestHeader(p map[string]string, method, uri, user, pass string) string {
	cb := make([]byte, 8)
	rand.Read(cb)
	cnonce := hex.EncodeToString(cb)
	ha1 := md5hex(user + ":" + p["realm"] + ":" + pass)
	ha2 := md5hex(method + ":" + uri)
	h := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s"`, user, p["realm"], p["nonce"], uri)
	if strings.Contains(p["qop"], "auth") {
		resp := md5hex(ha1 + ":" + p["nonce"] + ":00000001:" + cnonce + ":auth:" + ha2)
		h += fmt.Sprintf(`, qop=auth, nc=00000001, cnonce="%s", response="%s"`, cnonce, resp)
	} else {
		h += fmt.Sprintf(`, response="%s"`, md5hex(ha1+":"+p["nonce"]+":"+ha2))
	}
	if p["opaque"] != "" {
		h += fmt.Sprintf(`, opaque="%s"`, p["opaque"])
	}
	return h
}

// stockReq — запрос к cgi с Digest: сначала без входа (получить nonce), затем с ответом.
func stockReq(ip, method, cgi, user, pass string, body []byte, out any) error {
	uri := "/cgi-bin/" + cgi
	mk := func(auth string) (*http.Response, error) {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, _ := http.NewRequest(method, "http://"+ip+uri, rd)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		return httpc.Do(req)
	}
	r, err := mk("")
	if err != nil {
		return err
	}
	if r.StatusCode == 401 {
		ch := r.Header.Get("WWW-Authenticate")
		r.Body.Close()
		if !strings.HasPrefix(ch, "Digest") {
			return errAuth
		}
		if r, err = mk(digestHeader(digestParams(ch), method, uri, user, pass)); err != nil {
			return err
		}
	}
	defer r.Body.Close()
	if r.StatusCode == 401 || r.StatusCode == 403 {
		return errAuth
	}
	if r.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", cgi, r.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if out == nil {
		return nil
	}
	return json.Unmarshal(bytes.TrimSpace(b), out)
}

type stockStats struct {
	Stats []struct {
		Elapsed   float64 `json:"elapsed"`
		Rate5s    float64 `json:"rate_5s"`
		Rate30m   float64 `json:"rate_30m"`
		RateIdeal float64 `json:"rate_ideal"`
		RateUnit  string  `json:"rate_unit"`
		Fan       []int   `json:"fan"`
		Mode      int     `json:"miner-mode"`
		Power     float64 `json:"power"` // есть не у всех прошивок
		Chain     []struct {
			Index    int       `json:"index"`
			FreqAvg  float64   `json:"freq_avg"`
			RateReal float64   `json:"rate_real"`
			TempChip []float64 `json:"temp_chip"`
		} `json:"chain"`
	} `json:"STATS"`
}

func stockApplyStats(m *Miner, s stockStats) {
	if len(s.Stats) == 0 {
		return
	}
	st := s.Stats[0]
	k := unitHs(st.RateUnit) // L9 — GH/s, E9 — MH/s, SHA-256 — GH/s
	m.HashHs = st.Rate5s * k
	if st.Rate30m > 0 { // мгновенное значение у E9/L9 скачет в разы
		m.HashHs = st.Rate30m * k
	}
	m.NominalHs = st.RateIdeal * k
	m.Uptime = int(st.Elapsed)
	m.Fans = st.Fan
	m.PowerW = int(st.Power)
	m.Chains = nil
	t := 0.0
	for _, c := range st.Chain {
		m.Chains = append(m.Chains, Chain{ID: c.Index, HashHs: c.RateReal * k, FreqMHz: int(c.FreqAvg)})
		for _, x := range c.TempChip {
			if x > t {
				t = x
			}
		}
	}
	m.TempMax = int(t)
}

func stockModeName(mode int) string {
	switch mode {
	case 0:
		return "Работает"
	case 1:
		return "Сон"
	case 2:
		return "Пониженное потребление"
	}
	return fmt.Sprintf("режим %d", mode)
}

func stockStatus(m *Miner, user, pass string) error {
	var s stockStats
	if err := stockReq(m.IP, "GET", "stats.cgi", user, pass, nil, &s); err != nil {
		return err
	}
	stockApplyStats(m, s)
	var conf map[string]any
	if err := stockReq(m.IP, "GET", "get_miner_conf.cgi", user, pass, nil, &conf); err == nil {
		mode := int(num(conf["bitmain-work-mode"]))
		m.ModeID = fmt.Sprint(mode)
		m.Mode = stockModeName(mode)
		if pools, _ := conf["pools"].([]any); len(pools) > 0 {
			if p, _ := pools[0].(map[string]any); p != nil {
				m.Pool, m.Worker = str(p["url"]), workerOf(str(p["user"]))
			}
		}
	}
	return nil
}

// stockSetPower — режим работы стока: 1 — сон, 0 — обычный, 2 — пониженное потребление.
// Форма — как у веб-интерфейса Bitmain: текущие пулы (с паролями воркеров — они уходят только обратно
// на сам ASIC), вентиляторы и частота без изменений. Если ASIC отдал настройки не полностью — не пишем:
// неполная форма могла бы стереть пулы.
func stockSetPower(ip, user, pass string, mode int) error {
	var conf map[string]any
	if err := stockReq(ip, "GET", "get_miner_conf.cgi", user, pass, nil, &conf); err != nil {
		return err
	}
	ps, ok := conf["pools"].([]any)
	if !ok || len(ps) == 0 || conf["bitmain-fan-pwm"] == nil || conf["bitmain-freq-level"] == nil {
		return errors.New("ASIC отдал настройки не полностью — режим не меняю, чтобы не стереть пулы")
	}
	var pools []map[string]string
	urls := 0
	for _, x := range ps {
		p, _ := x.(map[string]any)
		if p == nil {
			return errors.New("ASIC отдал пулы в незнакомом виде — режим не меняю")
		}
		if str(p["url"]) != "" {
			urls++
		}
		pools = append(pools, map[string]string{"url": str(p["url"]), "user": str(p["user"]), "pass": str(p["pass"])})
	}
	if urls == 0 {
		return errors.New("на ASIC не настроен ни один пул — режим не меняю")
	}
	for len(pools) < 3 {
		pools = append(pools, map[string]string{"url": "", "user": "", "pass": ""})
	}
	form := map[string]any{
		"bitmain-fan-ctrl": conf["bitmain-fan-ctrl"] == true,
		"bitmain-fan-pwm":  fmt.Sprint(conf["bitmain-fan-pwm"]),
		"miner-mode":       mode,
		"freq-level":       fmt.Sprint(conf["bitmain-freq-level"]),
		"pools":            pools,
	}
	b, _ := json.Marshal(form)
	var res struct {
		Stats string `json:"stats"`
		Code  string `json:"code"`
	}
	if err := stockReq(ip, "POST", "set_miner_conf.cgi", user, pass, b, &res); err != nil {
		return err
	}
	if res.Stats != "" && res.Stats != "success" {
		return errors.New("ASIC отказал: " + res.Code)
	}
	return nil
}
