package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(name, err)
	}
}

func TestVnishSummary(t *testing.T) {
	var s vnSummary
	fixture(t, "vnish_summary.json", &s)
	m := Miner{IP: "1.2.3.4", FW: "vnish"}
	vnApplySummary(&m, s)
	if m.HashHs < 190e12 || m.HashHs > 210e12 || m.PowerW != 3660 || m.TempMax != 73 || len(m.Fans) != 4 {
		t.Fatalf("%+v", m)
	}
	if m.BoardV < 14 || m.BoardV > 15 || len(m.Chains) != 3 {
		t.Fatalf("board voltage %v chains %d", m.BoardV, len(m.Chains))
	}
	var p vnPerf
	fixture(t, "vnish_perf.json", &p)
	if p.Current.Name != "3700" || !strings.Contains(p.Current.Pretty, "200 TH") {
		t.Fatalf("%+v", p)
	}
	var ps []Preset
	fixture(t, "vnish_presets.json", &ps)
	if len(ps) < 10 || ps[1].Name != "1950" {
		t.Fatal("presets")
	}
}

func TestStockStats(t *testing.T) {
	var s stockStats
	fixture(t, "stock_stats.json", &s)
	m := Miner{FW: "stock"}
	stockApplyStats(&m, s)
	if m.HashHs < 150e12 || m.HashHs > 250e12 || len(m.Fans) != 4 || len(m.Chains) == 0 {
		t.Fatalf("%+v", m)
	}
	var conf map[string]any
	fixture(t, "stock_conf.json", &conf)
	if stockModeName(int(num(conf["bitmain-work-mode"]))) != "Работает" {
		t.Fatal("mode")
	}
}

func TestWhatsminer(t *testing.T) {
	var sum, psu map[string]any
	fixture(t, "wm_summary.json", &sum)
	fixture(t, "wm_get_psu.json", &psu)
	m := Miner{FW: "stock", Maker: "MicroBT"}
	wmApplySummary(&m, sum)
	wmApplyPSU(&m, psu)
	if m.HashHs < 80e12 || m.HashHs > 120e12 || m.PowerW != 2760 || m.InputV != 233 || m.Mode != "Low (пониженный)" || m.ModeID != "low" {
		t.Fatalf("%+v", m)
	}
}

func TestCgParse(t *testing.T) {
	b, _ := os.ReadFile("testdata/stock_4028_version.json")
	m, err := cgParse(append(b, 0))
	if err != nil || str(cgSection(m, "VERSION", 0)["Type"]) != "Antminer T21" {
		t.Fatal(err, m)
	}
	if _, err := cgParse([]byte(`{"STATUS":[{}]}{"x":1}` + "\x00")); err == nil {
		// «}{» чинится в «},{» — получается не объект, это ок для ошибки; главное — без паники
	}
}

func TestParseARP(t *testing.T) {
	arp := `IP address       HW type     Flags       HW address            Mask     Device
192.168.96.56    0x1         0x2         02:3f:89:0d:42:cf     *        br0
192.168.96.92    0x1         0x2         02:74:0c:e7:c5:4b     *        br0
192.168.96.77    0x1         0x0         00:00:00:00:00:00     *        br0
10.8.0.2         0x1         0x2         aa:bb:cc:dd:ee:ff     *        nwg0
8.8.8.8          0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth3
`
	got := parseARP(strings.NewReader(arp))
	if strings.Join(got, ",") != "192.168.96.56,192.168.96.92,10.8.0.2" {
		t.Fatal(got)
	}
}

func TestDigest(t *testing.T) {
	p := digestParams(`Digest realm="antMiner Configuration", nonce="abc", qop="auth"`)
	if p["realm"] != "antMiner Configuration" || p["nonce"] != "abc" || p["qop"] != "auth" {
		t.Fatal(p)
	}
	h := digestHeader(p, "GET", "/cgi-bin/stats.cgi", "root", "root")
	if !strings.Contains(h, `username="root"`) || !strings.Contains(h, "qop=auth") || !strings.Contains(h, "response=") {
		t.Fatal(h)
	}
}

func TestSchedule(t *testing.T) {
	msk := time.FixedZone("MSK", 3*3600)
	rules := []Rule{
		{ID: "a", Days: []int{1, 2, 3, 4, 5}, At: "18:00", IPs: []string{"x"}, Action: "3700"},
		{ID: "b", Days: []int{5, 6, 7}, At: "20:00", IPs: []string{"x"}, Action: "2160"},
	}
	at := func(s string) time.Time { t, _ := time.ParseInLocation("2006-01-02 15:04", s, msk); return t }
	cases := map[string]string{
		"2026-12-14 17:59": "b", // понедельник до 18:00 — ещё воскресное правило
		"2026-12-14 18:00": "a",
		"2026-12-18 19:59": "a", // пятница: с 18:00 — a
		"2026-12-18 20:00": "b", // пятница 20:00 — b
		"2026-12-20 23:00": "b", // воскресенье
	}
	for now, want := range cases {
		r, _, ok := effective(rules, "x", at(now))
		if !ok || r.ID != want {
			t.Errorf("%s: got %q want %q", now, r.ID, want)
		}
	}
	if _, _, ok := effective(rules, "y", at("2026-12-14 18:00")); ok {
		t.Error("rule for other ip")
	}
	fw := func(ip string) string { return map[string]string{"v": "vnish", "s": "stock", "o": "other"}[ip] }
	if err := validateRules([]Rule{{Days: []int{1}, At: "18:00", IPs: []string{"s"}, Action: "3700"}}, fw); err == nil {
		t.Error("stock with preset must fail")
	}
	if err := validateRules([]Rule{{Days: []int{1}, At: "25:00", IPs: []string{"v"}, Action: "3700"}}, fw); err == nil {
		t.Error("bad time must fail")
	}
	if err := validateRules([]Rule{{Days: []int{1, 7}, At: "08:30", IPs: []string{"v"}, Action: "3700"}, {Days: []int{2}, At: "00:00", IPs: []string{"s"}, Action: "off"}}, fw); err != nil {
		t.Error(err)
	}
	if !modeMatches(Miner{FW: "vnish", ModeID: "3700"}, "3700") || !modeMatches(Miner{FW: "stock", ModeID: "1"}, "off") || modeMatches(Miner{FW: "stock", ModeID: "0"}, "off") || !modeMatches(Miner{FW: "stock", ModeID: "2"}, "on") {
		t.Error("modeMatches")
	}
}

func TestUnits(t *testing.T) {
	if unitHs("GH/s") != 1e9 || unitHs("MH/s") != 1e6 || unitHs("TH/s") != 1e12 || unitHs("GH") != 1e9 {
		t.Fatal("unitHs")
	}
	if algoOf("Antminer L9") != "scrypt" || algoOf("Antminer E9 Pro") != "ethash" || algoOf("Antminer S21") != "sha256" || algoOf("Whatsminer M30S++VH70") != "sha256" {
		t.Fatal("algoOf")
	}
	var s stockStats
	if err := json.Unmarshal([]byte(`{"STATS":[{"rate_5s":4008.63,"rate_unit":"MH/s","chain":[{"index":0,"rate_real":2032.94}]}]}`), &s); err != nil {
		t.Fatal(err)
	}
	m := Miner{}
	stockApplyStats(&m, s)
	if m.HashHs < 4.0e9 || m.HashHs > 4.1e9 {
		t.Fatal(m.HashHs)
	}
}

func TestNearestPreset(t *testing.T) {
	var ps []Preset
	fixture(t, "vnish_presets.json", &ps)
	cases := map[float64]string{200: "3700", 125: "2160", 113: "1950", 1000: ""}
	for th, want := range cases {
		p, ok := nearestPreset(ps, th)
		if want == "" {
			if !ok || p.Name == "" {
				t.Fatal("must pick the top preset")
			}
			continue
		}
		if !ok || p.Name != want {
			t.Errorf("%v TH: got %q want %q", th, p.Name, want)
		}
	}
	// 1.2.7: «4100 watt ~ 218 TH» и «3870 watt ~ 212 TH» — к 213 ближе 212
	p, _ := nearestPreset([]Preset{{Name: "3870", Pretty: "3870 watt ~ 212 TH"}, {Name: "4100", Pretty: "4100 watt ~ 218 TH"}}, 213)
	if p.Name != "3870" {
		t.Fatal(p)
	}
	fw := func(string) string { return "vnish" }
	if err := validateRules([]Rule{{Days: []int{1}, At: "18:00", IPs: []string{"v"}, Action: "th:200"}}, fw); err != nil {
		t.Fatal(err)
	}
	if err := validateRules([]Rule{{Days: []int{1}, At: "18:00", IPs: []string{"v"}, Action: "th:abc"}}, fw); err == nil {
		t.Fatal("bad th must fail")
	}
}

func TestSetupBusy(t *testing.T) {
	busy := "[2026/12/11 14:47:03] INFO: Start mining\n[2026/12/14 23:44:02] INFO: Switching preset to 3520 watt ~ 193 TH\n"
	if !setupBusy(busy) {
		t.Fatal("must be busy right after switching")
	}
	done := busy + "[2026/12/14 23:45:30] INFO: Performance settings setup completed\n"
	if setupBusy(done) {
		t.Fatal("completed must not be busy")
	}
	// по часам журнала: прошло 20 минут без завершения — не держим вечно
	if setupBusy(busy + "[2026/12/15 00:04:30] INFO: Auto-tuning\n") {
		t.Fatal("stale switching must not block forever")
	}
	// тюнинг после переключения (до completed) — ещё занят
	if !setupBusy(busy + "[2026/12/14 23:44:40] INFO: Auto-tuning\n") {
		t.Fatal("switching in progress")
	}
	if setupBusy("[2026/12/14 23:40:00] INFO: Auto-tuning\n") {
		t.Fatal("auto-tuning is not busy")
	}
}

func TestMD5Crypt(t *testing.T) {
	for _, c := range [][3]string{{"admin", "BzQf8Lk2", "$1$BzQf8Lk2$n2VUl2d9o8p/snzw4ORsJ0"}, {"hello", "x", "$1$x$WbVCRwjZpMroUOCzWMPkN."}} {
		if got := md5crypt(c[0], c[1]); got != c[2] {
			t.Errorf("md5crypt(%q,%q)=%q want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestWhatsminerRules(t *testing.T) {
	wm := Miner{FW: "stock", Maker: "MicroBT", ModeID: "low"}
	if kindOf(wm) != "whatsminer" || !modeMatches(wm, "on") || !modeMatches(wm, "low") || modeMatches(wm, "normal") || modeMatches(wm, "off") {
		t.Fatal("whatsminer modes")
	}
	wm.ModeID = "off"
	if !modeMatches(wm, "off") || modeMatches(wm, "on") {
		t.Fatal("whatsminer off")
	}
	fw := func(string) string { return "whatsminer" }
	if validateRules([]Rule{{Days: []int{1}, At: "08:00", IPs: []string{"w"}, Action: "high"}}, fw) != nil {
		t.Fatal("high must be valid")
	}
	if validateRules([]Rule{{Days: []int{1}, At: "08:00", IPs: []string{"w"}, Action: "th:100"}}, fw) == nil {
		t.Fatal("th for whatsminer must fail")
	}
}

func TestWatchDecide(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	w := Watch{MinHs: 190e12, Action: "reboot"}
	ok := Miner{Online: true, FW: "vnish", HashHs: 200e12, State: "mining"}
	low := ok
	low.HashHs = 120e12
	var s watchState
	var act string
	s, act = watchDecide(w, s, ok, t0, time.Time{})
	if act != "" {
		t.Fatal("ok must be quiet")
	}
	s, act = watchDecide(w, s, low, t0.Add(time.Minute), time.Time{})
	if act != "" || s.LowSince.IsZero() {
		t.Fatal("first low sample starts the timer")
	}
	s, act = watchDecide(w, s, low, t0.Add(5*time.Minute), time.Time{})
	if act != "" {
		t.Fatal("within grace")
	}
	s, act = watchDecide(w, s, low, t0.Add(12*time.Minute), time.Time{})
	if act != "reboot" || !s.Alerted {
		t.Fatalf("must reboot after grace, got %q", act)
	}
	s, act = watchDecide(w, s, low, t0.Add(14*time.Minute), time.Time{})
	if act != "" {
		t.Fatal("one action per drop")
	}
	s, act = watchDecide(w, s, ok, t0.Add(40*time.Minute), time.Time{})
	if act != "recovered" || s.Alerted {
		t.Fatal("recovery must notify")
	}
	// повторное падение в течение часа после перезагрузки — только уведомление
	s, _ = watchDecide(w, s, low, t0.Add(41*time.Minute), time.Time{})
	s, act = watchDecide(w, s, low, t0.Add(52*time.Minute), time.Time{})
	if act != "alert" {
		t.Fatalf("second drop within an hour: want alert, got %q", act)
	}
	// после смены режима панелью — молчим
	var s2 watchState
	s2, act = watchDecide(w, s2, low, t0, t0.Add(-5*time.Minute))
	if act != "" || !s2.LowSince.IsZero() {
		t.Fatal("quiet after mode change")
	}
	// спит по команде — не тревога
	sleep := Miner{Online: true, FW: "stock", Maker: "Bitmain", ModeID: "1"}
	if _, act = watchDecide(Watch{MinHs: 1, Action: "notify"}, watchState{LowSince: t0}, sleep, t0.Add(time.Hour), time.Time{}); act != "" {
		t.Fatal("sleeping miner is not an alarm")
	}
	// не отвечает — уведомление (перезагрузить нельзя)
	off := Miner{Online: false, FW: "vnish"}
	s3 := watchState{LowSince: t0}
	if _, act = watchDecide(w, s3, off, t0.Add(11*time.Minute), time.Time{}); act != "alert" {
		t.Fatalf("offline: want alert, got %q", act)
	}
	if fmtHs(190e12) != "190 TH/s" || fmtHs(15.6e9) != "15.6 GH/s" {
		t.Fatal(fmtHs(190e12), fmtHs(15.6e9))
	}
}

func TestWatchTuning(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	w := Watch{MinHs: 190e12, Action: "reboot"}
	m := Miner{Online: true, FW: "vnish", HashHs: 50e12, State: "auto-tuning", Tuning: true}
	s := watchState{LowSince: t0}
	s, act := watchDecide(w, s, m, t0.Add(30*time.Minute), time.Time{})
	if act != "" || !s.LowSince.IsZero() {
		t.Fatal("no alarm while auto-tuning")
	}
	var sum map[string]any
	fixture(t, "wm_summary.json", &sum)
	wmm := Miner{FW: "stock", Maker: "MicroBT"}
	wmApplySummary(&wmm, sum)
	if wmm.Tuning {
		t.Fatal("fixture is stable (Upfreq Complete=1)")
	}
	sum["SUMMARY"].([]any)[0].(map[string]any)["Upfreq Complete"] = 0.0
	wmApplySummary(&wmm, sum)
	if !wmm.Tuning {
		t.Fatal("upfreq in progress must be tuning")
	}
}

func TestWatchPercent(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	w := Watch{Pct: 90, Action: "notify"}
	night := Miner{Online: true, FW: "vnish", HashHs: 100e12, NominalHs: 103e12, State: "mining"} // ночной профиль 100 TH
	s := watchState{LowSince: t0}
	if _, act := watchDecide(w, s, night, t0.Add(30*time.Minute), time.Time{}); act != "" {
		t.Fatal("97% of nominal is fine")
	}
	bad := night
	bad.HashHs = 80e12
	if _, act := watchDecide(w, s, bad, t0.Add(30*time.Minute), time.Time{}); act != "alert" {
		t.Fatal("78% of nominal must alert")
	}
	unknown := bad
	unknown.NominalHs = 0
	if _, act := watchDecide(w, s, unknown, t0.Add(30*time.Minute), time.Time{}); act != "" {
		t.Fatal("unknown nominal: no guessing")
	}
	if validateWatch(Watch{Pct: 150, Action: "notify"}) == nil || validateWatch(Watch{Pct: 90, Action: "notify"}) != nil {
		t.Fatal("pct validation")
	}
}

func TestHistory(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	histLast = time.Time{}
	for i := 0; i < 300; i++ { // 25 ч
		on := i%10 != 0
		histTick(t0.Add(time.Duration(i)*histStep), []Miner{{IP: "h1", Online: on, HashHs: 200e12, PowerW: 3600}})
	}
	if n := len(histGet("h1")); n != 300 {
		t.Fatal(n)
	}
	avg, down, kwh, n := dayStats("h1", t0.Add(299*histStep))
	if n < 287 || avg < 199e12 || down < 100 || down > 160 || kwh < 70 || kwh > 80 {
		t.Fatal(avg, down, kwh, n)
	}
	histTick(t0.Add(301*histStep), nil)
	if len(histGet("h1")) != 0 {
		t.Fatal("removed ASIC history must be dropped")
	}
}

func TestTempDecide(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	m := Miner{Online: true, TempMax: 88}
	s, act := tempDecide(85, tempState{}, m, t0)
	if act != "" || s.HotSince.IsZero() {
		t.Fatal("start timer")
	}
	s, act = tempDecide(85, s, m, t0.Add(3*time.Minute))
	if act != "hot" {
		t.Fatal("hot after 2 min")
	}
	m.TempMax = 82
	if s, act = tempDecide(85, s, m, t0.Add(4*time.Minute)); act != "" {
		t.Fatal("hysteresis: 82 is not cool yet")
	}
	m.TempMax = 79
	if _, act = tempDecide(85, s, m, t0.Add(5*time.Minute)); act != "cool" {
		t.Fatal("cool")
	}
	if validateWatch(Watch{TempC: 85, Action: "notify"}) != nil || validateWatch(Watch{TempC: 20, Action: "notify"}) == nil {
		t.Fatal("temp validation")
	}
}

func TestWatchNegatives(t *testing.T) {
	for _, w := range []Watch{{TempC: -5, Action: "notify"}, {MinHs: -1, Action: "notify"}, {MinHs: -1, TempC: 85, Action: "notify"}, {Pct: -10, Action: "notify"}} {
		if validateWatch(w) == nil {
			t.Errorf("must reject %+v", w)
		}
	}
}

// Whatsminer M50S++ на прошивке 2026 (API 2.2.3): devdetails отключён, summary — в Msg.
func TestWhatsminerAPI223(t *testing.T) {
	var f map[string]map[string]any
	fixture(t, "whatsminer_v223.json", &f)
	if got := wmModelGuess("192.0.2.1", wmMsg(f["get_version"])); got != "M50S++_VL30" {
		t.Fatal("model", got)
	}
	m := Miner{FW: "stock", Maker: "MicroBT", Model: "Whatsminer M50S++_VL30"}
	wmApplySummary(&m, f["summary"])
	wmApplyPSU(&m, f["get_psu"])
	if m.HashHs < 160e12 || m.HashHs > 170e12 || m.TempMax != 94 || m.PowerW != 3592 || m.InputV < 208 || m.InputV > 209 || m.ModeID != "normal" || m.Tuning || len(m.Fans) != 2 {
		t.Fatalf("%+v", m)
	}
	if kindOf(m) != "whatsminer" || algoOf(m.Model) != "sha256" {
		t.Fatal(kindOf(m), algoOf(m.Model))
	}
}

// iPollo на голом cgminer: хешрейт строкой с приставкой «930.3043M».
func TestIPolloSummary(t *testing.T) {
	var sum map[string]any
	fixture(t, "ipollo_summary.json", &sum)
	s := cgSection(sum, "SUMMARY", 0)
	if h := cgHs(s["MHS 1m"], 1e6); h < 839e6 || h > 841e6 {
		t.Fatal(h)
	}
	if cgHs(12.5, 1e6) != 12.5e6 || cgHs("bad", 1e6) != 0 || cgHs("1.5G", 1e6) != 1.5e9 {
		t.Fatal("cgHs")
	}
	if algoOf("iPollo VX") != "ethash" || makerOf("iPollo VX") != "iPollo" {
		t.Fatal(algoOf("iPollo VX"), makerOf("iPollo VX"))
	}
}

func TestPoolWorker(t *testing.T) {
	for in, want := range map[string]string{"acc.rig01": "rig01", "acc": "", "acc.s21_1.x": "s21_1.x", "acc.<b>": "b", "": ""} {
		if got := workerOf(in); got != want {
			t.Fatalf("workerOf(%q)=%q want %q", in, got, want)
		}
	}
	v := map[string]any{"POOLS": []any{
		map[string]any{"URL": "a", "Status": "Dead", "Stratum Active": false},
		map[string]any{"URL": "b", "Status": "Alive", "Stratum Active": false},
		map[string]any{"URL": "c", "Status": "Alive", "Stratum Active": true}}}
	if p := cgActivePool(v); str(p["URL"]) != "c" || cgPoolState(p) != "active" {
		t.Fatal(p)
	}
	v["POOLS"] = v["POOLS"].([]any)[:2]
	if p := cgActivePool(v); str(p["URL"]) != "b" {
		t.Fatal(p)
	}
	v["POOLS"] = v["POOLS"].([]any)[:1]
	if p := cgActivePool(v); str(p["URL"]) != "a" || cgPoolState(p) != "offline" {
		t.Fatal(p)
	}
}
