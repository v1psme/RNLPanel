package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseHashrate(t *testing.T) {
	cases := []struct {
		in, algo string
		want     float64
		ok       bool
	}{
		{"190 TH/s", "sha256", 190e12, true},
		{"190", "sha256", 190e12, true},
		{"15,5 GH/s", "scrypt", 15.5e9, true},
		{"3.6", "ethash", 3.6e9, true},
		{"abc", "sha256", 0, false},
		{"-5", "sha256", 0, false},
	}
	for _, c := range cases {
		got, ok := parseHashrate(c.in, c.algo)
		if ok != c.ok || (ok && (got < c.want*0.999 || got > c.want*1.001)) {
			t.Errorf("%q: got %v %v", c.in, got, ok)
		}
	}
}

func TestASICErrCode(t *testing.T) {
	for in, want := range map[string]string{"не отвечает": "unreachable", "нет доступа: неверный пароль": "auth_failed",
		"Vnish ещё применяет прошлый профиль — смена отложена": "busy", "этим ASIC панель не управляет": "unsupported"} {
		if got := asicErrCode(errors.New(in)); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

func TestASICSpam(t *testing.T) {
	now := time.Now()
	if !asicSpamOK("10.0.0.1", "asic_hash_low", now) || asicSpamOK("10.0.0.1", "asic_hash_low", now.Add(time.Minute)) {
		t.Fatal("second alert within 5 min must be dropped")
	}
	if !asicSpamOK("10.0.0.1", "asic_recovered", now.Add(time.Minute)) || !asicSpamOK("10.0.0.1", "asic_hash_low", now.Add(6*time.Minute)) {
		t.Fatal("other type or after interval must pass")
	}
	it := asicItem(asicMiner{IP: "10.0.0.2", Model: "Antminer T21", Kind: "stock", Online: true, HashHs: 190e12, ModeID: "1", TempMax: 70}, &asicWatch{MinHs: 180e12, Action: "reboot"})
	if it["state"] != "stopped" || it["threshold"] != "180 TH/s" || it["autoReboot"] != true || it["hashrate"] != "190 TH/s" {
		t.Fatal(it)
	}
}

func TestThresholdParsingKeys(t *testing.T) {
	// поведение «ключ есть / нет / null» проверяем на разборе value
	var v map[string]json.RawMessage
	json.Unmarshal([]byte(`{"threshold":null}`), &v)
	if _, ok := v["threshold"]; !ok {
		t.Fatal("null key must be present")
	}
	v = nil
	json.Unmarshal([]byte(`{"autoReboot":true}`), &v)
	if _, ok := v["threshold"]; ok {
		t.Fatal("missing key must be absent")
	}
}

func TestASICRunCommand(t *testing.T) {
	var posted []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/state":
			w.Write([]byte(`{"miners":[{"ip":"192.168.1.5","model":"Antminer T21","kind":"vnish","online":true,"hashHs":2e14,"algo":"sha256","control":true},
			{"ip":"192.168.1.6","model":"ASIC","kind":"other","online":true,"hashHs":1e14,"algo":"sha256","control":false}],
			"watch":{"192.168.1.5":{"minHs":1.8e14,"action":"notify"}}}`))
		case "/api/modes":
			w.Write([]byte(`{"modes":[{"id":"3700","title":"3700 watt ~ 200 TH"},{"id":"bad<id>","title":"x"}]}`))
		default:
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			b["_path"] = r.URL.Path
			posted = append(posted, b)
			w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()
	old := asicAddr
	asicAddr = strings.TrimPrefix(srv.URL, "http://")
	defer func() { asicAddr = old }()
	run := func(typ, ip, val string) (bool, string) {
		return asicRunCommand(siteCommand{ID: json.RawMessage(`"x1"`), Type: typ, IP: ip, Value: json.RawMessage(val)})
	}
	last := func() map[string]any { return posted[len(posted)-1] }
	if ok, _ := run("asic_threshold", "192.168.1.5", `{"autoReboot":true}`); !ok || last()["action"] != "reboot" || last()["minHs"] != 1.8e14 {
		t.Fatal("autoReboot only must keep threshold", last())
	}
	if ok, _ := run("asic_threshold", "192.168.1.5", `{"threshold":"190 TH/s"}`); !ok || last()["minHs"] != 1.9e14 || last()["action"] != "notify" {
		t.Fatal("threshold only must keep action", last())
	}
	if ok, _ := run("asic_threshold", "192.168.1.5", `{"threshold":null}`); !ok || last()["minHs"] != 0.0 || last()["action"] != "" {
		t.Fatal("null clears", last())
	}
	if ok, code := run("asic_threshold", "192.168.1.6", `{"threshold":"100","autoReboot":true}`); ok || code != "unsupported" {
		t.Fatal("reboot on uncontrollable must be unsupported", code)
	}
	if ok, code := run("asic_power", "192.168.1.5", `"maybe"`); ok || code != "invalid_value" {
		t.Fatal("bad power value", code)
	}
	if ok, _ := run("asic_power", "192.168.1.5", `"off"`); !ok || last()["_path"] != "/api/apply" || last()["action"] != "off" {
		t.Fatal("power off", last())
	}
	if ok, code := run("asic_reboot", "10.9.9.9", `null`); ok || code != "invalid_value" {
		t.Fatal("unknown ip", code)
	}
	if ok, _ := run("asic_reboot", "192.168.1.5", `null`); !ok || last()["_path"] != "/api/reboot" {
		t.Fatal("reboot", last())
	}
	if ok, _ := run("asic_mode", "192.168.1.5", `"3700"`); !ok || last()["_path"] != "/api/apply" || last()["action"] != "3700" {
		t.Fatal("mode", last())
	}
	for _, v := range []string{`"9999"`, `"bad<id>"`, `5`} {
		if ok, code := run("asic_mode", "192.168.1.5", v); ok || code != "invalid_value" {
			t.Fatal("mode not in list must be invalid_value", v, code)
		}
	}
	if ok, code := run("asic_mode", "192.168.1.6", `"3700"`); ok || code != "unsupported" {
		t.Fatal("mode on uncontrollable", code)
	}
}

func TestCmdGuards(t *testing.T) {
	if cmdSeen("a1") || !cmdSeen("a1") {
		t.Fatal("dedupe")
	}
	now := time.Now()
	if !cmdRateOK("192.168.1.9", now) || cmdRateOK("192.168.1.9", now.Add(time.Minute)) || !cmdRateOK("192.168.1.9", now.Add(6*time.Minute)) {
		t.Fatal("rate")
	}
	if cleanModel("Antminer S21 XP Hyd./x") != "Antminer S21 XP Hyd. x" || cleanModel("Ватсмайнер") != "ASIC" || cleanModel("Whatsminer M30S++_VH70") != "Whatsminer M30S++_VH70" {
		t.Fatal(cleanModel("Antminer S21 XP Hyd./x"), cleanModel("Ватсмайнер"))
	}
}

func TestASICScheduleCommands(t *testing.T) {
	rules := `[{"id":"r1","days":[1,2,3,4,5],"at":"18:00","ips":["192.168.1.5"],"action":"3700"}]`
	var posted []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/state":
			w.Write([]byte(`{"miners":[{"ip":"192.168.1.5","model":"Antminer T21","kind":"vnish","online":true,"hashHs":2e14,"control":true,"mode":"3700 watt ~ 200 TH"},
			{"ip":"192.168.1.6","model":"ASIC","kind":"other","online":true,"control":false}],
			"rules":` + rules + `,"holds":{},"schedOff":{"192.168.1.5":true}}`))
		case "/api/modes":
			w.Write([]byte(`{"modes":[{"id":"3700","title":"3700 watt ~ 200 TH"},{"id":"bad<id>","title":"x"}]}`))
		default:
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			b["_path"] = r.URL.Path
			posted = append(posted, b)
			if r.URL.Path == "/api/rules" && len(b["rules"].([]any)) > 0 && b["rules"].([]any)[len(b["rules"].([]any))-1].(map[string]any)["action"] == "nope" {
				w.WriteHeader(400)
				w.Write([]byte(`{"error":"правило 2: профиль «nope» не найден"}`))
				return
			}
			w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()
	old := asicAddr
	asicAddr = strings.TrimPrefix(srv.URL, "http://")
	defer func() { asicAddr = old }()
	run := func(typ, ip, val string) map[string]any {
		return asicRunExt(siteCommand{ID: json.RawMessage(`"x1"`), Type: typ, IP: ip, Value: json.RawMessage(val)})
	}
	last := func() map[string]any { return posted[len(posted)-1] }

	var s asicState
	json.Unmarshal([]byte(`{"miners":[{"ip":"192.168.1.5","kind":"vnish","online":true,"control":true,"mode":"3700 watt ~ 200 TH"}],"rules":`+rules+`,"schedOff":{"192.168.1.5":true}}`), &s)
	if it := s.item(s.Miners[0]); it["schedule"] != "off" || it["mode"] != "3700 watt ~ 200 TH" {
		t.Fatal(it)
	}
	s.SchedOff = nil
	s.Holds = map[string]string{"192.168.1.5": time.Now().Add(time.Hour).Format(time.RFC3339)}
	if sc, until := s.schedStatus("192.168.1.5"); sc != "paused" || until == "" {
		t.Fatal(sc)
	}
	if sc, _ := s.schedStatus("192.168.1.9"); sc != "none" {
		t.Fatal(sc)
	}

	if r := run("asic_schedule", "192.168.1.5", `true`); r["ok"] != true || last()["_path"] != "/api/schedule" || last()["enabled"] != true {
		t.Fatal(r, last())
	}
	if r := run("asic_schedule", "192.168.1.6", `false`); r["error"] != "unsupported" {
		t.Fatal(r)
	}
	if r := run("asic_schedule", "192.168.1.5", `"yes"`); r["error"] != "invalid_value" {
		t.Fatal(r)
	}
	r := run("asic_rule_add", "", `{"days":[6,7],"at":"20:00","ips":["192.168.1.5"],"action":"3700","name":"Выходные <b>"}`)
	if r["ok"] != true || last()["_path"] != "/api/rules" || len(last()["rules"].([]any)) != 2 {
		t.Fatal(r, last())
	}
	added := last()["rules"].([]any)[1].(map[string]any)
	if added["name"] != "Выходные b" || added["at"] != "20:00" {
		t.Fatal(added)
	}
	sr := r["rules"].([]map[string]any)
	if len(sr) != 1 || sr[0]["actionTitle"] != "3700 watt ~ 200 TH" || sr[0]["enabled"] != true {
		t.Fatal(sr)
	}
	for _, bad := range []string{`{"days":[8],"at":"20:00","ips":["192.168.1.5"],"action":"3700"}`, `{"days":[1,1],"at":"20:00","ips":["192.168.1.5"],"action":"3700"}`,
		`{"days":[1],"at":"24:00","ips":["192.168.1.5"],"action":"3700"}`, `{"days":[1],"at":"20:00","ips":["10.0.0.1"],"action":"3700"}`,
		`{"days":[1],"at":"20:00","ips":[],"action":"3700"}`, `{"days":[1],"at":"20:00","ips":["192.168.1.5"],"action":"<x>"}`} {
		if r := run("asic_rule_add", "", bad); r["error"] != "invalid_value" {
			t.Fatal(bad, r)
		}
	}
	if r := run("asic_rule_add", "", `{"days":[1],"at":"20:00","ips":["192.168.1.6"],"action":"on"}`); r["error"] != "unsupported" {
		t.Fatal(r)
	}
	if r := run("asic_rule_add", "", `{"days":[1],"at":"20:00","ips":["192.168.1.5"],"action":"nope"}`); r["error"] != "invalid_value" || r["message"] == nil {
		t.Fatal("module rejection must be invalid_value with message", r)
	}
	if r := run("asic_rule_toggle", "", `{"id":"r1","enabled":false}`); r["ok"] != true || last()["rules"].([]any)[0].(map[string]any)["disabled"] != true {
		t.Fatal(r, last())
	}
	if r := run("asic_rule_toggle", "", `{"id":"r1"}`); r["error"] != "invalid_value" {
		t.Fatal(r)
	}
	if r := run("asic_rule_delete", "", `{"id":"r1"}`); r["ok"] != true || len(last()["rules"].([]any)) != 0 {
		t.Fatal(r, last())
	}
	if r := run("asic_rule_delete", "", `{"id":"zz"}`); r["error"] != "invalid_value" {
		t.Fatal(r)
	}
	if m := asicModes("192.168.1.5"); len(m) != 1 || m[0].ID != "3700" {
		t.Fatal(m)
	}
	if ruleTitle("low") != "режим Low" || ruleTitle("th:200") != "~200 TH" || ruleTitle("off") != "ВЫКЛ" {
		t.Fatal(ruleTitle("low"))
	}
}

func TestASICPoolWorkerFans(t *testing.T) {
	for in, want := range map[string]string{"stratum+tcp://btc.f2pool.com:1314": "stratum+tcp://btc.f2pool.com:1314",
		"btc.viabtc.io:3333": "stratum+tcp://btc.viabtc.io:3333", "stratum+tcp://acc:pw@pool.x:1/p?a=1": "stratum+tcp://pool.x:1",
		"": "", "http://<b>:1": ""} {
		if got := poolHost(in); got != want {
			t.Fatalf("poolHost(%q)=%q want %q", in, got, want)
		}
	}
	it := asicItem(asicMiner{IP: "1.1.1.1", Online: true, Pool: "stratum+tcp://pool.x:3333", Worker: "s21_01", Fans: []int{6000, 6100}}, nil)
	if it["poolUrl"] != "stratum+tcp://pool.x:3333" || it["worker"] != "s21_01" || len(it["fans"].([]int)) != 2 {
		t.Fatal(it)
	}
	it = asicItem(asicMiner{IP: "1.1.1.1", Online: false, Worker: "bad worker", Fans: []int{1}}, nil)
	if it["poolUrl"] != nil || it["worker"] != nil || len(it["fans"].([]int)) != 0 {
		t.Fatal(it)
	}
}
