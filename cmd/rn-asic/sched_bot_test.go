package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func call(t *testing.T, method, path, body string) (int, string) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	handle(w, r)
	return w.Code, w.Body.String()
}

// «Работа по графику» выключена — график ASIC не трогает; включение сбрасывает паузу и отметку применения.
func TestScheduleOff(t *testing.T) {
	*dir = t.TempDir()
	mu.Lock()
	st = store{Miners: map[string]*Miner{}, Holds: map[string]time.Time{}, Apply: map[string]*applied{}, SchedOff: map[string]bool{}}
	// TEST-NET: если график всё же возьмёт ASIC, тест это увидит по st.Apply
	st.Miners["192.0.2.10"] = &Miner{IP: "192.0.2.10", FW: "stock", Maker: "Bitmain", Online: true, Control: true, ModeID: "0"}
	st.Rules = []Rule{{ID: "r1", Days: []int{1, 2, 3, 4, 5, 6, 7}, At: "00:00", IPs: []string{"192.0.2.10"}, Action: "off"}}
	mu.Unlock()
	if c, b := call(t, "POST", "/api/schedule", `{"ip":"192.0.2.10","enabled":false}`); c != 200 {
		t.Fatal(c, b)
	}
	schedTick(time.Now())
	mu.Lock()
	n := len(st.Apply)
	off := st.SchedOff["192.0.2.10"]
	mu.Unlock()
	if n != 0 || !off {
		t.Fatal("schedule off must skip ASIC", n, off)
	}
	if c, _ := call(t, "POST", "/api/schedule", `{"ip":"192.0.2.10"}`); c != 400 {
		t.Fatal("missing enabled must be 400")
	}
	mu.Lock()
	st.Holds["192.0.2.10"] = time.Now().Add(time.Hour)
	st.Miners["192.0.2.10"].Online = false // включение запустит проход графика — не трогаем сеть
	mu.Unlock()
	if c, b := call(t, "POST", "/api/schedule", `{"ip":"192.0.2.10","enabled":true}`); c != 200 {
		t.Fatal(c, b)
	}
	mu.Lock()
	_, held := st.Holds["192.0.2.10"]
	off = st.SchedOff["192.0.2.10"]
	mu.Unlock()
	if held || off {
		t.Fatal("enable must clear hold and flag")
	}
	if c, b := call(t, "GET", "/api/state", ""); c != 200 || !strings.Contains(b, `"schedOff":{}`) {
		t.Fatal(b)
	}
	if c, b := call(t, "GET", "/api/modes?ip=192.0.2.10", ""); c != 200 || !strings.Contains(b, `"id":"on"`) || !strings.Contains(b, `"id":"off"`) {
		t.Fatal(c, b)
	}
	if c, _ := call(t, "POST", "/api/apply-all", `{"action":"reboot"}`); c != 400 {
		t.Fatal("bad apply-all action")
	}
	if c, _ := call(t, "DELETE", "/api/apply-all", ``); c != http.StatusMethodNotAllowed {
		t.Fatal("apply-all method")
	}
}

// «все»: ASIC уже в нужном состоянии — без команды, отмечен skipped.
func TestApplyAllSkip(t *testing.T) {
	res := applyAll("off", []Miner{{IP: "192.0.2.11", FW: "stock", Maker: "Bitmain", Online: true, ModeID: "1"}})
	if len(res) != 1 || !res[0].OK || !res[0].Skip {
		t.Fatal(res)
	}
}

func TestEnergy(t *testing.T) {
	*dir = t.TempDir()
	mu.Lock()
	st = store{Miners: map[string]*Miner{}, Holds: map[string]time.Time{}, Apply: map[string]*applied{}}
	mu.Unlock()
	energyClear()
	t0 := time.Now().Truncate(time.Hour).Add(-2 * time.Hour)
	ms := []Miner{{IP: "a", Online: true, PowerW: 3000, HashHs: 2e14}, {IP: "b", Online: true, PowerW: 3000, Model: "Antminer L9", HashHs: 1.6e10}, {IP: "c", Online: false, PowerW: 999}}
	for i := 0; i < 36; i++ { // 3 часа по 5 минут, 6 кВт → 6 кВт·ч в час
		histTick(t0.Add(time.Duration(i)*histStep), ms)
	}
	now := t0.Add(3*time.Hour - time.Minute)
	pts, total, avg := energySeries("12h", now)
	if len(pts) != 12 || total < 17.99 || total > 18.01 {
		t.Fatal(len(pts), total)
	}
	if avg["w"].(float64) != 6000 || avg["on"].(float64) != 2 || avg["tot"].(float64) != 3 {
		t.Fatal("averages", avg)
	}
	if ha := avg["ha"].(map[string]float64); ha["sha256"] != 2e14 || ha["scrypt"] != 1.6e10 || avg["hs"].(float64) != 2e14 {
		t.Fatal("per-algo", avg)
	}
	if _, tot, _ := energySeries("1h", now); tot < 5.4 || tot > 6.01 {
		t.Fatal("1h", tot)
	}
	if p, tot, _ := energySeries("30d", now); len(p) != 30 || tot < 17.99 {
		t.Fatal("30d", len(p), tot)
	}
	if _, err := os.Stat(energyPath()); err != nil {
		t.Fatal("hour rollover must write energy.json when saving is on")
	}
	if c, b := call(t, "POST", "/api/energy-set", `{"save":false}`); c != 200 || energySaveOn() {
		t.Fatal(c, b)
	}
	if _, err := os.Stat(energyPath()); err == nil {
		t.Fatal("save off must remove file")
	}
	if c, b := call(t, "GET", "/api/energy?range=24h", ""); c != 200 || !strings.Contains(b, `"save":false`) {
		t.Fatal(c, b)
	}
	if c, _ := call(t, "POST", "/api/energy-set", `{"clear":true}`); c != 200 || energySince() != 0 || len(histGet("a")) != 0 {
		t.Fatal("clear")
	}
	if c, _ := call(t, "GET", "/api/energy-set", ""); c != 405 {
		t.Fatal("energy-set must be POST")
	}
}

func TestManualPower(t *testing.T) {
	*dir = t.TempDir()
	mu.Lock()
	st = store{Miners: map[string]*Miner{}, Holds: map[string]time.Time{}, Apply: map[string]*applied{}, PowerSet: map[string]int{}}
	st.Miners["192.0.2.20"] = &Miner{IP: "192.0.2.20", FW: "stock", Maker: "Bitmain", Online: true, ModeID: "0", HashHs: 1e10}
	mu.Unlock()
	if c, _ := call(t, "POST", "/api/power", `{"ip":"192.0.2.20","watts":-5}`); c != 400 {
		t.Fatal("negative watts")
	}
	if c, b := call(t, "POST", "/api/power", `{"ip":"192.0.2.20","watts":3260}`); c != 200 {
		t.Fatal(c, b)
	}
	mu.Lock()
	// следующий опрос: ASIC мощность не сообщает
	mergeLocked(Miner{IP: "192.0.2.20", FW: "stock", Maker: "Bitmain", Online: true, ModeID: "0", HashHs: 1e10})
	got := *st.Miners["192.0.2.20"]
	mergeLocked(Miner{IP: "192.0.2.20", FW: "stock", Maker: "Bitmain", Online: true, ModeID: "1"}) // сон
	sleep := *st.Miners["192.0.2.20"]
	mergeLocked(Miner{IP: "192.0.2.20", FW: "stock", Maker: "Bitmain", Online: false})
	off := *st.Miners["192.0.2.20"]
	mu.Unlock()
	if got.PowerW != 3260 || !got.PowerMan || sleep.PowerW != 0 || off.PowerW != 0 {
		t.Fatal(got.PowerW, got.PowerMan, sleep.PowerW, off.PowerW)
	}
	if c, _ := call(t, "POST", "/api/power", `{"ip":"192.0.2.20","watts":0}`); c != 200 {
		t.Fatal("clear")
	}
	mu.Lock()
	mergeLocked(Miner{IP: "192.0.2.20", FW: "stock", Maker: "Bitmain", Online: true, ModeID: "0", PowerW: 100})
	cl := *st.Miners["192.0.2.20"]
	mu.Unlock()
	if cl.PowerMan || cl.PowerW != 100 {
		t.Fatal(cl)
	}
}

func TestStopAllPausesSchedule(t *testing.T) {
	*dir = t.TempDir()
	mu.Lock()
	st = store{Miners: map[string]*Miner{}, Holds: map[string]time.Time{}, Apply: map[string]*applied{}}
	st.Miners["192.0.2.30"] = &Miner{IP: "192.0.2.30", FW: "stock", Maker: "Bitmain", Online: false}
	st.Miners["192.0.2.31"] = &Miner{IP: "192.0.2.31", FW: "stock", Maker: "Bitmain", Online: false}
	st.Rules = []Rule{{ID: "r1", Days: []int{1}, At: "10:00", IPs: []string{"192.0.2.30"}, Action: "on"}}
	mu.Unlock()
	if c, b := call(t, "POST", "/api/apply-all", `{"action":"off"}`); c != 200 {
		t.Fatal(c, b)
	}
	mu.Lock()
	a, b, n := st.SchedOff["192.0.2.30"], st.SchedOff["192.0.2.31"], len(st.Rules)
	mu.Unlock()
	if !a || b || n != 1 {
		t.Fatal("stop all must turn schedule off for ASIC with rules and keep rules", a, b, n)
	}
	// второй ASIC с правилом, график выключен вручную — «Запустить все» его не включает
	mu.Lock()
	st.Rules[0].IPs = append(st.Rules[0].IPs, "192.0.2.31")
	mu.Unlock()
	call(t, "POST", "/api/schedule", `{"ip":"192.0.2.31","enabled":false}`)
	for i := 0; i < 50; i++ { // дождаться окончания фоновой «Остановить все»
		if !allJobState()["running"].(bool) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if c, b := call(t, "POST", "/api/apply-all", `{"action":"on"}`); c != 200 {
		t.Fatal(c, b)
	}
	for i := 0; i < 50 && allJobState()["running"].(bool); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	a, b = st.SchedOff["192.0.2.30"], st.SchedOff["192.0.2.31"]
	mu.Unlock()
	if a || !b {
		t.Fatal("start all must re-enable only schedules turned off by stop all", a, b)
	}
}

func TestEnergy1hTwoTicksInBucket(t *testing.T) {
	*dir = t.TempDir()
	energyClear()
	t0 := time.Now().Truncate(5 * time.Minute).Add(-10 * time.Minute)
	ms := []Miner{{IP: "a", Online: true, PowerW: 3000}}
	histTick(t0.Add(10*time.Second), ms)
	histMu.Lock() // второй замер в той же 5-минутной ячейке (как после перезапуска модуля)
	hist["a"] = append(hist["a"], Sample{T: t0.Add(200 * time.Second).Unix(), PowerW: 3000})
	histMu.Unlock()
	pts, _, _ := energySeries("1h", t0.Add(6*time.Minute))
	for _, p := range pts {
		if w, ok := p["w"].(float64); ok && w != 3000 {
			t.Fatal("average power must not double", p)
		}
	}
}

// event() под mu (перегрев в watchTick) раньше вешал модуль навсегда.
func TestWatchTickOverheatNoDeadlock(t *testing.T) {
	*dir = t.TempDir()
	mu.Lock()
	st = store{Miners: map[string]*Miner{}, Holds: map[string]time.Time{}, Apply: map[string]*applied{}, Watch: map[string]*Watch{}, WState: map[string]*watchState{}, TState: map[string]*tempState{}}
	st.Miners["192.0.2.40"] = &Miner{IP: "192.0.2.40", Online: true, TempMax: 95}
	st.Watch["192.0.2.40"] = &Watch{TempC: 80}
	st.TState["192.0.2.40"] = &tempState{HotSince: time.Now().Add(-5 * time.Minute)}
	mu.Unlock()
	done := make(chan bool)
	go func() { watchTick(time.Now()); done <- true }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("watchTick deadlocked on overheat alert")
	}
	if c, b := call(t, "GET", "/api/state?lite=1", ""); c != 200 || strings.Contains(b, `"events"`) {
		t.Fatal("lite state", c)
	}
}
