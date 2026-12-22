// rn-asic — модуль RedNetLine Panel для ASIC в домашней сети: поиск, показатели, график режимов.
// Ставится панелью отдельно, слушает только 127.0.0.1; браузер ходит к нему через панель (/api/asic/…).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"
)

var version = "dev"

// unitHs — множитель единицы хешрейта к H/s («GH/s» → 1e9).
func unitHs(u string) float64 {
	u = strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(u), "/s"))
	u = strings.TrimSuffix(u, "/S")
	switch strings.TrimSuffix(u, "H") {
	case "K":
		return 1e3
	case "M":
		return 1e6
	case "G":
		return 1e9
	case "T":
		return 1e12
	case "P":
		return 1e15
	}
	return 1
}

// algoOf — алгоритм по модели (для подписи хешрейта и суммы только по SHA-256).
func algoOf(model string) string {
	l := strings.ToLower(model)
	for _, p := range []struct{ k, a string }{{"antminer l", "scrypt"}, {"antminer e9", "ethash"}, {"antminer ks", "kheavyhash"}, {"antminer ka", "kadena"}, {"antminer d", "x11"}, {"antminer k7", "eaglesong"}, {"antminer hs", "handshake"}, {"antminer z", "equihash"}, {"iceriver", "kheavyhash"}, {"ipollo v", "ethash"}, {"ipollo g", "cuckatoo"}} {
		if strings.Contains(l, p.k) {
			return p.a
		}
	}
	return "sha256"
}

// Chain — хеш-плата.
type Chain struct {
	ID      int     `json:"id"`
	HashHs  float64 `json:"hashHs"` // H/s
	FreqMHz int     `json:"freqMHz,omitempty"`
	VoltV   float64 `json:"voltV,omitempty"`
	PowerW  int     `json:"powerW,omitempty"`
}

// Miner — ASIC и его последние показатели.
type Miner struct {
	IP     string `json:"ip"`
	Model  string `json:"model"`
	Maker  string `json:"maker"`
	FW     string `json:"fw"` // stock | vnish | other
	FWVer  string `json:"fwVer,omitempty"`
	Manual bool   `json:"manual,omitempty"` // добавлен вручную
	MAC    string `json:"mac,omitempty"`    // из ARP при обнаружении: защита от смены IP по DHCP
	Moved  bool   `json:"moved,omitempty"`  // по этому IP теперь другое устройство

	Online    bool      `json:"online"`
	Err       string    `json:"error,omitempty"`
	NoAuth    bool      `json:"noAuth,omitempty"` // стандартный пароль не подошёл
	State     string    `json:"state,omitempty"`
	HashHs    float64   `json:"hashHs"`              // H/s
	NominalHs float64   `json:"nominalHs,omitempty"` // номинал текущего режима / профиля, H/s
	Algo      string    `json:"algo"`                // sha256 | scrypt | ethash | …
	TempMax   int       `json:"tempMax,omitempty"`
	PowerW    int       `json:"powerW,omitempty"`
	PowerMan  bool      `json:"powerManual,omitempty"` // мощность указана вручную (ASIC её не сообщает или сообщает неверно)
	InputV    float64   `json:"inputV,omitempty"`      // напряжение сети (Whatsminer)
	BoardV    float64   `json:"boardV,omitempty"`      // напряжение на платах (Vnish)
	Mode      string    `json:"mode,omitempty"`
	ModeID    string    `json:"modeId,omitempty"`
	Fans      []int     `json:"fans,omitempty"`
	Chains    []Chain   `json:"chains,omitempty"`
	Pool      string    `json:"pool,omitempty"`
	Worker    string    `json:"worker,omitempty"` // имя воркера: часть логина пула после «.» (сам аккаунт не храним)
	Uptime    int       `json:"uptime,omitempty"`
	Seen      time.Time `json:"seen"`
	Control   bool      `json:"control"`             // панель может менять режим
	Kind      string    `json:"kind"`                // для графика: vnish | stock (Antminer) | whatsminer | other
	NoWrite   bool      `json:"noWrite,omitempty"`   // Whatsminer: запись по API выключена
	Tuning    bool      `json:"tuning,omitempty"`    // автотюнинг / запуск / разгон — хешрейт ещё не рабочий
	DevFee    string    `json:"devfee,omitempty"`    // Vnish: статус пула DevFee
	PoolSt    string    `json:"poolState,omitempty"` // active | offline
}

type cred struct{ User, Pass string }

// Hold — «не трогать до»: график для ASIC приостановлен.
type applied struct {
	Key   string    `json:"key"`   // правило + момент срабатывания
	Tries int       `json:"tries"` // попыток для этого key
	Last  time.Time `json:"last"`
	Done  bool      `json:"done"`
}

type store struct {
	Miners   map[string]*Miner      `json:"miners"`
	Rules    []Rule                 `json:"rules"`
	Holds    map[string]time.Time   `json:"holds"`
	Apply    map[string]*applied    `json:"applied"`
	Watch    map[string]*Watch      `json:"watch"`
	PrevMode map[string]int         `json:"prevMode"` // сток: режим до сна
	TState   map[string]*tempState  `json:"tstate"`
	WState   map[string]*watchState `json:"wstate"`
	SchedOff map[string]bool        `json:"schedOff,omitempty"` // «работа по графику» выключена для ASIC
	// SchedByAll — выключена кнопкой «Остановить все» (а не вручную): «Запустить все» включит её обратно
	SchedByAll map[string]bool `json:"schedByAll,omitempty"`
	// EnergyNoSave — не писать потребление на флеш (только в памяти до перезапуска)
	EnergyNoSave bool           `json:"energyNoSave,omitempty"`
	PowerSet     map[string]int `json:"powerSet,omitempty"` // ip → мощность, указанная вручную, Вт
}

var (
	dir      = flag.String("dir", "/opt/etc/rnkeenpanel/asic", "папка данных")
	listen   = flag.String("listen", "127.0.0.1:9300", "адрес API")
	arpPath  = flag.String("arp", "/proc/net/arp", "ARP-таблица")
	tzName   = flag.String("tz", "", "часовой пояс (по умолчанию — как у системы)")
	mu       sync.Mutex
	st       = store{Miners: map[string]*Miner{}, Holds: map[string]time.Time{}, Apply: map[string]*applied{}}
	creds    = map[string]cred{}
	scanning bool
	lastScan time.Time
	lastPoll time.Time
	polling  bool
	evMu     sync.Mutex // журнал — отдельный замок: event() можно звать и под mu
	events   []string
	inflight = map[string]bool{}      // график сейчас применяет действие к ASIC
	actBusy  = map[string]time.Time{} // ip → когда началось/закончилось последнее действие
)

func event(f string, a ...any) {
	s := fmt.Sprintf(f, a...)
	log.Print(s)
	evMu.Lock()
	events = append(events, time.Now().Format("02.01 15:04:05")+" "+s)
	if len(events) > 200 {
		events = events[len(events)-200:]
	}
	evMu.Unlock()
}

func writeSecret(p string, b []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func load() {
	if b, err := os.ReadFile(*dir + "/state.json"); err == nil {
		json.Unmarshal(b, &st)
	}
	if st.Miners == nil {
		st.Miners = map[string]*Miner{}
	}
	if st.Holds == nil {
		st.Holds = map[string]time.Time{}
	}
	if st.Apply == nil {
		st.Apply = map[string]*applied{}
	}
	if st.Watch == nil {
		st.Watch = map[string]*Watch{}
	}
	if st.PrevMode == nil {
		st.PrevMode = map[string]int{}
	}
	if st.TState == nil {
		st.TState = map[string]*tempState{}
	}
	if st.WState == nil {
		st.WState = map[string]*watchState{}
	}
	if st.SchedOff == nil {
		st.SchedOff = map[string]bool{}
	}
	if st.PowerSet == nil {
		st.PowerSet = map[string]int{}
	}
	if b, err := os.ReadFile(*dir + "/creds.json"); err == nil {
		json.Unmarshal(b, &creds)
	}
}

// saveLocked — под mu.
// На флеш — только опознание ASIC (показатели опроса устаревают за минуту и меняют файл каждый раз),
// компактно и только если содержимое изменилось: меньше записей во флеш роутера.
var lastSaved []byte

func saveLocked() {
	cp := st
	cp.Miners = make(map[string]*Miner, len(st.Miners))
	for ip, m := range st.Miners {
		cp.Miners[ip] = &Miner{IP: m.IP, Model: m.Model, Maker: m.Maker, FW: m.FW, FWVer: m.FWVer, Manual: m.Manual, MAC: m.MAC, Moved: m.Moved, NoWrite: m.NoWrite, Kind: m.Kind, Seen: m.Seen}
	}
	b, _ := json.Marshal(cp)
	if bytes.Equal(b, lastSaved) {
		return
	}
	if err := writeSecret(*dir+"/state.json", b); err != nil {
		log.Printf("save: %v", err)
		return
	}
	lastSaved = b
}

func saveCredsLocked() {
	b, _ := json.Marshal(creds)
	if err := writeSecret(*dir+"/creds.json", b); err != nil {
		log.Printf("save creds: %v", err)
	}
}

// credFor — свои логин/пароль ASIC или заводские.
func credFor(m Miner) cred {
	mu.Lock()
	c, ok := creds[m.IP]
	mu.Unlock()
	if ok {
		return c
	}
	switch kindOf(m) {
	case "vnish":
		return cred{Pass: vnishDefaultPass}
	case "whatsminer":
		return cred{User: wmDefaultUser, Pass: wmDefaultPass}
	}
	return cred{User: stockDefaultUser, Pass: stockDefaultPass}
}

// kindOf — чем панель управляет: Vnish (профили), сток Antminer (сон), Whatsminer (вкл/выкл, Low/Normal/High).
func kindOf(m Miner) string {
	switch {
	case m.FW == "vnish":
		return "vnish"
	case m.FW == "stock" && m.Maker == "Bitmain":
		return "stock"
	case m.FW == "stock" && m.Maker == "MicroBT":
		return "whatsminer"
	}
	return "other"
}

func controllable(m Miner) bool {
	return kindOf(m) != "other" && !m.NoAuth
}

// poll — обновить показатели одного ASIC. Показатели собираются с нуля: от прошлого опроса
// остаются только опознание и NoWrite, иначе залипают флаги (Tuning, State) из прошлых опросов.
func poll(prev Miner) Miner {
	m := Miner{IP: prev.IP, Model: prev.Model, Maker: prev.Maker, FW: prev.FW, FWVer: prev.FWVer,
		Manual: prev.Manual, MAC: prev.MAC, NoWrite: prev.NoWrite, Seen: prev.Seen}
	m.Kind = kindOf(m)
	m.Algo = algoOf(m.Model)
	c := credFor(m)
	keep := m
	var err error
	switch {
	case m.FW == "vnish":
		err = vnStatus(&m, c.Pass)
		if err == nil {
			if _, e := vnish(m.IP, c.Pass).unlock(false); errors.Is(e, errAuth) {
				m.NoAuth = true
			}
		}
	case m.FW == "stock" && m.Maker == "MicroBT":
		err = wmStatus(&m)
	case m.FW == "stock":
		err = stockStatus(&m, c.User, c.Pass)
		if errors.Is(err, errAuth) {
			m.NoAuth = true
			err = cgStatus(m.IP, &m) // показатели без пароля по 4028
		}
	default:
		err = cgStatus(m.IP, &m)
	}
	if err != nil {
		keep.Online, keep.Err, keep.NoAuth = false, shortErr(err), m.NoAuth
		return keep
	}
	m.Online, m.Seen = true, time.Now()
	// только что запустился (включение, перезагрузка, пропадало питание) — хешрейт ещё не рабочий
	if m.Uptime > 0 && m.Uptime < startupGrace {
		m.Tuning = true
	}
	m.Control = controllable(m)
	if m.NoAuth {
		m.Err = "нет доступа — укажите логин и пароль ASIC"
	}
	return m
}

func shortErr(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "не отвечает"
	}
	s := err.Error()
	if strings.Contains(s, "connection refused") || strings.Contains(s, "no route") || strings.Contains(s, "i/o timeout") {
		return "не отвечает"
	}
	return s
}

func pollAll() {
	mu.Lock()
	if polling {
		mu.Unlock()
		return
	}
	polling = true
	defer func() { mu.Lock(); polling, lastPoll = false, time.Now(); mu.Unlock() }()
	list := make([]Miner, 0, len(st.Miners))
	for _, m := range st.Miners {
		list = append(list, *m)
	}
	mu.Unlock()
	macs := arpMACs(*arpPath)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8) // слабые роутеры: не больше 8 опросов сразу
	res := make([]Miner, len(list))
	for i, m := range list {
		if mac := macs[m.IP]; m.MAC != "" && mac != "" && !strings.EqualFold(mac, m.MAC) {
			// DHCP отдал адрес другому устройству — не шлём ему пароли и команды
			m.Online, m.Control, m.Moved = false, false, true
			m.Err = "по этому адресу теперь другое устройство (сменился MAC) — ASIC найдётся по новому адресу при поиске"
			res[i] = m
			continue
		}
		wg.Add(1)
		go func(i int, m Miner) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res[i] = poll(m)
		}(i, m)
	}
	wg.Wait()
	mu.Lock()
	for i := range res {
		mergeLocked(res[i])
		if cur := st.Miners[res[i].IP]; cur != nil {
			res[i] = *cur // с ручной мощностью — для истории и потребления
		}
	}
	mu.Unlock()
	histTick(time.Now(), res)
}

// mergeLocked — записать свежие показатели (под mu). NoWrite мог поменять applyAction во время опроса;
// смена режима мимо панели (веб-интерфейс ASIC) — пауза контроля хеша, как после смены панелью.
func mergeLocked(n Miner) {
	cur := st.Miners[n.IP]
	if cur == nil {
		return
	}
	if cur.ModeID != "" && n.ModeID != "" && cur.ModeID != n.ModeID {
		lastChange[n.IP] = time.Now()
	}
	if n.MAC == "" {
		n.MAC = cur.MAC
	}
	n.Manual, n.NoWrite = cur.Manual, cur.NoWrite
	applyPowerLocked(&n)
	*cur = n
}

// applyPowerLocked — ручная мощность: пока ASIC работает — она; не отвечает — 0; выключен — что сообщил сам.
func applyPowerLocked(m *Miner) {
	w := st.PowerSet[m.IP]
	if w <= 0 {
		return
	}
	m.PowerMan = true
	switch {
	case !m.Online:
		m.PowerW = 0
	case !intentionallyOff(*m):
		m.PowerW = w
	}
}

// doScan — найти ASIC среди соседей роутера и добавленных вручную.
func doScan() int {
	mu.Lock()
	if scanning {
		mu.Unlock()
		return -1
	}
	scanning = true
	known := map[string]bool{}
	for ip := range st.Miners {
		known[ip] = true
	}
	mu.Unlock()
	defer func() { mu.Lock(); scanning, lastScan = false, time.Now(); mu.Unlock() }()
	var cands []string
	for _, ip := range arpNeighbors(*arpPath) {
		if !known[ip] {
			cands = append(cands, ip)
		}
	}
	found := scan(cands)
	reidentify()
	macs := arpMACs(*arpPath)
	mu.Lock()
	for _, m := range found {
		mm := m
		mm.MAC = macs[m.IP]
		if old := findByMACLocked(mm.MAC, m.IP); old != "" {
			migrateIPLocked(old, m.IP) // тот же ASIC получил новый адрес — переносим правила, пароль, контроль
			event("%s сменил адрес: %s → %s", mm.Model, old, m.IP)
			st.Miners[m.IP].MAC = mm.MAC
			continue
		}
		st.Miners[m.IP] = &mm
	}
	for ip, m := range st.Miners { // старым записям без MAC — запомнить
		if m.MAC == "" && !m.Moved && macs[ip] != "" {
			m.MAC = macs[ip]
		}
	}
	if len(found) > 0 {
		saveLocked()
	}
	mu.Unlock()
	for _, m := range found {
		event("найден %s: %s %s (%s)", m.IP, m.Maker, m.Model, fwTitle(m.FW))
	}
	if len(found) > 0 { // известные ASIC опрашивает основной цикл — второй опрос подряд не нужен
		pollAll()
	}
	return len(found)
}

// reidentify — опознать заново:
//   - «Другая» без производителя (старая версия модуля не знала их прошивку, например iPollo) — раз в 6 ч;
//   - не отвечающие своим способом, но живые по HTTP (ASIC перепрошили: сток → Vnish и т.п.;
//     96.92: опрашивался как сток, а отвечал страницей Vnish) — раз в 30 мин.
var reidentAt = map[string]time.Time{}

var reidPortOpen = portOpen // var — для тестов

func reidentify() {
	mu.Lock()
	var ips []string
	var dead []string
	for ip, m := range st.Miners {
		switch {
		case m.FW == "other" && m.Maker == "" && m.Online && time.Since(reidentAt[ip]) > 6*time.Hour:
			reidentAt[ip] = time.Now()
			ips = append(ips, ip)
		case !m.Online && m.Err != "" && !m.Moved && time.Since(reidentAt[ip]) > 30*time.Minute:
			reidentAt[ip] = time.Now()
			dead = append(dead, ip)
		}
	}
	mu.Unlock()
	for _, ip := range dead { // выключенные не опознаём: identify на мёртвый адрес — несколько таймаутов
		if reidPortOpen(ip, "80", 2*time.Second) {
			ips = append(ips, ip)
		}
	}
	for _, ip := range ips {
		n := identify(ip)
		if n.FW == "" || (n.FW == "other" && n.Maker == "") {
			continue
		}
		mu.Lock()
		changed := false
		if m := st.Miners[ip]; m != nil && (m.FW != n.FW || m.Maker != n.Maker || m.Model != n.Model) {
			m.Model, m.Maker, m.FW, m.FWVer = n.Model, n.Maker, n.FW, n.FWVer
			m.Kind, m.Algo = kindOf(*m), algoOf(m.Model)
			saveLocked()
			changed = true
		}
		mu.Unlock()
		if changed {
			event("%s опознан заново: %s %s (%s)", ip, n.Maker, n.Model, fwTitle(n.FW))
		}
	}
}

func fwTitle(fw string) string {
	switch fw {
	case "vnish":
		return "Vnish"
	case "stock":
		return "сток"
	}
	return "другая"
}

// resolveAction — «th:200» → имя ближайшего профиля этого ASIC; остальное без изменений.
func resolveAction(m Miner, action string) (string, error) {
	if m.FW != "vnish" || !strings.HasPrefix(action, "th:") {
		return action, nil
	}
	target, err := strconv.ParseFloat(strings.TrimPrefix(action, "th:"), 64)
	if err != nil {
		return "", errors.New("неверный хешрейт в правиле")
	}
	ps, err := presetsCached(m.IP, credFor(m).Pass)
	if err != nil {
		return "", err
	}
	p, ok := nearestPreset(ps, target)
	if !ok {
		return "", errors.New("у ASIC нет профилей с хешрейтом в названии")
	}
	return p.Name, nil
}

// applyAction — выполнить действие на ASIC и проверить результат.
func applyAction(m Miner, action string) error {
	if !controllable(m) {
		return errNoControl
	}
	if !actLock(m.IP) {
		return errBusy
	}
	defer actUnlock(m.IP)
	action, err := resolveAction(m, action)
	if err != nil {
		return err
	}
	c := credFor(m)
	switch kindOf(m) {
	case "vnish":
		if action == "on" || action == "off" {
			err = vnSetMining(m.IP, c.Pass, action == "on")
		} else {
			err = vnSetPreset(m.IP, c.Pass, action)
		}
	case "whatsminer":
		err = wmApply(m.IP, c.Pass, action)
		mu.Lock()
		if cur := st.Miners[m.IP]; cur != nil {
			cur.NoWrite = errors.Is(err, errWMNoWrite)
		}
		mu.Unlock()
	default:
		mode := 1
		if action == "on" { // включить — вернуть режим, в котором ASIC был до сна (обычный или пониженный)
			mode = 0
			mu.Lock()
			if p, ok := st.PrevMode[m.IP]; ok && (p == 0 || p == 2) {
				mode = p
			}
			mu.Unlock()
		} else if m.ModeID == "0" || m.ModeID == "2" {
			mu.Lock()
			st.PrevMode[m.IP], _ = strconv.Atoi(m.ModeID)
			mu.Unlock()
		}
		err = stockSetPower(m.IP, c.User, c.Pass, mode)
	}
	mu.Lock()
	lastChange[m.IP] = time.Now() // контроль хеша подождёт, пока ASIC выйдет на новый режим
	mu.Unlock()
	if err != nil {
		return err
	}
	// проверка: Vnish применяет профиль ~1,5 мин, сон стока — после перезапуска майнера; ждём до 2 мин
	var n Miner
	for i := 0; i < 24; i++ {
		time.Sleep(5 * time.Second)
		n = poll(m)
		if n.Online && modeMatches(n, action) {
			break
		}
	}
	mu.Lock()
	mergeLocked(n)
	mu.Unlock()
	if !modeMatches(n, action) {
		return fmt.Errorf("ASIC принял команду, но режим пока «%s»", n.Mode)
	}
	return nil
}

func actionTitle(m Miner, action string) string {
	if strings.HasPrefix(action, "th:") {
		return "~" + strings.TrimPrefix(action, "th:") + " TH"
	}
	switch action {
	case "on":
		return "ВКЛ"
	case "off":
		if kindOf(m) == "whatsminer" {
			return "ВЫКЛ"
		}
		return "ВЫКЛ (сон)"
	case "low", "normal", "high":
		return "режим " + map[string]string{"low": "Low", "normal": "Normal", "high": "High"}[action]
	}
	if m.FW == "vnish" {
		return "профиль " + action
	}
	return action
}

// schedTick — пройти по ASIC с правилами и выполнить сработавшие.
var schedMu sync.Mutex // один проход графика за раз (тик из loops и проход после сохранения правил)

func schedTick(now time.Time) {
	if !schedMu.TryLock() {
		return
	}
	defer schedMu.Unlock()
	mu.Lock()
	rules := append([]Rule(nil), st.Rules...)
	type job struct {
		m      Miner
		action string
		a      *applied
	}
	var jobs []job
	for ip, m := range st.Miners {
		r, ft, ok := effective(rules, ip, now)
		if !ok || st.SchedOff[ip] {
			continue
		}
		if h, ok := st.Holds[ip]; ok {
			if now.Before(h) {
				continue
			}
			delete(st.Holds, ip)
		}
		// в ключе и действие: поменяли режим в правиле — применится сразу, а не со следующего срабатывания
		key := r.ID + "|" + r.Action + "@" + ft.Format(time.RFC3339)
		a := st.Apply[ip]
		if a != nil && a.Key == key && (a.Done || a.Tries >= 3 || now.Sub(a.Last) < 3*time.Minute) {
			continue
		}
		if !m.Online || !m.Control || inflight[ip] {
			continue
		}
		if a == nil || a.Key != key {
			a = &applied{Key: key}
			st.Apply[ip] = a
		}
		a.Tries++ // отметка при отборе — второй проход этот ASIC не возьмёт
		a.Last = now
		inflight[ip] = true
		jobs = append(jobs, job{*m, r.Action, a})
	}
	if len(jobs) > 0 {
		saveLocked()
	}
	mu.Unlock()
	// ASIC переключаются параллельно (не больше 4), цикл опроса и контроль хеша не ждут
	sem := make(chan struct{}, 4)
	for _, j := range jobs {
		go func(j job) {
			sem <- struct{}{}
			defer func() { <-sem; mu.Lock(); delete(inflight, j.m.IP); mu.Unlock() }()
			if res, err := resolveAction(j.m, j.action); err == nil && modeMatches(j.m, res) {
				mu.Lock()
				j.a.Done = true
				saveLocked()
				mu.Unlock()
				return
			}
			err := applyAction(j.m, j.action)
			mu.Lock()
			if err == nil {
				j.a.Done = true
			}
			if errors.Is(err, errBusy) {
				j.a.Tries-- // не попытка: повторим, когда ASIC освободится
			}
			tries := j.a.Tries
			saveLocked()
			mu.Unlock()
			if err != nil {
				event("график: %s → %s — ошибка (попытка %d из 3): %v", j.m.IP, actionTitle(j.m, j.action), tries, err)
			} else {
				event("график: %s → %s — ок", j.m.IP, actionTitle(j.m, j.action))
			}
		}(j)
	}
}

func loops() {
	time.Sleep(3 * time.Second)
	if doScan() <= 0 {
		pollAll() // сразу показать известные ASIC
	}
	t := 0
	for {
		time.Sleep(30 * time.Second)
		t++
		if t%2 == 0 {
			pollAll()
			watchTick(time.Now())
		}
		if t%10 == 0 {
			doScan()
		}
		schedTick(time.Now())
	}
}

// ---------- API ----------

func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func fwOf(ip string) string {
	m := st.Miners[ip]
	if m == nil {
		return ""
	}
	return kindOf(*m)
}

// stateResp — состояние для браузера и панели, уже в JSON: кодируем под mu (карты st живые —
// кодирование после разблокировки гонялось бы с записью и роняло модуль). lite — без журнала и
// суточной статистики (панели они не нужны).
func stateResp(lite bool) []byte {
	day := map[string]map[string]any{}
	if !lite { // история — под histMu, не под mu
		mu.Lock()
		ips := make([]string, 0, len(st.Miners))
		for ip := range st.Miners {
			ips = append(ips, ip)
		}
		mu.Unlock()
		for _, ip := range ips {
			if avg, down, kwh, n := dayStats(ip, time.Now()); n > 0 {
				day[ip] = map[string]any{"avgHs": avg, "downMin": down, "kWh": kwh, "hours": float64(n) * histStep.Hours()}
			}
		}
	}
	var ev []string
	if !lite {
		evMu.Lock()
		ev = append([]string(nil), events...)
		evMu.Unlock()
	}
	mu.Lock()
	defer mu.Unlock()
	list := make([]Miner, 0, len(st.Miners))
	for _, m := range st.Miners {
		list = append(list, *m)
	}
	sort.Slice(list, func(i, j int) bool { return ipLess(list[i].IP, list[j].IP) })
	holds := map[string]string{}
	for ip, t := range st.Holds {
		holds[ip] = t.Format(time.RFC3339)
	}
	schedOff := map[string]bool{}
	for ip, v := range st.SchedOff {
		if v {
			schedOff[ip] = true
		}
	}
	hasCreds := map[string]bool{}
	for ip := range creds {
		hasCreds[ip] = true
	}
	out := map[string]any{"version": version, "miners": list, "rules": st.Rules, "holds": holds, "customCreds": hasCreds, "watch": st.Watch, "schedOff": schedOff, "powerSet": st.PowerSet,
		"scanning": scanning, "lastScan": lastScan, "lastPoll": lastPoll, "now": time.Now().Format("2006-01-02 15:04")}
	if !lite {
		out["day"], out["events"] = day, ev
	}
	b, _ := json.Marshal(out)
	return b
}

func ipLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		return a < b
	}
	for i := 0; i < 4; i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}

func handle(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IP     string  `json:"ip"`
		User   string  `json:"user"`
		Pass   string  `json:"pass"`
		Action string  `json:"action"`
		Until  string  `json:"until"`
		Rules  []Rule  `json:"rules"`
		MinHs  float64 `json:"minHs"`
		Pct    float64 `json:"pct"`
		TempC  int     `json:"tempC"`
		Off    bool    `json:"disabled"`
		On     *bool   `json:"enabled"`
		Save   *bool   `json:"save"`
		Clear  bool    `json:"clear"`
		Watts  *int    `json:"watts"`
	}
	if r.Method == http.MethodPost {
		if err := readJSON(r, &in); err != nil {
			jsonOut(w, 400, map[string]any{"error": "неверный запрос"})
			return
		}
	}
	miner := func() (Miner, bool) {
		mu.Lock()
		defer mu.Unlock()
		m := st.Miners[in.IP]
		if m == nil {
			jsonOut(w, 404, map[string]any{"error": "ASIC не найден"})
			return Miner{}, false
		}
		return *m, true
	}
	op := strings.TrimPrefix(r.URL.Path, "/api/")
	// чтение — GET, всё, что меняет состояние или трогает ASIC, — только POST (защита от <img src=…>)
	readOnly := map[string]bool{"state": true, "alerts": true, "presets": true, "open": true, "history": true, "modes": true, "energy": true}
	if (r.Method != http.MethodGet && r.Method != http.MethodPost) || (readOnly[op] != (r.Method == http.MethodGet) && !(op == "apply-all" && r.Method == http.MethodGet)) {
		jsonOut(w, 405, map[string]any{"error": "метод не разрешён"})
		return
	}
	switch op {
	case "state":
		// «в реальном времени»: панель спрашивает каждые 5 с — опрашиваем ASIC, если данные старше 4 с
		if r.URL.Query().Get("live") == "1" {
			mu.Lock()
			stale := !polling && time.Since(lastPoll) > 4*time.Second
			mu.Unlock()
			if stale {
				pollAll()
			}
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Write(stateResp(r.URL.Query().Get("lite") == "1"))
	case "scan":
		go doScan()
		jsonOut(w, 200, map[string]any{"ok": true, "message": "Поиск ASIC запущен."})
	case "add":
		ip := net.ParseIP(strings.TrimSpace(in.IP)).To4()
		if ip == nil || !ip.IsPrivate() {
			jsonOut(w, 400, map[string]any{"error": "нужен адрес домашней сети, например 192.168.1.50"})
			return
		}
		m := identify(ip.String())
		if m.FW == "" {
			jsonOut(w, 400, map[string]any{"error": ip.String() + " не отвечает как ASIC (порт 4028)"})
			return
		}
		m.Manual = true
		m.MAC = arpMACs(*arpPath)[m.IP]
		m = poll(m)
		mu.Lock()
		st.Miners[m.IP] = &m
		saveLocked()
		mu.Unlock()
		event("добавлен вручную %s: %s %s", m.IP, m.Maker, m.Model)
		jsonOut(w, 200, map[string]any{"ok": true, "message": m.Model + " добавлен."})
	case "forget":
		mu.Lock()
		delete(st.Miners, in.IP)
		delete(creds, in.IP)
		delete(st.Holds, in.IP)
		delete(st.Apply, in.IP)
		delete(st.Watch, in.IP)
		delete(st.WState, in.IP)
		delete(st.SchedOff, in.IP)
		delete(st.SchedByAll, in.IP)
		delete(st.PowerSet, in.IP)
		delete(st.TState, in.IP)
		delete(st.PrevMode, in.IP)
		for i := range st.Rules {
			var keep []string
			for _, ip := range st.Rules[i].IPs {
				if ip != in.IP {
					keep = append(keep, ip)
				}
			}
			st.Rules[i].IPs = keep
		}
		saveLocked()
		saveCredsLocked()
		mu.Unlock()
		jsonOut(w, 200, map[string]any{"ok": true, "message": "Убран из списка (если он в сети, поиск найдёт его снова)."})
	case "creds":
		m, ok := miner()
		if !ok {
			return
		}
		vnForget(m.IP)
		c := cred{User: strings.TrimSpace(in.User), Pass: in.Pass}
		if c.User == "" && c.Pass == "" { // сброс к заводским
			mu.Lock()
			delete(creds, m.IP)
			saveCredsLocked()
			mu.Unlock()
			jsonOut(w, 200, map[string]any{"ok": true, "message": "Вернулись стандартные данные входа."})
			return
		}
		var err error
		if m.FW == "vnish" {
			_, err = (&vnishClient{ip: m.IP, pass: c.Pass}).unlock(true)
		} else if kindOf(m) == "whatsminer" {
			// проверка пароля: set_led auto — только если светодиод и так в auto (иначе не трогаем ASIC)
			if mi, e := wmCmd(m.IP, map[string]any{"cmd": "get_miner_info", "info": "ledstat"}); e == nil && str(wmMsg(mi)["ledstat"]) == "auto" {
				if _, err = wmEncCmd(m.IP, c.Pass, map[string]any{"cmd": "set_led", "param": "auto"}); errors.Is(err, errWMNoWrite) {
					err = nil
				}
			} else {
				_, err = wmLogin(m.IP, c.Pass) // хотя бы получить токен; пароль проверится при первой команде
			}
		} else {
			err = stockReq(m.IP, "GET", "get_miner_conf.cgi", c.User, c.Pass, nil, nil)
		}
		if err != nil {
			jsonOut(w, 400, map[string]any{"error": "вход не удался: " + shortErr(err)})
			return
		}
		mu.Lock()
		creds[m.IP] = c
		saveCredsLocked()
		mu.Unlock()
		n := poll(m)
		mu.Lock()
		mergeLocked(n)
		mu.Unlock()
		jsonOut(w, 200, map[string]any{"ok": true, "message": "Вход проверен, данные сохранены."})
	case "open":
		// адрес веб-интерфейса ASIC с уже выполненным входом: Vnish принимает ?token= (вход из «тулкита»),
		// сток — логин и пароль в адресе (HTTP Digest). Отдаётся только по нажатию на IP.
		in.IP = r.URL.Query().Get("ip")
		m, ok := miner()
		if !ok {
			return
		}
		u := "http://" + m.IP + "/"
		c := credFor(m)
		withCreds := r.URL.Query().Get("creds") == "1" && !m.Moved
		switch {
		case !withCreds:
		case m.FW == "vnish":
			if tok, err := vnish(m.IP, c.Pass).unlock(false); err == nil {
				u += "?token=" + url.QueryEscape(tok)
			}
		case m.FW == "stock" && m.Maker == "Bitmain":
			u = "http://" + url.UserPassword(c.User, c.Pass).String() + "@" + m.IP + "/"
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.Redirect(w, r, u, http.StatusFound)
	case "reboot":
		m, ok := miner()
		if !ok {
			return
		}
		if err := rebootMiner(m); err != nil {
			event("вручную: перезагрузка %s — ошибка: %v", m.IP, err)
			jsonOut(w, 400, map[string]any{"error": shortErr(err)})
			return
		}
		mu.Lock()
		lastChange[m.IP] = time.Now()
		mu.Unlock()
		event("вручную: перезагрузка %s отправлена", m.IP)
		jsonOut(w, 200, map[string]any{"ok": true, "message": "Перезагрузка отправлена."})
	case "watch":
		m, ok := miner()
		if !ok {
			return
		}
		mu.Lock()
		if in.MinHs == 0 && in.Pct == 0 && in.TempC == 0 && in.Action == "" { // убрать контроль
			delete(st.Watch, m.IP)
			delete(st.WState, m.IP)
			saveLocked()
			mu.Unlock()
			jsonOut(w, 200, map[string]any{"ok": true, "message": "Контроль хеша выключен."})
			return
		}
		if in.Action == "" {
			in.Action = "notify"
		}
		wt := Watch{MinHs: in.MinHs, Pct: in.Pct, TempC: in.TempC, Action: in.Action, Off: in.Off}
		if wt.Pct > 0 {
			wt.MinHs = 0
		}
		if err := validateWatch(wt); err != nil {
			mu.Unlock()
			jsonOut(w, 400, map[string]any{"error": err.Error()})
			return
		}
		st.Watch[m.IP] = &wt
		st.WState[m.IP] = &watchState{LastReboot: func() time.Time {
			if s := st.WState[m.IP]; s != nil {
				return s.LastReboot
			}
			return time.Time{}
		}()}
		saveLocked()
		mu.Unlock()
		act := "уведомление"
		if wt.Action == "reboot" {
			act = "перезагрузка и уведомление"
		}
		thr := fmtHs(wt.MinHs)
		if wt.Pct > 0 {
			thr = strconv.FormatFloat(wt.Pct, 'f', -1, 64) + "% от номинала"
		}
		if wt.MinHs == 0 && wt.Pct == 0 {
			thr = "— (только перегрев)"
		}
		if wt.TempC > 0 {
			act += fmt.Sprintf("; перегрев от %d °C — уведомление", wt.TempC)
		}
		event("контроль хеша %s: не менее %s, при падении — %s", m.IP, thr, act)
		jsonOut(w, 200, map[string]any{"ok": true, "message": "Контроль хеша сохранён: не менее " + thr + ", при падении — " + act + "."})
	case "history":
		jsonOut(w, 200, map[string]any{"step": int(histStep.Seconds()), "samples": histGet(r.URL.Query().Get("ip"))})
	case "alerts":
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		mu.Lock()
		var out []Alert
		for _, a := range alerts {
			if a.ID > after {
				out = append(out, a)
			}
		}
		mu.Unlock()
		jsonOut(w, 200, map[string]any{"alerts": out})
	case "presets":
		in.IP = r.URL.Query().Get("ip")
		m, ok := miner()
		if !ok {
			return
		}
		if m.FW != "vnish" {
			jsonOut(w, 200, map[string]any{"presets": []Preset{}})
			return
		}
		ps, err := vnPresets(m.IP, credFor(m).Pass)
		if err != nil {
			jsonOut(w, 400, map[string]any{"error": shortErr(err)})
			return
		}
		jsonOut(w, 200, map[string]any{"presets": ps})
	case "apply":
		m, ok := miner()
		if !ok {
			return
		}
		if err := applyAction(m, in.Action); err != nil {
			event("вручную: %s → %s — ошибка: %v", m.IP, actionTitle(m, in.Action), err)
			jsonOut(w, 400, map[string]any{"error": err.Error()})
			return
		}
		event("вручную: %s → %s — ок", m.IP, actionTitle(m, in.Action))
		jsonOut(w, 200, map[string]any{"ok": true, "message": "Готово: " + actionTitle(m, in.Action) + "."})
	case "hold":
		if _, ok := miner(); !ok {
			return
		}
		mu.Lock()
		if in.Until == "" {
			delete(st.Holds, in.IP)
		} else if t, err := time.ParseInLocation("2006-01-02T15:04", in.Until, time.Local); err == nil {
			st.Holds[in.IP] = t
		} else {
			mu.Unlock()
			jsonOut(w, 400, map[string]any{"error": "неверное время"})
			return
		}
		saveLocked()
		mu.Unlock()
		jsonOut(w, 200, map[string]any{"ok": true})
	case "schedule":
		// «работа по графику» для ASIC: выключено — график его не трогает (правила остаются)
		if _, ok := miner(); !ok {
			return
		}
		if in.On == nil {
			jsonOut(w, 400, map[string]any{"error": "неверный запрос"})
			return
		}
		mu.Lock()
		delete(st.SchedByAll, in.IP) // переключили вручную — «Запустить все» это решение не отменяет
		if *in.On {
			delete(st.SchedOff, in.IP)
			delete(st.Holds, in.IP)
			delete(st.Apply, in.IP) // вернуть режим текущего правила
		} else {
			st.SchedOff[in.IP] = true
		}
		saveLocked()
		mu.Unlock()
		event("работа по графику для %s — %s", in.IP, map[bool]string{true: "включена", false: "выключена"}[*in.On])
		if *in.On {
			go schedTick(time.Now())
		}
		jsonOut(w, 200, map[string]any{"ok": true, "message": "Работа по графику " + map[bool]string{true: "включена", false: "выключена"}[*in.On] + "."})
	case "apply-all":
		// «запустить / остановить все» идёт минуты (проверка каждого ASIC) — запускаем в фоне,
		// ход и итог — GET /api/apply-all
		if r.Method == http.MethodGet {
			jsonOut(w, 200, allJobState())
			return
		}
		if in.Action != "on" && in.Action != "off" {
			jsonOut(w, 400, map[string]any{"error": "действие: on или off"})
			return
		}
		n, err := startApplyAll(in.Action)
		if err != nil {
			jsonOut(w, 409, map[string]any{"error": err.Error()})
			return
		}
		jsonOut(w, 200, map[string]any{"ok": true, "targets": n, "message": fmt.Sprintf("%s: %d ASIC — выполняется.", map[string]string{"on": "Запуск", "off": "Остановка"}[in.Action], n)})
	case "power":
		// мощность вручную (Вт); 0 — убрать, брать с ASIC
		if _, ok := miner(); !ok {
			return
		}
		if in.Watts == nil || *in.Watts < 0 || *in.Watts > 30000 {
			jsonOut(w, 400, map[string]any{"error": "мощность — от 0 до 30000 Вт (0 — брать с ASIC)"})
			return
		}
		mu.Lock()
		if *in.Watts == 0 {
			delete(st.PowerSet, in.IP)
		} else {
			st.PowerSet[in.IP] = *in.Watts
		}
		if m := st.Miners[in.IP]; m != nil { // сразу видно в таблице
			if *in.Watts > 0 {
				applyPowerLocked(m)
			} else if m.PowerMan {
				m.PowerMan, m.PowerW = false, 0 // своё значение ASIC пришлёт при следующем опросе
			}
		}
		saveLocked()
		mu.Unlock()
		if *in.Watts == 0 {
			event("мощность %s — снова с ASIC", in.IP)
			jsonOut(w, 200, map[string]any{"ok": true, "message": "Мощность снова берётся с ASIC."})
			return
		}
		event("мощность %s указана вручную: %d Вт", in.IP, *in.Watts)
		jsonOut(w, 200, map[string]any{"ok": true, "message": fmt.Sprintf("Мощность %d Вт указана вручную — учитывается в потреблении.", *in.Watts)})
	case "energy":
		rng := r.URL.Query().Get("range")
		if rng != "1h" && rng != "12h" && rng != "24h" && rng != "30d" {
			rng = "24h"
		}
		pts, total, avg := energySeries(rng, time.Now())
		jsonOut(w, 200, map[string]any{"range": rng, "points": pts, "totalKWh": total, "avg": avg, "since": energySince(), "save": energySaveOn()})
	case "energy-set":
		switch {
		case in.Clear:
			energyClear()
			event("потребление и история замеров очищены")
			jsonOut(w, 200, map[string]any{"ok": true, "message": "Информация о потреблении очищена."})
		case in.Save != nil:
			mu.Lock()
			st.EnergyNoSave = !*in.Save
			saveLocked()
			mu.Unlock()
			if *in.Save {
				energyFlush()
			} else {
				os.Remove(energyPath())
				os.Remove(*dir + "/history.json")
			}
			event("сохранение потребления на флеш — %s", map[bool]string{true: "включено", false: "выключено"}[*in.Save])
			jsonOut(w, 200, map[string]any{"ok": true, "message": map[bool]string{true: "Потребление сохраняется (переживёт перезапуск).", false: "Потребление только в памяти — после перезапуска начнётся заново."}[*in.Save]})
		default:
			jsonOut(w, 400, map[string]any{"error": "неверный запрос"})
		}
	case "modes":
		in.IP = r.URL.Query().Get("ip")
		m, ok := miner()
		if !ok {
			return
		}
		jsonOut(w, 200, map[string]any{"modes": modesOf(m)})
	case "rules":
		if err := checkPresets(in.Rules); err != nil {
			jsonOut(w, 400, map[string]any{"error": err.Error()})
			return
		}
		mu.Lock()
		for i := range in.Rules {
			if in.Rules[i].ID == "" {
				in.Rules[i].ID = fmt.Sprintf("r%d", time.Now().UnixNano()+int64(i))
			}
		}
		if err := validateRules(in.Rules, fwOf); err != nil {
			mu.Unlock()
			jsonOut(w, 400, map[string]any{"error": err.Error()})
			return
		}
		st.Rules = in.Rules
		saveLocked()
		mu.Unlock()
		event("график сохранён: правил %d", len(in.Rules))
		go schedTick(time.Now())
		jsonOut(w, 200, map[string]any{"ok": true, "message": "График сохранён."})
	default:
		jsonOut(w, 404, map[string]any{"error": "not found"})
	}
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(version)
		return
	}
	flag.Parse()
	if *tzName != "" {
		if loc, err := time.LoadLocation(*tzName); err == nil {
			time.Local = loc
		}
	}
	log.SetFlags(log.Ldate | log.Ltime)
	if err := os.MkdirAll(*dir, 0700); err != nil {
		log.Fatal(err)
	}
	load()
	energyLoad()
	if energySaveOn() {
		histLoad()
	}
	go func() { // остановка службы (SIGTERM) — сохранить потребление и историю
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
		<-c
		if energySaveOn() {
			energyFlush()
		}
		os.Exit(0)
	}()
	go loops()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", handle)
	log.Printf("rn-asic %s on %s", version, *listen)
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// checkPresets — профиль правила есть у каждого выбранного Vnish (у разных моделей наборы разные).
func checkPresets(rules []Rule) error {
	for i, r := range rules {
		if r.Action == "on" || r.Action == "off" || strings.HasPrefix(r.Action, "th:") {
			continue
		}
		for _, ip := range r.IPs {
			mu.Lock()
			m := st.Miners[ip]
			var mm Miner
			if m != nil {
				mm = *m
			}
			mu.Unlock()
			if m == nil || mm.FW != "vnish" {
				continue
			}
			ps, err := presetsCached(ip, credFor(mm).Pass)
			if err != nil {
				return fmt.Errorf("правило %d: профили %s не получены: %s", i+1, ip, shortErr(err))
			}
			ok := false
			for _, p := range ps {
				if p.Name == r.Action {
					ok = true
				}
			}
			if !ok {
				return fmt.Errorf("правило %d: у %s (%s) нет профиля %s — выберите профиль, который есть у всех ASIC правила, или разнесите их по разным правилам", i+1, ip, mm.Model, r.Action)
			}
		}
	}
	return nil
}

func findByMACLocked(mac, except string) string {
	if mac == "" {
		return ""
	}
	for ip, m := range st.Miners {
		if ip != except && strings.EqualFold(m.MAC, mac) {
			return ip
		}
	}
	return ""
}

// migrateIPLocked — ASIC переехал на новый IP: перенести запись, пароль, правила, контроль, паузу.
// moveKey — перенести значение с ключа old на nw (ASIC сменил адрес).
func moveKey[V any](m map[string]V, old, nw string) {
	if v, ok := m[old]; ok && m != nil {
		m[nw] = v
		delete(m, old)
	}
}

func migrateIPLocked(old, nw string) {
	m := st.Miners[old]
	delete(st.Miners, old)
	m.IP, m.Moved, m.Err = nw, false, ""
	st.Miners[nw] = m
	if c, ok := creds[old]; ok {
		creds[nw] = c
		delete(creds, old)
		saveCredsLocked()
	}
	for i := range st.Rules {
		for j, ip := range st.Rules[i].IPs {
			if ip == old {
				st.Rules[i].IPs[j] = nw
			}
		}
	}
	moveKey(st.Watch, old, nw)
	moveKey(st.WState, old, nw)
	moveKey(st.TState, old, nw)
	moveKey(st.Holds, old, nw)
	moveKey(st.SchedOff, old, nw)
	moveKey(st.SchedByAll, old, nw)
	moveKey(st.PowerSet, old, nw)
	moveKey(st.PrevMode, old, nw)
	delete(st.Apply, old)
	saveLocked()
}

// actLock — одно действие на ASIC за раз и пауза 60 с между действиями (график, вручную, Telegram,
// контроль хеша идут через неё): защита от повторов и наложения команд.
func actLock(ip string) bool {
	mu.Lock()
	defer mu.Unlock()
	if t, ok := actBusy[ip]; ok && (t.IsZero() || time.Since(t) < time.Minute) {
		return false
	}
	actBusy[ip] = time.Time{} // ноль — выполняется
	return true
}

func actUnlock(ip string) {
	mu.Lock()
	actBusy[ip] = time.Now()
	mu.Unlock()
}
