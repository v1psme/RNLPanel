package main

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const testAWG2 = `[Interface]
PrivateKey = aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=
Address = 10.113.0.22/32
DNS = 1.1.1.1
MTU = 1280
Jc = 6
Jmin = 10
Jmax = 50
S1 = 113
S2 = 28
S3 = 18
S4 = 12
H1 = 13731-80693
H2 = 103243-184214
H3 = 219864-277693
H4 = 302626-391325
I1 = <b 0xc0000000010811>
I2 = <b 0xf000>

[Peer]
PublicKey = d29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGU=
PresharedKey = cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHM=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = airspb.example.com:3443
PersistentKeepalive = 15
`

func TestParseAWGConf(t *testing.T) {
	a, err := parseAWGConf(testAWG2)
	if err != nil {
		t.Fatal(err)
	}
	want := `6 10 50 113 28 13731-80693 103243-184214 219864-277693 302626-391325 18 12 "<b 0xc0000000010811>" "<b 0xf000>" "" "" ""`
	if a.ASC != want || a.Endpoint != "airspb.example.com:3443" || a.Keepalive != 15 || a.Address != "10.113.0.22" || len(a.Unknown) != 0 {
		t.Fatalf("%q %+v", a.ASC, a)
	}
	// обычный WireGuard — без asc
	if a, err := parseAWGConf(strings.ReplaceAll(testWGConf, "127.0.0.1:9102", "1.2.3.4:51820")); err != nil || a.ASC != "" || a.Endpoint != "1.2.3.4:51820" {
		t.Fatalf("%+v %v", a, err)
	}
	bad := map[string]string{
		"no endpoint":   strings.ReplaceAll(testAWG2, "Endpoint = airspb.example.com:3443\n", ""),
		"bad port":      strings.ReplaceAll(testAWG2, ":3443", ":99999"),
		"quote in I1":   strings.ReplaceAll(testAWG2, "<b 0xf000>", `<b "x>`),
		"bad H1":        strings.ReplaceAll(testAWG2, "13731-80693", "abc"),
		"cmd in host":   strings.ReplaceAll(testAWG2, "airspb.example.com", "a;b"),
		"ipv6 endpoint": strings.ReplaceAll(testAWG2, "airspb.example.com:3443", "[2001:db8::1]:3443"),
	}
	for n, c := range bad {
		if _, err := parseAWGConf(c); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
	// AmneziaWG 3: ключ защиты заголовков и диапазоны (в обоих видах записи)
	v3 := strings.Replace(testAWG2, "[Peer]", `HeaderProtectionKey = aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=
ContentPaddingAddition = 64-107
RekeyAfterTimeStart = 120
RekeyAfterTimeEnd = 143
RekeyTimeout = 4-7
RejectAfterTime = 179-202
KeepaliveTimeout = 11-14
MaxHandshakeAttempts = 16-19
RandomTrailers = 1
DisableCookies = 0

[Peer]`, 1)
	a, err = parseAWGConf(v3)
	if err != nil || !strings.HasSuffix(a.ASC, `"" "" "" aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28= 64 107 120 143 4 7 179 202 11 14 16 19 1 0`) {
		t.Fatalf("%q %v", a.ASC, err)
	}
	if _, err := parseAWGConf(strings.Replace(v3, "RekeyTimeout = 4-7\n", "", 1)); err == nil {
		t.Fatal("incomplete AWG3 accepted")
	}
	a, _ = parseAWGConf(strings.Replace(testAWG2, "Jc = 6", "Jc = 6\nFutureParam = 1", 1))
	if len(a.Unknown) != 1 || a.Unknown[0] != "futureparam" {
		t.Fatalf("%v", a.Unknown)
	}
}

func TestAmneziaStep(t *testing.T) {
	oldNdm, oldDir, oldProbe := ndm, rnDir, amProbe
	defer func() { ndm, rnDir, amProbe = oldNdm, oldDir, oldProbe }()
	amProbe = func(string) error { return nil }
	rnDir = t.TempDir()
	amLd, am = true, amState{Policies: []string{"Policy0"}, PolSet: true}
	live := map[string]string{"Wireguard0": "central"}
	permits := []string{"Wireguard0"}
	var cmds []string
	ndm = func(cmd string) (string, error) {
		switch {
		case cmd == "show running-config":
			rc := "interface Wireguard0\n    description central\n!\n"
			for n, d := range live {
				if strings.HasPrefix(d, "RN ") {
					rc += "interface " + n + "\n    description \"" + d + "\"\n!\n"
				}
			}
			rc += "ip policy Policy0\n    description VPN\n"
			for _, p := range permits {
				rc += "    permit global " + p + "\n"
			}
			return rc + "!\n", nil
		case strings.HasPrefix(cmd, "show interface "):
			n := strings.TrimPrefix(cmd, "show interface ")
			if d, ok := live[n]; ok {
				return "               id: " + n + "\n      description: " + d + "\n        connected: yes\n   last-handshake: 5\n", nil
			}
			return "Command::Base error[7405602]: argument parse error.", errors.New("exit status 123")
		}
		cmds = append(cmds, cmd)
		f := strings.Fields(cmd)
		if len(f) >= 3 && f[0] == "interface" && f[2] == "description" {
			live[f[1]] = strings.Trim(strings.Join(f[3:], " "), `"`)
		}
		if len(f) == 2 && f[0] == "interface" {
			live[f[1]] = ""
		}
		if strings.HasPrefix(cmd, "no interface ") {
			delete(live, f[2])
		}
		if strings.HasPrefix(cmd, "ip policy Policy0 permit global ") && strings.HasSuffix(cmd, " order 0") {
			permits = append([]string{f[5]}, without(permits, f[5])...)
		}
		return "", nil
	}
	devMu.Lock()
	dev.Token = "tok"
	devState.cfg = &SiteConfig{Amnezia: &amSite{Enabled: true, VersionLabel: "3.1"}}
	devState.cfg.Amnezia.Configs = append(devState.cfg.Amnezia.Configs, struct {
		Version string `json:"version"`
		Label   string `json:"label"`
		Backup  bool   `json:"backup"`
		Conf    string `json:"conf"`
	}{Version: "3.0", Label: "3.1", Conf: testAWG2})
	devMu.Unlock()
	defer func() { devMu.Lock(); dev.Token, devState.cfg = "", nil; devMu.Unlock() }()

	amStep()
	if am.Iface != "Wireguard1" || am.Err != "" {
		t.Fatalf("%+v", am)
	}
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "Wireguard1 wireguard asc 6 10 50") || !strings.Contains(joined, "endpoint airspb.example.com:3443") || permits[0] != "Wireguard1" {
		t.Fatalf("%s\n%v", joined, permits)
	}
	// второй проход ничего не меняет
	cmds = nil
	amStep()
	if len(cmds) != 0 {
		t.Fatalf("idle step wrote %v", cmds)
	}
	// канал сдвинули в политике — возвращается первым
	permits = []string{"Wireguard0", "Wireguard1"}
	amStep()
	if permits[0] != "Wireguard1" {
		t.Fatalf("%v", permits)
	}
	// выключен пользователем — интерфейс удаляется
	if _, err := handleAmnezia(amInput{Action: "off"}); err != nil {
		t.Fatal(err)
	}
	amStep()
	if _, ok := live["Wireguard1"]; ok || am.Iface != "" {
		t.Fatalf("not dropped: %+v %v", am, live)
	}
	if b, _ := os.ReadFile(amPath()); !strings.Contains(string(b), `"off": true`) {
		t.Fatal(string(b))
	}
}

func without(l []string, x string) []string {
	var o []string
	for _, v := range l {
		if v != x {
			o = append(o, v)
		}
	}
	return o
}

// Конфиги в том виде, как их отдаёт панель RedNetLine (значения заменены).
const testAWG15 = "#  🇳🇱 Нидерланды · AWG 1.5\r\n[Interface]\r\nPrivateKey = aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=\r\nAddress = 10.8.0.5/32\r\nDNS = 94.228.173.77\r\nMTU = 1280\r\nJc = 4\r\nJmin = 40\r\nJmax = 70\r\nS1 = 33\r\nS2 = 77\r\nH1 = 111\r\nH2 = 222\r\nH3 = 333\r\nH4 = 444\r\n\r\n[Peer]\r\nPublicKey = d29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGU=\r\nPresharedKey = cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHM=\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\nEndpoint = nl.example.com:443\r\nPersistentKeepalive = 25\r\n"

const testAWG31 = `#  🇷🇺 Россия-2 · AWG 3.1
[Interface]
PrivateKey = aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=
Address = 10.9.0.7/32
DNS = 94.228.173.77
MTU = 1280
Jc = 6
Jmin = 10
Jmax = 50
S1 = 113
S2 = 28
S3 = 18
S4 = 12
H1 = 1-2
H2 = 3-4
H3 = 5-6
H4 = 7-8
I1 = <b 0xc0ff>
HeaderProtectionKey = aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=
ContentPaddingAddition = 64-107
RekeyAfterTime = 120-143
RekeyTimeout = 4-7
RejectAfterTime = 179-202
KeepaliveTimeout = 11-14
MaxHandshakeAttempts = 16-19
RandomTrailers = on

[Peer]
PublicKey = d29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGU=
PresharedKey = cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHM=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = ru2.example.com:3443
PersistentKeepalive = 15-25
`

func TestAWGVersions(t *testing.T) {
	a, err := parseAWGConf(testAWG15)
	if err != nil || a.Level != 1 || a.Endpoint != "nl.example.com:443" || len(a.Unknown) != 0 {
		t.Fatalf("1.5: %+v %v", a, err)
	}
	if got := a.ascFor(1); got != "4 40 70 33 77 111 222 333 444" {
		t.Fatalf("1.5 on 5.0: %q", got)
	}
	if got := a.ascFor(3); got != `4 40 70 33 77 111 222 333 444 0 0 "" "" "" "" ""` {
		t.Fatalf("1.5 on 5.2: %q", got)
	}
	a, err = parseAWGConf(testAWG2)
	if err != nil || a.Level != 2 || a.ascFor(1) != "" || a.ascFor(2) == "" {
		t.Fatalf("2.0: %+v %v", a, err)
	}
	a, err = parseAWGConf(testAWG31)
	if err != nil || a.Level != 3 || a.Keepalive != 15 || len(a.Unknown) != 0 || a.ascFor(2) != "" {
		t.Fatalf("3.1: %+v %v", a, err)
	}
	want := `6 10 50 113 28 1-2 3-4 5-6 7-8 18 12 "<b 0xc0ff>" "" "" "" "" aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28= 64 107 120 143 4 7 179 202 11 14 16 19 1 0`
	if got := a.ascFor(3); got != want {
		t.Fatalf("3.1:\n%q\n%q", got, want)
	}
	// RandomTrailers выключен на сервере — строки в конфиге нет
	a, err = parseAWGConf(strings.Replace(testAWG31, "RandomTrailers = on\n", "", 1))
	if err != nil || a.Level != 3 {
		t.Fatalf("3.1 без RandomTrailers: %+v %v", a, err)
	}
	if got, w := a.ascFor(3), strings.TrimSuffix(want, " 1 0")+" 0 0"; got != w {
		t.Fatalf("3.1 без RandomTrailers:\n%q\n%q", got, w)
	}
	for rel, lvl := range map[string]int{
		"4.01.C.3.0-0": 0, "4.02.C.0.0-1": 1, "5.00.C.12.0-0": 1, "5.01.A.2.0-0": 1, "5.01.A.3.0-0": 2,
		"5.01.C.10.0-0": 2, "5.02.A.10.0-0": 2, "5.02.A.11.0-0": 3, "5.02.B.1.0-3": 3, "5.02.C.2.0-1": 3, "junk": -1,
	} {
		if g := awgFirmwareLevel(rel); g != lvl {
			t.Errorf("%s: %d, want %d", rel, g, lvl)
		}
	}
}

func TestAmneziaHealth(t *testing.T) {
	oldNdm, oldDir, oldProbe := ndm, rnDir, amProbe
	defer func() { ndm, rnDir, amProbe = oldNdm, oldDir, oldProbe; amLastProbe, amFails = time.Time{}, 0 }()
	rnDir = t.TempDir()
	amLd, am = true, amState{Iface: "Wireguard1"}
	ndm = func(cmd string) (string, error) {
		return "               id: Wireguard1\n        connected: yes\n   last-handshake: 5\n", nil
	}
	viaIface, viaMain := errors.New("timeout"), errors.New("no route")
	amProbe = func(dev string) error {
		if dev == "" {
			return viaMain
		}
		return viaIface
	}
	evMu.Lock()
	evQueue = nil
	evMu.Unlock()
	devMu.Lock()
	devState.cfg = &SiteConfig{EventClients: []string{"masterdns", "amnezia"}}
	devMu.Unlock()
	defer func() { devMu.Lock(); devState.cfg = nil; devMu.Unlock() }()
	step := func() { amLastProbe = time.Time{}; amHealth("Wireguard1") }
	// нет интернета и на основном — не поломка
	step()
	step()
	if am.Down || !strings.Contains(am.Check, "основное") {
		t.Fatalf("%+v", am)
	}
	// основное работает, канал нет — поломка, одно событие
	viaMain = nil
	step()
	step()
	if !am.Down {
		t.Fatalf("%+v", am)
	}
	viaIface = nil
	step()
	if am.Down {
		t.Fatalf("not recovered %+v", am)
	}
	evMu.Lock()
	var types []string
	for _, e := range evQueue {
		if e.Client == "amnezia" {
			types = append(types, e.Type)
		}
	}
	evMu.Unlock()
	if strings.Join(types, ",") != "client_down,client_up" {
		t.Fatalf("%v", types)
	}
}

func TestAmneziaVersionMustMatch(t *testing.T) {
	oldNdm, oldDir := ndm, rnDir
	defer func() { ndm, rnDir = oldNdm, oldDir; amFwOK = false }()
	rnDir = t.TempDir()
	var wrote []string
	ndm = func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "show ") {
			return "", nil
		}
		wrote = append(wrote, cmd)
		return "", nil
	}
	setConf := func(conf string) {
		devMu.Lock()
		dev.Token = "tok"
		devState.cfg = &SiteConfig{Amnezia: &amSite{Enabled: true}}
		devState.cfg.Amnezia.Configs = append(devState.cfg.Amnezia.Configs, struct {
			Version string `json:"version"`
			Label   string `json:"label"`
			Backup  bool   `json:"backup"`
			Conf    string `json:"conf"`
		}{Conf: conf})
		devMu.Unlock()
	}
	defer func() { devMu.Lock(); dev.Token, devState.cfg = "", nil; devMu.Unlock() }()
	fw := func(name string, lvl int) {
		amFwOK = false
		amFw, amFwLvl, amFwOK = name, lvl, true
	}
	for _, c := range []struct {
		fwName string
		lvl    int
		conf   string
		need   string
	}{
		{"5.2 Beta 2", 3, testAWG15, "3.1"}, // роутер умеет 3.1 — 1.5 не ставим
		{"5.2 Beta 2", 3, testAWG2, "3.1"},
		{"5.0.12", 1, testAWG31, "1.5"}, // старая прошивка — 3.1 не поймёт
		{"5.1.10", 2, testAWG15, "2.0"},
	} {
		amLd, am, wrote = true, amState{}, nil
		fw(c.fwName, c.lvl)
		setConf(c.conf)
		amStep()
		if am.Need != c.need || am.Iface != "" || len(wrote) != 0 || !strings.Contains(am.Err, "личном кабинете") {
			t.Fatalf("%s: %+v %v", c.fwName, am, wrote)
		}
	}
}

// Сайт не заявил client "amnezia" — событие не ставится в очередь (иначе сайт отклонил бы всю пачку).
func TestAmneziaEventGated(t *testing.T) {
	evMu.Lock()
	evQueue = nil
	evMu.Unlock()
	devMu.Lock()
	devState.cfg = &SiteConfig{}
	devMu.Unlock()
	defer func() { devMu.Lock(); devState.cfg = nil; devMu.Unlock() }()
	amEvent("client_down", "x")
	evMu.Lock()
	n := len(evQueue)
	evMu.Unlock()
	if n != 0 {
		t.Fatal("event queued without site consent")
	}
}

// Подключение, созданное до панели (тот же сервер и адрес), не дублируется; после согласия — берётся под управление.
func TestAmneziaAdoptExisting(t *testing.T) {
	oldNdm, oldDir, oldProbe := ndm, rnDir, amProbe
	defer func() { ndm, rnDir, amProbe = oldNdm, oldDir, oldProbe }()
	amProbe = func(string) error { return nil }
	rnDir = t.TempDir()
	amLd, am = true, amState{}
	desc := map[string]string{"Wireguard4": "rednet-awg3.1-SPb-Admin", "Wireguard2": "old-awg"}
	var wrote []string
	ndm = func(cmd string) (string, error) {
		switch {
		case cmd == "show running-config":
			return "interface Wireguard4\n    description \"" + desc["Wireguard4"] + "\"\n    ip address 10.113.0.22 255.255.255.255\n    wireguard peer d29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGU=\n    !\n!\n" +
				"interface Wireguard2\n    description old-awg\n    ip address 10.113.0.99 255.255.255.255\n    wireguard peer d29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGU=\n    !\n!\n" +
				"ip policy Policy0\n    description wg0\n    permit global Wireguard4\n    permit global Proxy1\n!\n" +
				"ip policy Policy3\n    description wg_asics\n    permit global Proxy1\n    permit global Wireguard4\n!\n" +
				"ip policy Policy5\n    description other\n    permit global Proxy1\n!\n", nil
		case strings.HasPrefix(cmd, "show interface "):
			n := strings.TrimPrefix(cmd, "show interface ")
			if d, ok := desc[n]; ok {
				return "               id: " + n + "\n      description: " + d + "\n", nil
			}
			return "Command::Base error[7405602]: argument parse error.", errors.New("exit status 123")
		case strings.HasPrefix(cmd, "show "):
			return "", nil
		}
		wrote = append(wrote, cmd)
		f := strings.Fields(cmd)
		if len(f) >= 3 && f[0] == "interface" && f[2] == "description" {
			desc[f[1]] = strings.Trim(strings.Join(f[3:], " "), `"`)
		}
		return "", nil
	}
	devMu.Lock()
	dev.Token = "tok"
	devState.cfg = &SiteConfig{Amnezia: &amSite{Enabled: true, VersionLabel: "2.0"}}
	devState.cfg.Amnezia.Configs = append(devState.cfg.Amnezia.Configs, struct {
		Version string `json:"version"`
		Label   string `json:"label"`
		Backup  bool   `json:"backup"`
		Conf    string `json:"conf"`
	}{Conf: testAWG2})
	devMu.Unlock()
	defer func() { devMu.Lock(); dev.Token, devState.cfg = "", nil; devMu.Unlock() }()
	amFwOK = false
	amFw, amFwLvl, amFwOK = "5.1.10", 2, true
	defer func() { amFwOK = false }()

	amStep()
	if am.Found != "Wireguard4" || am.Old != "Wireguard2" || am.Iface != "" || len(wrote) != 0 {
		t.Fatalf("%+v %v", am, wrote)
	}
	if _, err := handleAmnezia(amInput{Action: "adopt"}); err != nil {
		t.Fatal(err)
	}
	amStep()
	j := strings.Join(wrote, "\n")
	if am.Iface != "Wireguard4" || am.Found != "" || strings.Contains(j, "Wireguard0") || strings.Contains(j, "ip global auto") ||
		!strings.Contains(j, "Wireguard4 wireguard asc") || !strings.HasPrefix(desc["Wireguard4"], "RN Amnezia") {
		t.Fatalf("%+v\n%s", am, j)
	}
	// уже стоял в wg0 (первым) и wg_asics (вторым): обе политики — его, в wg_asics поднят первым, в чужую не добавлен
	if strings.Join(am.Policies, ",") != "Policy0,Policy3" || !strings.Contains(j, "ip policy Policy3 permit global Wireguard4 order 0") ||
		strings.Contains(j, "ip policy Policy0 permit") || strings.Contains(j, "Policy5") {
		t.Fatalf("%v\n%s", am.Policies, j)
	}
}

// Замечания ревью: отвязка не удаляет канал, сбой Keenetic не ведёт к дублю, версия с сайта, отступ переключений.
func TestAmneziaReviewFixes(t *testing.T) {
	oldNdm, oldDir, oldProbe := ndm, rnDir, amProbe
	defer func() { ndm, rnDir, amProbe = oldNdm, oldDir, oldProbe; amFwOK, amFwLvl = false, -1 }()
	amProbe = func(string) error { return nil }
	rnDir = t.TempDir()
	var cmds []string
	rcErr := false
	ndm = func(cmd string) (string, error) {
		if cmd == "show running-config" {
			if rcErr {
				return "", errors.New("busy")
			}
			return "interface Wireguard3\n    description \"RN Amnezia old 3.1\"\n!\n", nil
		}
		if cmd == "show interface Wireguard3" {
			return "      description: RN Amnezia old 3.1\n", nil
		}
		if strings.HasPrefix(cmd, "show") {
			return "", nil
		}
		cmds = append(cmds, cmd)
		return "", nil
	}
	defer func() { devMu.Lock(); dev.Token, devState.cfg = "", nil; devMu.Unlock() }()

	// 401 / отвязка: подключение остаётся
	devMu.Lock()
	dev.Token, devState.cfg = "", nil
	devMu.Unlock()
	amLd, am = true, amState{Iface: "Wireguard3", ConfSum: "x"}
	amStep()
	if am.Iface != "Wireguard3" || slices.ContainsFunc(cmds, func(c string) bool { return strings.HasPrefix(c, "no interface") }) {
		t.Fatalf("unpaired dropped channel: %+v %v", am, cmds)
	}
	// Keenetic не ответил на show running-config — ничего не создаётся
	devMu.Lock()
	dev.Token = "tok"
	devState.cfg = &SiteConfig{Amnezia: &amSite{Enabled: true}}
	devState.cfg.Amnezia.Configs = append(devState.cfg.Amnezia.Configs, struct {
		Version string `json:"version"`
		Label   string `json:"label"`
		Backup  bool   `json:"backup"`
		Conf    string `json:"conf"`
	}{Version: "2.0", Conf: testAWG15})
	devMu.Unlock()
	rcErr, cmds = true, nil
	amLd, am = true, amState{Iface: "Wireguard3", ConfSum: "x"}
	amStep()
	if len(cmds) != 0 || am.Iface != "Wireguard3" {
		t.Fatalf("acted on ndm error: %v %+v", cmds, am)
	}
	// версия с сайта «2.0» при конфиге без диапазонов: на прошивке 2.0 ставится, а не требует смены версии
	rcErr = false
	amFw, amFwLvl, amFwOK = "5.1.10", 2, true
	amStep()
	if am.Need != "" || !slices.ContainsFunc(cmds, func(c string) bool { return strings.HasPrefix(c, "interface Wireguard3 wireguard asc ") }) {
		t.Fatalf("site version ignored: %+v %v", am, cmds)
	}
	// прежнее «RN Amnezia» с тем же ключом переиспользуется, если состояние потерялось — проверено выше через Iface;
	// отступ переключений основной↔резервный
	if amFlipAfter(0) != 180 || amFlipAfter(1) != 360 || amFlipAfter(3) != 1440 || amFlipAfter(9) != 1800 {
		t.Fatal(amFlipAfter(0), amFlipAfter(1), amFlipAfter(3), amFlipAfter(9))
	}
	// версия прошивки не прочиталась — читается снова
	amFwOK, amFwLvl = false, -1
	ndm = func(string) (string, error) { return "", errors.New("busy") }
	if _, l := amFirmware(); l != -1 || amFwOK {
		t.Fatal("cached failure")
	}
	ndm = func(cmd string) (string, error) { return "release: 5.00.C.12.0-0\ntitle: 5.0.12\n", nil }
	if _, l := amFirmware(); l != 1 || !amFwOK {
		t.Fatal("no retry", l)
	}
	// точка входа собирается заново
	c, err := parseAWGConf(strings.Replace(testAWG2, "airspb.example.com:3443", "airspb.example.com:+3443", 1))
	if err != nil || c.Endpoint != "airspb.example.com:3443" {
		t.Fatal(err, c.Endpoint)
	}
}
