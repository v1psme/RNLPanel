// Привязка роутера к подписке на сайте и получение настроек по токену устройства (API v1, PLAN раздел 6).
//
// Токен и последний конфиг с сайта содержат секреты: файлы 600 в каталоге 700, наружу через API панели
// не отдаются, в журнал не пишутся. Ручная вставка ссылки остаётся запасным путём и помечает настройку
// «вручную» — сайт её не перезаписывает, пока пользователь не нажмёт «Брать с сайта».
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ( // переменные — чтобы тесты могли подменить каталог
	rnDir       = "/opt/etc/rnkeenpanel"
	devPath     = rnDir + "/device.json"
	siteCfgPath = rnDir + "/site-config.json"
)

const (
	defaultSite  = "https://rednetline.com"
	defaultPoll  = 900
	minPoll      = 60
	eventsMax    = 200
	eventsBatch  = 50
	eventsPeriod = 60 * time.Second
)

// Device — /opt/etc/rnkeenpanel/device.json (600).
type Device struct {
	Salt             string          `json:"salt"`
	ID               string          `json:"deviceId"`
	Site             string          `json:"site,omitempty"`
	Token            string          `json:"token,omitempty"`
	SubscriptionID   string          `json:"subscriptionId,omitempty"`
	DeviceName       string          `json:"deviceName,omitempty"`
	SubscriptionName string          `json:"subscriptionName,omitempty"`
	PairedAt         string          `json:"pairedAt,omitempty"`
	Poll             int             `json:"pollSeconds,omitempty"`
	ETag             string          `json:"etag,omitempty"`
	Manual           map[string]bool `json:"manual,omitempty"` // "masterdns": настройки введены вручную
	Unpaired         string          `json:"unpaired,omitempty"`
	LastPanelVersion string          `json:"lastPanelVersion,omitempty"`
}

// SiteConfig — ответ GET /api/device/config.
type SiteConfig struct {
	Version      int    `json:"version"`
	Rev          string `json:"rev"`
	PollSeconds  int    `json:"pollSeconds"`
	Subscription struct {
		ID        string `json:"id"`
		Active    bool   `json:"active"`
		ExpiresAt string `json:"expiresAt"`
		Name      string `json:"name"`  // название подписки, как в личном кабинете (необязательно)
		Plan      string `json:"plan"`  // тариф (необязательно)
		Owner     string `json:"owner"` // владелец, замаскированный сайтом (необязательно)
	} `json:"subscription"`
	MasterDNS *struct {
		Enabled bool    `json:"enabled"`
		Link    *string `json:"link"`
		ReadyAt *string `json:"readyAt"`
	} `json:"masterdns"`
	FreeTurn *struct {
		Enabled         bool    `json:"enabled"`
		QuotaBlocked    bool    `json:"quotaBlocked"`
		DefaultProvider *string `json:"defaultProvider"`
		Providers       struct {
			Workspace *struct {
				Links []string `json:"links"`
			} `json:"workspace"`
		} `json:"providers"`
		Locations []struct {
			Code      string `json:"code"`
			NameRu    string `json:"nameRu"`
			Online    bool   `json:"online"`
			Link      string `json:"link"`
			Peer      string `json:"peer"`
			LocalPort int    `json:"localPort"`
			ClientID  string `json:"clientId"`
			WG        *struct {
				Address       string  `json:"address"`
				PrivateKey    string  `json:"privateKey"`
				PeerPublicKey string  `json:"peerPublicKey"`
				PresharedKey  *string `json:"presharedKey"`
				MTU           int     `json:"mtu"`
				Keepalive     *int    `json:"keepalive"`
			} `json:"wg"`
		} `json:"locations"`
		MinClientVersion *string `json:"minClientVersion"`
		MaxClientVersion *string `json:"maxClientVersion"`
	} `json:"freeturn"`
	TelegramLinked *bool    `json:"telegramLinked"` // к подписке привязан Telegram (уведомления бота)
	ASICEvents     []string `json:"asicEvents"`     // какие типы событий ASIC сайт принимает (нет — базовые три)
	QWDTT          *struct {
		Enabled    bool    `json:"enabled"`
		LockedNode *string `json:"lockedNode"`
		Nodes      []struct {
			Code    string `json:"code"`
			NameRu  string `json:"nameRu"`
			Host    string `json:"host"`
			Blocked bool   `json:"blocked"`
			Link    string `json:"link"` // qwdtt://… с паролем — секрет
		} `json:"nodes"`
	} `json:"qwdtt"`
	Xkeen   *xkSite `json:"xkeen"`   // ключ «Обход CDN» для XKeen (null — в тарифе нет LTE)
	Amnezia *amSite `json:"amnezia"` // AmneziaWG для Keenetic (null — в тарифе нет)
	// EventClients — какие client сайт принимает в событиях (нет поля — старый список без amnezia):
	// незнакомый client отклоняет всю пачку, поэтому новые события шлются только после явного согласия сайта.
	EventClients []string `json:"eventClients"`
}

type siteEvent struct {
	TS     string     `json:"ts"`
	Type   string     `json:"type"`
	Client string     `json:"client"`
	Detail string     `json:"detail,omitempty"`
	ASIC   *asicEvent `json:"asic,omitempty"`
}

// asicEvent — данные уведомления о ASIC; русский текст для Telegram собирает сайт.
type asicEvent struct {
	IP        string `json:"ip"`
	Model     string `json:"model"`
	Hashrate  string `json:"hashrate"`
	Threshold string `json:"threshold"`
	Action    string `json:"action"`
	TempC     int    `json:"tempC,omitempty"`
	TempLimit int    `json:"tempLimit,omitempty"`
}

var (
	devMu    sync.Mutex
	dev      Device
	devState struct {
		lastPoll, lastErr, subNote, mdnsNote string
		nextPoll                             time.Time
		cfg                                  *SiteConfig
	}
	pollMu  sync.Mutex // один запрос конфига за раз
	devWake = make(chan struct{}, 1)

	evMu     sync.Mutex
	evQueue  []siteEvent
	evLastAt time.Time

	site = &http.Client{Timeout: 30 * time.Second, Transport: transport4}
)

// ---------- хранение ----------

func writeSecret(path string, b []byte) error {
	d := filepath.Dir(path)
	if err := os.MkdirAll(d, 0700); err != nil {
		return err
	}
	os.Chmod(d, 0700)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync() // на флешке без fsync запись может не пережить внезапную перезагрузку
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	os.Chmod(tmp, 0600)
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	syncDir(d)
	return nil
}

// syncDir — зафиксировать на диске изменения каталога (переименование, удаление файла).
func syncDir(d string) {
	if f, err := os.Open(d); err == nil {
		f.Sync()
		f.Close()
	}
}

// saveDevice — вызывать под devMu.
func saveDevice() error {
	b, _ := json.MarshalIndent(dev, "", " ")
	return writeSecret(devPath, b)
}

func ndmField(cmd, field string) string {
	out, err := ndm(cmd)
	if err != nil {
		return ""
	}
	m := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(field) + `:\s*(.+?)\s*$`).FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return m[1]
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// loadDevice читает device.json и один раз создаёт стабильный deviceId:
// sha256(серийный номер + соль), чтобы переустановка панели не занимала новый слот устройства.
func loadDevice() {
	devMu.Lock()
	defer devMu.Unlock()
	if b, err := os.ReadFile(devPath); err == nil {
		json.Unmarshal(b, &dev)
	}
	changed := false
	if dev.Salt == "" {
		dev.Salt = randHex(16)
		changed = true
	}
	if dev.ID == "" {
		sum := sha256.Sum256([]byte(ndmField("show defaults", "serial") + ":" + dev.Salt))
		dev.ID = hex.EncodeToString(sum[:])[:32]
		changed = true
	}
	if dev.LastPanelVersion != version {
		if dev.LastPanelVersion != "" && dev.Token != "" {
			queueEvent("panel_updated", "panel", version)
		}
		dev.LastPanelVersion = version
		changed = true
	}
	if changed {
		if err := saveDevice(); err != nil {
			log.Printf("device.json: %v", err)
		}
	}
	if b, err := os.ReadFile(siteCfgPath); err == nil {
		if c, err := effectiveConfig(b); err == nil {
			devState.cfg, liveRaw = c, b
		}
	}
}

func siteBase() string {
	if dev.Site != "" {
		return strings.TrimRight(dev.Site, "/")
	}
	return defaultSite
}

func isManual(what string) bool {
	devMu.Lock()
	defer devMu.Unlock()
	return dev.Manual[what]
}

// markManual — пользователь сам ввёл настройки; сайт их больше не перезаписывает.
func markManual(what string) {
	devMu.Lock()
	defer devMu.Unlock()
	if dev.Manual == nil {
		dev.Manual = map[string]bool{}
	}
	if !dev.Manual[what] {
		dev.Manual[what] = true
		saveDevice()
	}
}

// ---------- HTTP к сайту ----------

type siteErr struct {
	Status     int
	Code, Text string
	RetryAfter time.Duration
}

func (e *siteErr) Error() string {
	if e.Text != "" {
		return e.Text
	}
	if e.Code != "" {
		return fmt.Sprintf("сайт ответил %d (%s)", e.Status, e.Code)
	}
	return fmt.Sprintf("сайт ответил %d", e.Status)
}

func siteCall(method, path, token, etag string, body any) (int, []byte, http.Header, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	devMu.Lock()
	base, id := siteBase(), dev.ID
	devMu.Unlock()
	req, err := http.NewRequest(method, base+path, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", "RNKeenPanel/"+version)
	req.Header.Set("X-Device-Id", id)
	if fw, lvl := amFirmware(); fw != "" {
		req.Header.Set("X-Keenetic-Release", amFwRelease)
		if n := awgLevelName[lvl]; n != "" {
			req.Header.Set("X-Awg-Max", n) // старшая версия AmneziaWG, которую понимает прошивка
		}
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	r, err := site.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("сайт недоступен: %v", err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if r.StatusCode >= 400 {
		e := &siteErr{Status: r.StatusCode}
		var j struct{ Error, Message string }
		if json.Unmarshal(b, &j) == nil {
			e.Code, e.Text = j.Error, j.Message
		}
		if s, err := strconv.Atoi(r.Header.Get("Retry-After")); err == nil && s > 0 {
			e.RetryAfter = time.Duration(s) * time.Second
		}
		return r.StatusCode, b, r.Header, e
	}
	return r.StatusCode, b, r.Header, nil
}

// ---------- привязка ----------

var codeRe = regexp.MustCompile(`^[A-Z0-9]{8}$`)

func normCode(s string) (string, error) {
	s = strings.ToUpper(strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, strings.TrimSpace(s)))
	if !codeRe.MatchString(s) {
		return "", errors.New("код — 8 символов вида XXXX-XXXX из личного кабинета")
	}
	return s[:4] + "-" + s[4:], nil
}

func pairDevice(code string) (string, error) {
	c, err := normCode(code)
	if err != nil {
		return "", err
	}
	return pairWith("/api/device/pair", "code", c)
}

// normKey — ссылка подписки (https://…/invite/<subId>, с «/» или параметрами в конце) или сам subId.
func normKey(k string) (string, error) {
	k = strings.TrimSpace(k)
	if i := strings.Index(k, "/invite/"); i >= 0 {
		k = k[i+len("/invite/"):]
		k = strings.SplitN(strings.SplitN(k, "?", 2)[0], "#", 2)[0]
		k = strings.TrimRight(k, "/")
	}
	if len(k) < 8 || len(k) > 128 || strings.Trim(k, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
		return "", errors.New("это не ссылка подписки: нужна ссылка вида https://…/invite/… из личного кабинета или бота")
	}
	return k, nil
}

// pairDeviceKey — привязка по ссылке подписки (её же ключу). Сама ссылка не сохраняется и не пишется в журнал.
func pairDeviceKey(key string) (string, error) {
	k, err := normKey(key)
	if err != nil {
		return "", err
	}
	return pairWith("/api/device/pair-key", "key", k)
}

func pairWith(path, field, value string) (string, error) {
	devMu.Lock()
	id := dev.ID
	devMu.Unlock()
	name := ndmField("show version", "description")
	if name == "" {
		name = "Keenetic"
	}
	_, b, _, err := siteCall("POST", path, "", "", map[string]string{
		field: value, "deviceId": id, "name": name, "model": ndmField("show version", "hw_id"),
		"serial": ndmField("show defaults", "serial"), "panelVersion": version, "arch": runtime.GOARCH,
	})
	if err != nil {
		var se *siteErr
		if errors.As(err, &se) {
			switch se.Code {
			case "invalid_code":
				return "", errors.New("код не подошёл: неверный, уже использован или прошло 10 минут — получите новый в личном кабинете")
			case "panel_unavailable":
				return "", errors.New("сервер подписок временно недоступен — попробуйте через минуту")
			case "invalid_key":
				return "", errors.New("ссылка подписки не подошла — скопируйте её заново из личного кабинета или бота")
			case "device_limit":
				return "", errors.New("к подписке привязано максимальное число роутеров — отвяжите лишний в личном кабинете")
			case "subscription_inactive":
				return "", errors.New("подписка неактивна")
			}
			if se.Status == 429 {
				return "", errors.New("слишком много неверных попыток, попробуйте через 10 минут")
			}
		}
		return "", err
	}
	var j struct {
		Token, SubscriptionID, DeviceName, SubscriptionName string
		PollSeconds                                         int
	}
	if json.Unmarshal(b, &j) != nil || j.Token == "" {
		return "", errors.New("сайт вернул неожиданный ответ")
	}
	devMu.Lock()
	dev.Token, dev.SubscriptionID, dev.DeviceName, dev.SubscriptionName = j.Token, j.SubscriptionID, j.DeviceName, j.SubscriptionName
	dev.Poll, dev.ETag, dev.Unpaired = j.PollSeconds, "", ""
	dev.PairedAt = time.Now().Format("02.01.2006 15:04")
	dev.Manual = nil // после привязки настройки берутся с сайта
	err = saveDevice()
	devMu.Unlock()
	if err != nil {
		return "", err
	}
	log.Printf("paired to subscription %s as %q", j.SubscriptionID, j.DeviceName)
	// повторная привязка того же deviceId переносит ту же запись устройства: старый токен уже отозван сайтом, место в прежней подписке освобождено
	msg := "Роутер привязан к подписке."
	if m, err := pollConfig(); err != nil {
		msg += " Настройки пока не получены: " + err.Error()
	} else if m != "" {
		msg += " " + m
	}
	return msg, nil
}

func unpairDevice() string {
	devMu.Lock()
	tok := dev.Token
	devMu.Unlock()
	note := ""
	if tok != "" {
		if _, _, _, err := siteCall("DELETE", "/api/device/self", tok, "", nil); err != nil {
			var se *siteErr
			if !errors.As(err, &se) || se.Status != 401 {
				note = " Сайт не ответил (" + err.Error() + ") — удалите роутер и в личном кабинете."
			}
		}
	}
	devMu.Lock()
	dev.Token, dev.SubscriptionID, dev.DeviceName, dev.PairedAt, dev.ETag, dev.Unpaired = "", "", "", "", "", ""
	dev.SubscriptionName = ""
	saveDevice()
	devState.cfg, devState.lastErr, devState.subNote, devState.mdnsNote = nil, "", "", ""
	liveRaw = nil
	os.Remove(keysPath()) // закреплённые ключи прежней подписки — не для следующей
	devMu.Unlock()
	os.Remove(siteCfgPath)
	evMu.Lock()
	evQueue = nil
	evMu.Unlock()
	return "Роутер отвязан. Текущие настройки MasterDNS остались, дальше они меняются только вручную." + note
}

// ---------- конфигурация ----------

// pollConfig запрашивает конфиг и применяет его. Возвращает короткий итог для пользователя.
func pollConfig() (string, error) {
	msg, changed, err := pollConfigX()
	keysAfterPoll(changed) // уже без pollMu: перезапуски клиентов не держат опрос сайта
	return msg, err
}

// pollConfigNoAuto — то же без перезапуска FreeTurn/qwdtt на новых ключах (кнопка загрузки делает это сама).
func pollConfigNoAuto() (string, error) {
	msg, _, err := pollConfigX()
	return msg, err
}

// pollConfigX — запрос конфига сайта; changed — каналы с автопроверкой, чьи ключи на сайте сменились.
func pollConfigX() (msg string, changed []string, err error) {
	pollMu.Lock()
	defer pollMu.Unlock()
	devMu.Lock()
	tok, etag := dev.Token, dev.ETag
	devMu.Unlock()
	if tok == "" {
		return "", nil, errors.New("роутер не привязан")
	}
	code, b, h, err := siteCall("GET", "/api/device/config", tok, etag, nil)
	now := time.Now().Format("02.01 15:04:05")
	devMu.Lock()
	devState.lastPoll = now
	devMu.Unlock()
	if err != nil {
		var se *siteErr
		devMu.Lock()
		defer devMu.Unlock()
		if errors.As(err, &se) {
			switch {
			case se.Status == 401:
				dev.Token, dev.ETag = "", ""
				dev.Unpaired = "Роутер отвязан от подписки на сайте (" + now + "). Работает на последних настройках; чтобы снова получать их с сайта, привяжите заново."
				saveDevice()
				devState.lastErr = ""
				log.Print("device token revoked by site")
				return "", nil, errors.New(dev.Unpaired)
			case se.Status == 403:
				devState.subNote = "Подписка неактивна — настройки с сайта не обновляются."
				devState.lastErr = ""
				return "", nil, errors.New(devState.subNote)
			case se.RetryAfter > 0:
				devState.nextPoll = time.Now().Add(se.RetryAfter)
			}
		}
		devState.lastErr = err.Error()
		return "", nil, err
	}
	devMu.Lock()
	devState.lastErr, devState.subNote = "", ""
	devMu.Unlock()
	if code == http.StatusNotModified {
		return "Изменений на сайте нет.", nil, nil
	}
	var c SiteConfig
	if err := json.Unmarshal(b, &c); err != nil || c.Version != 1 {
		devMu.Lock()
		devState.lastErr = "сайт прислал конфиг неизвестного формата"
		devMu.Unlock()
		queueEvent("config_error", "panel", "unknown config format")
		return "", nil, errors.New("сайт прислал конфиг неизвестного формата — обновите панель")
	}
	if err := writeSecret(siteCfgPath, b); err != nil {
		return "", nil, err
	}
	eff, err := effectiveConfig(b) // каналы без автопроверки — на закреплённых ключах
	if err != nil {
		return "", nil, err
	}
	devMu.Lock()
	old := liveRaw
	devState.cfg, liveRaw = eff, b
	amKick()
	if e := h.Get("ETag"); e != "" {
		dev.ETag = e
	} else if c.Rev != "" {
		dev.ETag = `"` + c.Rev + `"`
	}
	if c.PollSeconds > 0 {
		dev.Poll = c.PollSeconds
	}
	saveDevice()
	devMu.Unlock()
	return applySiteConfig(eff), keysChanged(old, b), nil
}

// applySiteConfig применяет блоки конфига. FreeTurn и qwdtt пока только показываются:
// их клиенты появятся в следующих версиях панели, и сайт отдаёт их выключенными.
func applySiteConfig(c *SiteConfig) string {
	var out []string
	note := ""
	m := c.MasterDNS
	switch {
	case m == nil:
		note = "MasterDNS нет в подписке."
	case !m.Enabled:
		note = "MasterDNS выключен на сайте."
	case m.Link == nil || *m.Link == "":
		note = "MasterDNS готовится на сайте."
		if m.ReadyAt != nil {
			if t, err := time.Parse(time.RFC3339, *m.ReadyAt); err == nil {
				note = "MasterDNS будет готов в " + t.Local().Format("15:04") + "."
				devMu.Lock()
				devState.nextPoll = t.Add(10 * time.Second)
				devMu.Unlock()
			}
		}
	case isManual("masterdns"):
		note = "MasterDNS настроен вручную — настройки с сайта не применяются."
	case !componentInstalled(binPath):
		// компоненты ставит сам пользователь; настройки берём только для установленных
		note = "MasterDNS не установлен — настройки с сайта применятся после установки («Настройки» → «Компоненты»)."
	default:
		t, err := parseMasterDNSLink(*m.Link)
		if err != nil {
			note = "Ссылка MasterDNS с сайта не подошла: " + err.Error()
			queueEvent("config_error", "masterdns", err.Error())
			break
		}
		cur, _ := os.ReadFile(cfgPath)
		adoptOverrides(string(cur)) // ручные правки конфига не считаем расхождением с сайтом
		if fixLocal(string(cur)) == fixLocal(t) {
			note = "MasterDNS: настройки совпадают с сайтом."
			break
		}
		mu.Lock()
		err = writeCfg(fixLocal(t))
		var ok bool
		var msg string
		if err == nil {
			ensureResolvers()
			ok, msg = restartAndWait()
		}
		mu.Unlock()
		if err != nil {
			note = "Не удалось записать настройки MasterDNS: " + err.Error()
			queueEvent("config_error", "masterdns", err.Error())
			break
		}
		note = "MasterDNS: новые настройки с сайта применены. " + msg
		queueEvent("config_applied", "masterdns", c.Rev)
		if !ok {
			queueEvent("config_error", "masterdns", "tunnel did not come up after applying site config")
		}
		event("применены настройки MasterDNS с сайта")
	}
	devMu.Lock()
	devState.mdnsNote = note
	devMu.Unlock()
	out = append(out, note)
	return strings.Join(out, " ")
}

// ---------- события ----------

func queueEvent(typ, client, detail string) {
	if len(detail) > 500 {
		detail = detail[:500]
	}
	evMu.Lock()
	defer evMu.Unlock()
	evQueue = append(evQueue, siteEvent{TS: time.Now().Format(time.RFC3339), Type: typ, Client: client, Detail: detail})
	if len(evQueue) > eventsMax {
		evQueue = evQueue[len(evQueue)-eventsMax:]
	}
}

func queueASICEvent(typ string, a asicEvent) {
	evMu.Lock()
	defer evMu.Unlock()
	evQueue = append(evQueue, siteEvent{TS: time.Now().Format(time.RFC3339), Type: typ, Client: "asic", ASIC: &a})
	if len(evQueue) > eventsMax {
		evQueue = evQueue[len(evQueue)-eventsMax:]
	}
}

func sendEvents() {
	devMu.Lock()
	tok := dev.Token
	devMu.Unlock()
	evMu.Lock()
	if tok == "" || len(evQueue) == 0 || time.Since(evLastAt) < eventsPeriod {
		evMu.Unlock()
		return
	}
	n := len(evQueue)
	if n > eventsBatch {
		n = eventsBatch
	}
	batch := append([]siteEvent(nil), evQueue[:n]...)
	evLastAt = time.Now()
	evMu.Unlock()
	if _, _, _, err := siteCall("POST", "/api/device/events", tok, "", map[string]any{"events": batch}); err != nil {
		var se *siteErr
		if errors.As(err, &se) && se.Status == 400 {
			log.Printf("events rejected by site: %v", err) // негодную пачку выбрасываем, иначе она застрянет навсегда
		} else {
			return
		}
	}
	evMu.Lock()
	if len(evQueue) >= n {
		evQueue = evQueue[n:]
	}
	evMu.Unlock()
}

// ---------- цикл ----------

func deviceLoop() {
	time.Sleep(20 * time.Second) // дать роутеру поднять интернет после загрузки
	for {
		devMu.Lock()
		paired := dev.Token != ""
		poll := dev.Poll
		next := devState.nextPoll
		devMu.Unlock()
		if paired {
			if time.Now().After(next) {
				if _, err := pollConfig(); err != nil {
					log.Printf("site config: %v", err)
				}
				devMu.Lock()
				if !devState.nextPoll.After(time.Now()) {
					if poll < minPoll {
						poll = defaultPoll
					}
					devState.nextPoll = time.Now().Add(time.Duration(poll) * time.Second)
				}
				devMu.Unlock()
			}
			sendEvents()
			keysRetry()
		}
		select {
		case <-time.After(30 * time.Second):
		case <-devWake:
		}
	}
}

// ---------- для API панели (без секретов) ----------

func deviceStatus() resp {
	devMu.Lock()
	defer devMu.Unlock()
	st := resp{
		"paired":     dev.Token != "",
		"deviceId":   dev.ID,
		"site":       siteBase(),
		"deviceName": dev.DeviceName,
		"pairedAt":   dev.PairedAt,
		"unpaired":   dev.Unpaired,
		"lastPoll":   devState.lastPoll,
		"lastError":  devState.lastErr,
		"subNote":    devState.subNote,
		"masterdns":  resp{"manual": dev.Manual["masterdns"], "note": devState.mdnsNote},
	}
	if dev.Token != "" {
		st["subscriptionLabel"] = subLabel(dev.SubscriptionName, dev.SubscriptionID)
	}
	c := devState.cfg
	if c == nil || dev.Token == "" {
		return st
	}
	if c.TelegramLinked != nil {
		st["telegramLinked"] = *c.TelegramLinked
	}
	cs := c.Subscription
	st["subscription"] = resp{"id": cs.ID, "active": cs.Active, "expiresAt": cs.ExpiresAt, "name": cs.Name, "plan": cs.Plan, "owner": cs.Owner}
	st["subscriptionLabel"] = subLabel(firstNonEmpty(cs.Name, dev.SubscriptionName), firstNonEmpty(cs.ID, dev.SubscriptionID))
	if f := c.FreeTurn; f != nil {
		var locs []resp
		for _, l := range f.Locations {
			locs = append(locs, resp{"code": l.Code, "name": l.NameRu, "online": l.Online})
		}
		ws := 0
		if f.Providers.Workspace != nil {
			ws = len(f.Providers.Workspace.Links)
		}
		// с 12.12 сайт отдаёт только WorkSpace; режим «свой аккаунт VK» (куки и ссылка звонка) — целиком в панели
		dp := ""
		if f.DefaultProvider != nil {
			dp = *f.DefaultProvider
		}
		st["freeturn"] = resp{"enabled": f.Enabled, "quotaBlocked": f.QuotaBlocked, "locations": locs, "workspaceLinks": ws, "defaultProvider": dp}
	}
	if q := c.QWDTT; q != nil {
		var nodes []resp
		for _, n := range q.Nodes {
			nodes = append(nodes, resp{"code": n.Code, "name": n.NameRu, "blocked": n.Blocked})
		}
		quota := c.FreeTurn != nil && c.FreeTurn.QuotaBlocked
		st["qwdtt"] = resp{"enabled": q.Enabled, "quotaBlocked": quota, "lockedNode": q.LockedNode, "nodes": nodes}
	}
	return st
}

func handleDevice(w http.ResponseWriter, r *http.Request) {
	var in struct{ Action, Code, Key string }
	if readJSON(r, &in) != nil {
		jsonOut(w, 400, resp{"error": "неверный запрос"})
		return
	}
	switch in.Action {
	case "pair":
		msg, err := pairDevice(in.Code)
		if err != nil {
			jsonOut(w, 400, resp{"error": err.Error()})
			return
		}
		jsonOut(w, 200, resp{"ok": true, "message": msg})
	case "pairkey":
		msg, err := pairDeviceKey(in.Key)
		if err != nil {
			jsonOut(w, 400, resp{"error": err.Error()})
			return
		}
		jsonOut(w, 200, resp{"ok": true, "message": msg})
	case "refresh":
		msg, err := pollConfig()
		if err != nil {
			jsonOut(w, 400, resp{"error": err.Error()})
			return
		}
		jsonOut(w, 200, resp{"ok": true, "message": msg})
	case "usesite":
		devMu.Lock()
		delete(dev.Manual, "masterdns")
		dev.ETag = "" // получить конфиг целиком, а не 304
		saveDevice()
		devMu.Unlock()
		msg, err := pollConfig()
		if err != nil {
			jsonOut(w, 400, resp{"error": err.Error()})
			return
		}
		jsonOut(w, 200, resp{"ok": true, "message": msg})
	case "unpair":
		jsonOut(w, 200, resp{"ok": true, "message": unpairDevice()})
	default:
		jsonOut(w, 400, resp{"error": "неизвестное действие"})
	}
}

// subLabel — как назвать привязанную подписку: название с сайта, иначе хвост её номера
// (номер подписки — не ключ доступа; ключ из ссылки-приглашения не хранится и не показывается).
func subLabel(name, id string) string {
	if name = strings.TrimSpace(name); name != "" {
		return name
	}
	if len(id) > 6 {
		id = id[len(id)-6:]
	}
	if id == "" {
		return ""
	}
	return "подписка …" + id
}

func componentInstalled(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// refetchSiteConfig — после установки компонента забрать настройки заново (сбросить ETag, опросить сайт).
func refetchSiteConfig() {
	if !isPaired() {
		return
	}
	devMu.Lock()
	dev.ETag = ""
	saveDevice()
	devMu.Unlock()
	go pollConfig()
}

// ---------- заголовки устройства для подписок ----------

// Панели подписок с лимитом устройств (Remnawave и подобные, ответ с X-Hwid-Active) без x-hwid
// отдают 404. Роутер передаёт постоянный идентификатор — одно устройство на роутер; он выводится
// из ID панели, но не совпадает с ним.
var (
	subHdrOnce sync.Once
	subHdr     map[string]string
)

func subDeviceHeaders() map[string]string {
	subHdrOnce.Do(func() {
		devMu.Lock()
		id, salt := dev.ID, dev.Salt
		devMu.Unlock()
		// HMAC с секретной солью устройства: по открытому ID панели HWID не вычислить
		mac := hmac.New(sha256.New, []byte(salt))
		mac.Write([]byte("hwid:" + id))
		sum := mac.Sum(nil)
		model := strings.TrimSpace(ndmField("show version", "description"))
		if model == "" {
			model = "Keenetic"
		}
		subHdr = map[string]string{
			"X-Hwid":         hex.EncodeToString(sum)[:16],
			"X-Device-Os":    "Linux",
			"X-Ver-Os":       runtime.GOARCH,
			"X-Device-Model": trimTo(model, 64),
		}
	})
	return subHdr
}

// subHeaders — заголовки запроса подписки: заголовки устройства, поверх — заданные пользователем.
func subHeaders(user map[string]string) map[string]string {
	h := map[string]string{}
	for k, v := range subDeviceHeaders() {
		h[k] = v
	}
	for k, v := range user {
		h[http.CanonicalHeaderKey(k)] = v
	}
	return h
}
