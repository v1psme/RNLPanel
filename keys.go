// Ключи каналов из подписки RedNetLine.
//
// В каждом канале (MasterDNS, FreeTurn, qwdtt, Amnezia VPN) — кнопка «Загрузить ключи из подписки» и
// галочка «Проверять ключи автоматически» (по умолчанию включена). С галочкой канал следит за
// подпиской: новые ключи с сайта применяются сами. Без неё канал работает на последних загруженных
// ключах: блок канала из конфига сайта запоминается (rnDir/keys.json, 0600) и подставляется вместо
// свежего, пока пользователь не нажмёт кнопку. Над каналами — «Синхронизировать подписки
// установленных модулей»: то же, что кнопка, для всех установленных.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

var keyChannels = []string{"masterdns", "freeturn", "qwdtt", "amnezia", "xkeen"}

var keyNames = map[string]string{"masterdns": "MasterDNS", "freeturn": "FreeTurn", "qwdtt": "qwdtt", "amnezia": "Amnezia VPN", "xkeen": "XKeen"}

type keysState struct {
	Off    map[string]bool            `json:"off,omitempty"`    // автопроверка выключена
	Pinned map[string]json.RawMessage `json:"pinned,omitempty"` // блок канала, на котором он держится
}

var (
	keysMu   sync.Mutex
	keysPath = func() string { return rnDir + "/keys.json" }
	liveRaw  []byte // конфиг сайта как пришёл (devState.cfg — с подставленными закреплёнными блоками)
)

func keysLoad() keysState {
	var k keysState
	if b, err := os.ReadFile(keysPath()); err == nil {
		json.Unmarshal(b, &k)
	}
	if k.Off == nil {
		k.Off = map[string]bool{}
	}
	if k.Pinned == nil {
		k.Pinned = map[string]json.RawMessage{}
	}
	return k
}

func keysSave(k keysState) error {
	b, _ := json.MarshalIndent(k, "", "  ")
	return writeSecret(keysPath(), b) // в блоках — ключи и ссылки
}

func keysAuto(ch string) bool {
	keysMu.Lock()
	defer keysMu.Unlock()
	return !keysLoad().Off[ch]
}

func rawBlocks(raw []byte) map[string]json.RawMessage {
	m := map[string]json.RawMessage{}
	json.Unmarshal(raw, &m)
	return m
}

// effectiveConfig — конфиг сайта, где у каналов без автопроверки стоит закреплённый блок.
// Блока ещё нет (галочку сняли до первого конфига) — закрепляется пришедший.
func effectiveConfig(raw []byte) (*SiteConfig, error) {
	keysMu.Lock()
	defer keysMu.Unlock()
	k := keysLoad()
	m := rawBlocks(raw)
	changed := false
	for _, ch := range keyChannels {
		if !k.Off[ch] {
			continue
		}
		if p, ok := k.Pinned[ch]; ok {
			m[ch] = p
		} else if b, ok := m[ch]; ok {
			k.Pinned[ch], changed = b, true
		}
	}
	if changed {
		keysSave(k)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var c SiteConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// keysRefresh — пересобрать devState.cfg из последнего конфига сайта (после смены галочки или закрепления).
func keysRefresh() {
	devMu.Lock()
	raw := liveRaw
	devMu.Unlock()
	if raw == nil {
		return
	}
	if c, err := effectiveConfig(raw); err == nil {
		devMu.Lock()
		devState.cfg = c
		devMu.Unlock()
		amKick()
	}
}

// keyVolatile — поля блоков, которые меняются без смены ключей (состояние на сайте): из-за них клиент
// не перезапускается.
var keyVolatile = map[string]bool{"online": true, "quotaBlocked": true, "readyAt": true}

// keyDigest — блок канала без изменчивых полей, в каноническом виде.
func keyDigest(b json.RawMessage) string {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return string(b)
	}
	var strip func(any) any
	strip = func(x any) any {
		switch t := x.(type) {
		case map[string]any:
			for k, y := range t {
				if keyVolatile[k] {
					delete(t, k)
				} else {
					t[k] = strip(y)
				}
			}
		case []any:
			for i, y := range t {
				t[i] = strip(y)
			}
		}
		return x
	}
	out, _ := json.Marshal(strip(v))
	return string(out)
}

// keysChanged — у каких каналов с автопроверкой ключи на сайте изменились.
func keysChanged(oldRaw, newRaw []byte) []string {
	if oldRaw == nil {
		return nil
	}
	o, n := rawBlocks(oldRaw), rawBlocks(newRaw)
	var out []string
	for _, ch := range keyChannels {
		if keysAuto(ch) && keyDigest(o[ch]) != keyDigest(n[ch]) {
			out = append(out, ch)
		}
	}
	return out
}

func keyInstalled(ch string) bool {
	switch ch {
	case "masterdns":
		return componentInstalled(binPath)
	case "freeturn":
		return ftSpec.installed() != ""
	case "qwdtt":
		return qwSpec.installed() != ""
	case "xkeen":
		_, err := os.Stat(xkeenBin)
		return err == nil
	case "amnezia":
		_, lvl := amFirmware()
		return lvl != 0 // AmneziaWG — штатный Keenetic, нужна прошивка 4.2+
	}
	return false
}

// keysRestart — применить новые ключи к уже запущенному клиенту (FreeTurn, qwdtt берут их при запуске).
var keysRestart = func(ch string) (string, error) {
	switch ch {
	case "freeturn":
		ftMu.Lock()
		ftLoad()
		on := ft.Enabled
		ftMu.Unlock()
		if on && !isManual("freeturn") {
			return ftStart("")
		}
	case "qwdtt":
		qwMu.Lock()
		qwLoad()
		on, node := qw.Enabled, qw.Node
		qwMu.Unlock()
		if on && !isManual("qwdtt") {
			return qwStart(node, -1)
		}
	case "amnezia":
		amMu.Lock()
		amLoad()
		am.ConfSum = ""
		amSave()
		amMu.Unlock()
		amKick()
	case "xkeen":
		return xkApplyKeys(false) // другой ключ сам не заменяется — только по кнопке с подтверждением
	case "masterdns":
		devMu.Lock()
		c := devState.cfg
		devMu.Unlock()
		if c != nil {
			return applySiteConfig(c), nil
		}
	}
	return "", nil
}

// keysAfterPoll — сайт прислал новый конфиг: перезапустить FreeTurn/qwdtt, если их ключи сменились
// (MasterDNS применяет applySiteConfig, Amnezia — amStep).
// Не применённые новые ключи повторяются (раз в 5 минут, из цикла опроса): иначе после неудачи канал
// остался бы на старом ключе до нажатия кнопки — следующий опрос изменений уже не увидит.
var (
	keysPendMu sync.Mutex
	keysPend   = map[string]bool{}
	keysPendAt time.Time
)

func keysAfterPoll(changed []string) {
	keysPendMu.Lock()
	for _, ch := range changed {
		if ch == "freeturn" || ch == "qwdtt" || ch == "xkeen" {
			keysPend[ch] = true
		}
	}
	keysPendAt = time.Time{}
	keysPendMu.Unlock()
	keysRetry()
}

func keysRetry() {
	keysPendMu.Lock()
	if len(keysPend) == 0 || time.Since(keysPendAt) < 5*time.Minute {
		keysPendMu.Unlock()
		return
	}
	keysPendAt = time.Now()
	var chs []string
	for ch := range keysPend {
		chs = append(chs, ch)
	}
	keysPendMu.Unlock()
	for _, ch := range chs {
		msg, err := keysRestart(ch)
		var fe errXKForeign
		done := err == nil || errors.As(err, &fe) || !keysAuto(ch)
		switch {
		case errors.As(err, &fe):
			log.Printf("%s: new key from subscription not applied: %v", ch, err)
		case err != nil:
			log.Printf("%s: new keys from subscription not applied, will retry: %v", ch, err)
		case msg != "":
			log.Printf("%s: new keys from subscription applied", ch)
		}
		if done {
			keysPendMu.Lock()
			delete(keysPend, ch)
			keysPendMu.Unlock()
		}
	}
}

// keysLoadFromSub — «Загрузить ключи из подписки» для каналов chs: свежий конфиг с сайта, ручные
// ключи канала убираются, закреплённый блок (если автопроверка выключена) заменяется новым, клиент
// перезапускается на новых ключах.
func keysLoadFromSub(chs []string, replaceXK bool, xkConfirmed string) (string, error) {
	if !isPaired() {
		return "", errors.New("сначала привяжите роутер к подписке RedNetLine: «Настройки» → «Подписка»")
	}
	devMu.Lock()
	dev.ETag = "" // конфиг целиком, а не 304
	devMu.Unlock()
	if _, err := pollConfigNoAuto(); err != nil {
		return "", err // ручные ключи не тронуты
	}
	devMu.Lock()
	m := rawBlocks(liveRaw)
	devMu.Unlock()
	// ручные ключи убираются только у каналов, которые в подписке есть
	for _, ch := range chs {
		if b, ok := m[ch]; !ok || string(b) == "null" {
			continue
		}
		switch ch {
		case "freeturn", "qwdtt":
			if isManual(ch) {
				clearManual(ch)
			}
		case "masterdns":
			devMu.Lock()
			delete(dev.Manual, "masterdns")
			saveDevice()
			devMu.Unlock()
		}
	}
	keysMu.Lock()
	k := keysLoad()
	for _, ch := range chs {
		if k.Off[ch] {
			if b, ok := m[ch]; ok {
				k.Pinned[ch] = b
			} else {
				delete(k.Pinned, ch)
			}
		}
	}
	keysSave(k)
	keysMu.Unlock()
	keysRefresh()
	var out []string
	failed := false
	for _, ch := range chs {
		name := keyNames[ch]
		if b, ok := m[ch]; !ok || string(b) == "null" {
			out = append(out, name+": в подписке нет")
			continue
		}
		var msg string
		var err error
		if ch == "xkeen" {
			msg, err = xkApplyKeysAs(replaceXK, xkConfirmed)
		} else {
			msg, err = keysRestart(ch)
		}
		var fe errXKForeign
		switch {
		case errors.As(err, &fe):
			out = append(out, "XKeen: установлен другой ключ «"+fe.Old+"» — оставлен, ключ из подписки не поставлен")
			continue
		case err != nil:
			out = append(out, name+": ключи загружены, но не применены — "+strings.TrimRight(err.Error(), "."))
			failed = true
			log.Printf("keys: %s loaded from subscription, not applied: %v", ch, err)
			continue
		case (ch == "masterdns" || ch == "xkeen") && msg != "":
			out = append(out, strings.TrimSpace(strings.TrimRight(strings.TrimSpace(msg), ".")))
		default:
			out = append(out, name+": ключи загружены")
		}
		log.Printf("keys: %s loaded from subscription", ch)
	}
	if failed {
		return "", errors.New(strings.Join(out, ". ") + ".")
	}
	return strings.Join(out, ". ") + ".", nil
}

type keysInput struct {
	Action string `json:"action"`
	Ch     string `json:"ch"`
	On     bool   `json:"on"`
	// Confirm — пользователь согласился заменить другой ключ XKeen ключом из подписки; ConfirmTag — какой
	// (если к этому времени стоит другой — вопрос заново)
	Confirm    bool   `json:"confirm"`
	ConfirmTag string `json:"confirmTag"`
}

func handleKeys(in keysInput) (string, error) {
	known := false
	for _, c := range keyChannels {
		known = known || c == in.Ch
	}
	switch in.Action {
	case "sync":
		var chs []string
		for _, ch := range keyChannels {
			if keyInstalled(ch) {
				chs = append(chs, ch)
			}
		}
		if len(chs) == 0 {
			return "", errors.New("нет установленных модулей")
		}
		return keysLoadFromSub(chs, in.Confirm, in.ConfirmTag)
	case "load":
		if !known {
			return "", errors.New("неизвестный канал")
		}
		if !keyInstalled(in.Ch) {
			return "", fmt.Errorf("сначала установите %s", keyNames[in.Ch])
		}
		return keysLoadFromSub([]string{in.Ch}, in.Confirm, in.ConfirmTag)
	case "auto":
		if !known {
			return "", errors.New("неизвестный канал")
		}
		devMu.Lock()
		live := rawBlocks(liveRaw)[in.Ch]
		devMu.Unlock()
		keysMu.Lock()
		k := keysLoad()
		stale := in.On && k.Off[in.Ch] && !bytes.Equal(k.Pinned[in.Ch], live)
		if in.On {
			delete(k.Off, in.Ch)
			delete(k.Pinned, in.Ch)
		} else {
			k.Off[in.Ch] = true
			delete(k.Pinned, in.Ch) // закрепится текущий блок с сайта
		}
		err := keysSave(k)
		keysMu.Unlock()
		if err != nil {
			return "", err
		}
		keysRefresh()
		if in.On {
			if stale {
				keysRestart(in.Ch) // ключи на сайте сменились, пока автопроверка была выключена
			}
			return keyNames[in.Ch] + ": ключи проверяются автоматически — новые из подписки применяются сами.", nil
		}
		return keyNames[in.Ch] + ": автопроверка выключена — канал работает на текущих ключах, новые загружаются кнопкой.", nil
	}
	return "", errors.New("неизвестное действие")
}

func keysStatus() resp {
	keysMu.Lock()
	k := keysLoad()
	keysMu.Unlock()
	r := resp{}
	for _, ch := range keyChannels {
		x := resp{"auto": !k.Off[ch], "installed": keyInstalled(ch), "manual": isManual(ch)}
		if ch == "xkeen" {
			x["foreign"] = xkForeign()
		}
		r[ch] = x
	}
	return r
}
