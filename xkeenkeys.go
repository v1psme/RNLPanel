// Ключ «Обход CDN» из подписки RedNetLine для XKeen (блок "xkeen" конфига сайта, только тарифы LTE).
//
// Сайт отдаёт готовый vless-outbound (тег «VLESS #1 CDN»). Панель ставит его в 04_outbounds.json вместо
// исходящего с тем же тегом, а если такого нет — вместо первого VLESS (активного), оставляя его тег
// (на него ссылается маршрутизация). Проверяет конфиг xray и перезапускает XKeen. Ключ приводится к
// плоскому формату VLESS (Xray 26.12+).
// Адрес края CDN, выбранный сторожем XKeen (IP вместо имени cdn.…), сохраняется.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type xkSite struct {
	Enabled      bool `json:"enabled"`
	QuotaBlocked bool `json:"quotaBlocked"`
	Keys         []struct {
		Code     string          `json:"code"`
		NameRu   string          `json:"nameRu"`
		NameEn   string          `json:"nameEn"`
		Link     string          `json:"link"` // vless://… — секрет
		Outbound json.RawMessage `json:"outbound"`
	} `json:"keys"`
}

var xkRestart = func() error { return startXKeenJob("restart", "") }

// подменяются в тестах
var (
	xkRunning = func() bool { return pidOf("xray") != "" }
	xkWindow  = watchdogWindow
)

func obAddress(o map[string]any) (string, bool) {
	s, _ := o["settings"].(map[string]any)
	if a, ok := s["address"].(string); ok {
		return a, true
	}
	vn, _ := s["vnext"].([]any)
	if len(vn) == 0 {
		return "", false
	}
	v, _ := vn[0].(map[string]any)
	a, ok := v["address"].(string)
	return a, ok
}

func obSetAddress(o map[string]any, a string) {
	s, _ := o["settings"].(map[string]any)
	if _, ok := s["address"]; ok {
		s["address"] = a
		return
	}
	vn, _ := s["vnext"].([]any)
	if len(vn) > 0 {
		if v, ok := vn[0].(map[string]any); ok {
			v["address"] = a
		}
	}
}

// errXKForeign — в XKeen стоит другой ключ (не из подписки): заменить его можно только с согласия
// пользователя («Старый ключ будет удалён навсегда»).
type errXKForeign struct{ Old string }

func (e errXKForeign) Error() string {
	return "в XKeen установлен другой ключ «" + e.Old + "» — ключ из подписки не поставлен (заменить — кнопкой «Загрузить ключи из подписки»)"
}

// xkForeign — тег ключа, который стоит в XKeen вместо ключа из подписки; "" — ставить можно без вопроса.
func xkForeign() string {
	devMu.Lock()
	var x *xkSite
	if devState.cfg != nil {
		x = devState.cfg.Xkeen
	}
	devMu.Unlock()
	if x == nil || !x.Enabled || len(x.Keys) == 0 {
		return ""
	}
	var nob map[string]any
	if json.Unmarshal(x.Keys[0].Outbound, &nob) != nil {
		return ""
	}
	tag, _ := nob["tag"].(string)
	b, err := os.ReadFile(xkwOutb())
	if err != nil {
		return ""
	}
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return ""
	}
	first := ""
	for _, o := range doc.Outbounds {
		if o["tag"] == tag {
			return ""
		}
		if o["protocol"] == "vless" && first == "" {
			first, _ = o["tag"].(string)
			if first == "" {
				first = "без имени"
			}
		}
	}
	return first
}

// xkApplyKeys — поставить ключ из подписки в XKeen. "" без ошибки — нечего ставить. replace — пользователь
// согласился заменить другой ключ; без него такой ключ не трогается (errXKForeign).
func xkApplyKeys(replace bool) (string, error) { return xkApplyKeysAs(replace, "") }

// xrayCfgMu — один писатель конфигов xray в панели за раз (ключ из подписки, перевод формата, смена края).
var xrayCfgMu sync.Mutex

// xkApplyKeysAs — то же; confirmed — тег ключа, замену которого подтвердил пользователь ("" — любой при
// replace, для обратной совместимости API): если в XKeen к этому времени стоит другой, вопрос задаётся заново.
func xkApplyKeysAs(replace bool, confirmed string) (string, error) {
	return xkApplyKeysX(replace, confirmed, false)
}

// xkApplyInJob — ключ из подписки из команды установки XKeen (через init: иначе цикл инициализации
// xkRestart → команда XKeen → установка → xkRestart).
var xkApplyInJob func() (string, error)

func init() { xkApplyInJob = func() (string, error) { return xkApplyKeysX(false, "", true) } }

// xkApplyKeysX — inJob: вызов из команды XKeen (установка), её собственная блокировка уже взята.
func xkApplyKeysX(replace bool, confirmed string, inJob bool) (string, error) {
	devMu.Lock()
	var x *xkSite
	if devState.cfg != nil {
		x = devState.cfg.Xkeen
	}
	devMu.Unlock()
	switch {
	case x == nil:
		return "XKeen: обхода CDN нет в подписке", nil
	case x.QuotaBlocked:
		return "XKeen: квота LTE исчерпана — ключ обхода CDN не работает", nil
	case !x.Enabled || len(x.Keys) == 0:
		return "XKeen: обход CDN выключен на сайте", nil
	}
	var nob map[string]any
	if json.Unmarshal(x.Keys[0].Outbound, &nob) != nil || nob["protocol"] != "vless" {
		return "", errors.New("сайт прислал ключ XKeen неизвестного формата — обновите панель")
	}
	if _, err := vlessFlatStrict(nob); err != nil { // Xray 26.12+ не принимает settings.vnext
		return "", errors.New("ключ XKeen с сайта: " + err.Error())
	}
	tag, _ := nob["tag"].(string)
	if tag == "" {
		return "", errors.New("в ключе XKeen с сайта нет тега")
	}
	if _, err := os.Stat(xkeenBin); err != nil {
		return "", errors.New("XKeen не установлен")
	}
	// не одновременно с командой XKeen, проверкой панели и сторожем: они тоже правят и перезапускают xray
	if !inJob {
		if xkeenJob().Running || xkwBusy() {
			return "", errors.New("сейчас идёт команда или проверка XKeen — ключ будет поставлен позже")
		}
		if err := xkWindow(time.Now()); err != nil {
			return "", err
		}
	}
	xrayCfgMu.Lock()
	defer xrayCfgMu.Unlock()
	p := xkwOutb()
	cur, err := os.ReadFile(p)
	if err != nil {
		return "", errors.New("нет 04_outbounds.json — переустановите XKeen")
	}
	// свежая установка XKeen 2.2: вместо конфигов — заготовки с комментарием «Создайте файл по ссылке…»
	if xrayTemplate(cur, "outbounds") {
		changed, err := xkStarterConfigs(nob, tag)
		if err != nil {
			return "", err
		}
		return xkWriteTestRestart(changed, " (конфиг XKeen был заготовкой — записаны исходящие, маршрутизация и локальный SOCKS-вход)")
	}
	var doc map[string]any
	if err := json.Unmarshal(cur, &doc); err != nil {
		return "", errors.New("04_outbounds.json не разобран (" + err.Error() + ") — ключ не поставлен")
	}
	obs, _ := doc["outbounds"].([]any)
	// место ключа: исходящий с тем же тегом, иначе первый VLESS (активный) — прежний ключ убирается,
	// ссылки на его тег переводятся на тег ключа из подписки
	at, firstVless := -1, -1
	for i, o := range obs {
		m, ok := o.(map[string]any)
		if !ok {
			continue
		}
		if m["tag"] == tag && at < 0 {
			at = i
		}
		if m["protocol"] == "vless" && firstVless < 0 {
			firstVless = i
		}
	}
	if at < 0 {
		at = firstVless
	}
	if at < 0 {
		return "", errors.New("в 04_outbounds.json нет исходящего VLESS — ключ обхода CDN ставить некуда, переустановите XKeen")
	}
	om := obs[at].(map[string]any)
	oldTag, _ := om["tag"].(string)
	foreign := oldTag != tag
	if foreign && (!replace || (confirmed != "" && confirmed != firstNonEmpty(oldTag, "без имени"))) {
		return "", errXKForeign{Old: firstNonEmpty(oldTag, "без имени")}
	}
	if !foreign { // тот же ключ подписки: адрес края, выбранный сторожем, остаётся
		if old, ok := obAddress(om); ok && net.ParseIP(old) != nil {
			if na, _ := obAddress(nob); net.ParseIP(na) == nil {
				obSetAddress(nob, old)
			}
		}
	}
	obs[at] = nob
	doc["outbounds"] = obs
	nb, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	nb = append(nb, '\n')
	var a, b any
	json.Unmarshal(cur, &a)
	json.Unmarshal(nb, &b)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if bytes.Equal(ja, jb) {
		return "XKeen: ключ обхода CDN совпадает с подпиской", nil
	}
	// прочие файлы каталога: ссылки на прежний тег переводятся (05_routing.json), а если они есть ещё
	// где-то, ключ не ставится — иначе трафик молча ушёл бы в исходящий по умолчанию
	changed := map[string][2][]byte{p: {cur, nb}}
	if foreign && oldTag != "" {
		ents, _ := os.ReadDir(xrayConfs)
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			fp := filepath.Join(xrayConfs, e.Name())
			fb, err := os.ReadFile(fp)
			if err != nil {
				return "", err
			}
			if fp == p {
				if bytes.Contains(nb, jsonStr(oldTag)) {
					return "", errors.New("на «" + oldTag + "» ссылаются другие исходящие в 04_outbounds.json — ключ не поставлен, нужна правка конфига XKeen")
				}
				continue
			}
			nf, hit, err := renameOutboundTag(fb, oldTag, tag)
			if err != nil {
				if !bytes.Contains(fb, []byte(oldTag)) && !strings.Contains(err.Error(), "селектор") {
					continue // чужой файл, который не разобрался, но прежнего тега в нём нет
				}
				return "", fmt.Errorf("%s: %v — ключ не поставлен", e.Name(), err)
			}
			if !hit {
				continue
			}
			if bytes.Contains(nf, jsonStr(oldTag)) {
				return "", errors.New("в " + e.Name() + " «" + oldTag + "» используется не только как тег правила — ключ не поставлен, нужна правка конфига XKeen")
			}
			changed[fp] = [2][]byte{fb, nf}
		}
	}
	note := ""
	if foreign && oldTag != "" {
		note = " вместо «" + oldTag + "» (ссылки переведены на «" + tag + "»)"
		log.Printf("xkeen: outbound %q replaced by subscription key %q", oldTag, tag)
	}
	return xkWriteTestRestart(changed, note)
}

// xkWriteTestRestart — записать файлы (с копией .prev), проверить xray -test (при отказе вернуть прежние),
// перезапустить XKeen, если он запущен.
func xkWriteTestRestart(changed map[string][2][]byte, note string) (string, error) {
	restore := func() error {
		var errs []string
		for fp, v := range changed {
			if err := writeKeep(fp, v[0]); err != nil {
				errs = append(errs, filepath.Base(fp)+": "+err.Error())
			}
		}
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}
	for fp, v := range changed {
		os.WriteFile(fp+".prev", v[0], 0600)
		if err := writeKeep(fp, v[1]); err != nil {
			if rerr := restore(); rerr != nil {
				return "", fmt.Errorf("запись %s: %v; вернуть прежние файлы не вышло: %v — проверьте XKeen", filepath.Base(fp), err, rerr)
			}
			return "", err
		}
	}
	if err := xkwXrayTest(); err != nil {
		if rerr := restore(); rerr != nil {
			return "", errors.New("xray не принял ключ из подписки, и вернуть прежние файлы не вышло: " + rerr.Error() + " — проверьте XKeen")
		}
		log.Printf("xkeen: subscription key rejected by xray: %v", err)
		return "", errors.New("xray не принял ключ из подписки (" + err.Error() + ") — оставлен прежний")
	}
	log.Printf("xkeen: CDN bypass key from subscription applied%s", note)
	if !xkRunning() {
		return "XKeen: ключ обхода CDN из подписки записан" + note + ". XKeen не запущен — возьмёт его при запуске", nil
	}
	if err := xkRestart(); err != nil {
		xkRestartLater()
		return "XKeen: ключ обхода CDN из подписки записан" + note + ". Перезапуск XKeen — через пару минут (" + strings.TrimRight(err.Error(), ".") + ")", nil
	}
	return "XKeen: ключ обхода CDN из подписки поставлен" + note, nil
}

func jsonStr(s string) []byte { b, _ := json.Marshal(s); return b }

// writeKeep — записать файл атомарно, не меняя прав файла и каталога (конфиги xray принадлежат XKeen).
func writeKeep(path string, b []byte) error {
	mode := os.FileMode(0600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp := path + ".rn-tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if f, err := os.Open(tmp); err == nil {
		f.Sync()
		f.Close()
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

var xkLaterOn atomic.Bool

// xkRestartLater — перезапуск не совпал по времени со сторожем: повторить несколько раз (один повтор за раз).
func xkRestartLater() {
	if !xkLaterOn.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer xkLaterOn.Store(false)
		for i := 0; i < 5; i++ {
			time.Sleep(time.Minute)
			if !xkRunning() {
				log.Printf("xkeen: not running — will use the subscription key on start")
				return
			}
			if err := xkRestart(); err == nil {
				log.Printf("xkeen: restarted with the subscription key")
				return
			}
		}
		log.Printf("xkeen: restart with the subscription key did not happen — restart XKeen manually")
	}()
}

// renameOutboundTag — все значения old в конфиге (outboundTag, fallbackTag, selector, subjectSelector …) → nw.
// Префиксный selector, под который подходил прежний тег, — отказ: новый тег под него не подойдёт.
func renameOutboundTag(b []byte, old, nw string) ([]byte, bool, error) {
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, false, errors.New("не разобран: " + err.Error())
	}
	var bad error
	hit := false
	var walk func(v any, key string) any
	walk = func(v any, key string) any {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				t[k] = walk(x, k)
			}
		case []any:
			for i, x := range t {
				t[i] = walk(x, key)
			}
		case string:
			if t == old {
				hit = true
				return nw
			}
			if (key == "selector" || key == "subjectSelector") && t != "" && strings.HasPrefix(old, t) && !strings.HasPrefix(nw, t) {
				bad = fmt.Errorf("селектор «%s» выбирал «%s», а под новый тег не подходит", t, old)
			}
		}
		return v
	}
	doc = walk(doc, "")
	if bad != nil {
		return nil, false, bad
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, false, err
	}
	return append(out, '\n'), hit, nil
}

// xrayTemplate — файл конфига xray — заготовка: не JSON из-за комментариев «//», а без них — объект,
// в котором нет записей key (или пустой файл / пустой список).
func xrayTemplate(b []byte, key string) bool {
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		var lines []string
		for _, l := range strings.Split(string(b), "\n") {
			if i := strings.Index(l, "//"); i >= 0 {
				l = l[:i]
			}
			lines = append(lines, l)
		}
		st := strings.TrimSpace(strings.Join(lines, "\n"))
		if st == "" {
			return true
		}
		if strings.HasPrefix(st, "{") && !strings.HasSuffix(st, "}") {
			st += "}" // «{ // комментарий }» — закрывающая скобка ушла вместе с комментарием
		}
		doc = nil
		if json.Unmarshal([]byte(st), &doc) != nil {
			return false
		}
	}
	switch v := doc[key].(type) {
	case nil:
		return true
	case []any:
		return len(v) == 0
	case map[string]any: // "routing": {"rules": []}
		r, _ := v["rules"].([]any)
		return len(r) == 0
	}
	return false
}

// xkStarterConfigs — рабочие конфиги вместо заготовок свежего XKeen: исходящие (ключ подписки,
// direct, block), маршрутизация (весь трафик XKeen — в ключ) и локальный SOCKS-вход для проверок
// панели. Файлы, в которых уже есть свои настройки, не трогаются (кроме 04 — он заготовка).
func xkStarterConfigs(nob map[string]any, tag string) (map[string][2][]byte, error) {
	out := map[string][2][]byte{}
	put := func(name string, cur []byte, v any) error {
		nb, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		out[filepath.Join(xrayConfs, name)] = [2][]byte{cur, append(nb, '\n')}
		return nil
	}
	p4 := xkwOutb()
	cur4, _ := os.ReadFile(p4)
	if err := put(filepath.Base(p4), cur4, map[string]any{"outbounds": []any{nob,
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "block", "protocol": "blackhole"}}}); err != nil {
		return nil, err
	}
	p5 := filepath.Join(xrayConfs, "05_routing.json")
	cur5, err := os.ReadFile(p5)
	if err != nil || xrayTemplate(cur5, "routing") {
		if err := put("05_routing.json", cur5, map[string]any{"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": tag}}}}); err != nil {
			return nil, err
		}
	}
	p3 := filepath.Join(xrayConfs, "03_inbounds.json")
	if cur3, err := os.ReadFile(p3); err == nil {
		var doc map[string]any
		if json.Unmarshal(cur3, &doc) == nil {
			ins, _ := doc["inbounds"].([]any)
			has := false
			for _, x := range ins {
				if m, ok := x.(map[string]any); ok && (m["tag"] == "socks" || m["protocol"] == "socks") {
					has = true
				}
			}
			if !has {
				doc["inbounds"] = append(ins, map[string]any{"tag": "socks", "listen": "127.0.0.1", "port": 1087,
					"protocol": "socks", "settings": map[string]any{"udp": true}})
				if err := put("03_inbounds.json", cur3, doc); err != nil {
					return nil, err
				}
			}
		} else {
			log.Printf("xkeen: 03_inbounds.json не разобран — локальный SOCKS-вход не добавлен")
		}
	}
	return out, nil
}
