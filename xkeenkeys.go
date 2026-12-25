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
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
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

var xkRestart = func() error {
	if pidOf("xray") == "" {
		return nil // XKeen не запущен — возьмёт ключ при запуске
	}
	return startXKeenJob("restart", "")
}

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
func xkApplyKeys(replace bool) (string, error) {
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
	vlessFlat(nob) // Xray 26.12+ не принимает settings.vnext; плоский понимают и прежние ядра
	tag, _ := nob["tag"].(string)
	if tag == "" {
		return "", errors.New("в ключе XKeen с сайта нет тега")
	}
	if _, err := os.Stat(xkeenBin); err != nil {
		return "", errors.New("XKeen не установлен")
	}
	p := xkwOutb()
	cur, err := os.ReadFile(p)
	if err != nil {
		return "", errors.New("нет 04_outbounds.json — переустановите XKeen")
	}
	var doc map[string]any
	if err := json.Unmarshal(cur, &doc); err != nil {
		return "", errors.New("04_outbounds.json повреждён: " + err.Error())
	}
	obs, _ := doc["outbounds"].([]any)
	// место ключа: исходящий с тем же тегом, иначе первый VLESS (активный) — прежний ключ убирается,
	// ссылки маршрутизации (05_routing.json) на его тег переводятся на тег ключа из подписки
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
	if oldTag != tag && !replace {
		return "", errXKForeign{Old: firstNonEmpty(oldTag, "без имени")}
	}
	if old, ok := obAddress(om); ok && net.ParseIP(old) != nil {
		if na, _ := obAddress(nob); net.ParseIP(na) == nil {
			obSetAddress(nob, old) // край CDN, выбранный сторожем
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
	rp := filepath.Join(xrayConfs, "05_routing.json")
	rcur, rerr := os.ReadFile(rp)
	var rnew []byte
	if oldTag != "" && oldTag != tag {
		if rerr != nil {
			return "", errors.New("нет 05_routing.json — переустановите XKeen")
		}
		rnew, err = renameOutboundTag(rcur, oldTag, tag)
		if err != nil {
			return "", err
		}
	}
	os.WriteFile(p+".prev", cur, 0600)
	if err := writeSecret(p, nb); err != nil {
		return "", err
	}
	if rnew != nil {
		os.WriteFile(rp+".prev", rcur, 0600)
		if err := writeSecret(rp, rnew); err != nil {
			os.WriteFile(p, cur, 0600)
			return "", err
		}
	}
	if err := xkwXrayTest(); err != nil {
		os.WriteFile(p, cur, 0600) // xray такой конфиг не принял — вернуть прежний
		if rnew != nil {
			os.WriteFile(rp, rcur, 0600)
		}
		return "", errors.New("xray не принял ключ из подписки — оставлен прежний")
	}
	note := ""
	if oldTag != "" && oldTag != tag {
		note = " вместо «" + oldTag + "» (маршрутизация переведена на «" + tag + "»)"
		log.Printf("xkeen: outbound %q replaced by subscription key %q", oldTag, tag)
	}
	log.Printf("xkeen: CDN bypass key from subscription applied (%s)", tag)
	if err := xkRestart(); err != nil {
		go xkRestartLater()
		return "XKeen: ключ обхода CDN из подписки записан" + note + ". Перезапуск XKeen — через пару минут (" + strings.TrimRight(err.Error(), ".") + ")", nil
	}
	return "XKeen: ключ обхода CDN из подписки поставлен" + note, nil
}

// xkRestartLater — перезапуск не совпал по времени со сторожем: повторить несколько раз.
func xkRestartLater() {
	for i := 0; i < 5; i++ {
		time.Sleep(time.Minute)
		if err := xkRestart(); err == nil {
			log.Printf("xkeen: restarted with the subscription key")
			return
		}
	}
	log.Printf("xkeen: restart with the subscription key did not happen — restart XKeen manually")
}

// renameOutboundTag — ссылки маршрутизации на исходящий old → nw (outboundTag правил, selector балансировщиков).
func renameOutboundTag(b []byte, old, nw string) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, errors.New("05_routing.json повреждён: " + err.Error())
	}
	r, _ := doc["routing"].(map[string]any)
	if r == nil {
		r = doc
	}
	rules, _ := r["rules"].([]any)
	for _, x := range rules {
		if m, ok := x.(map[string]any); ok && m["outboundTag"] == old {
			m["outboundTag"] = nw
		}
	}
	bals, _ := r["balancers"].([]any)
	for _, x := range bals {
		m, _ := x.(map[string]any)
		sel, _ := m["selector"].([]any)
		for i, s := range sel {
			if s == old {
				sel[i] = nw
			}
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
