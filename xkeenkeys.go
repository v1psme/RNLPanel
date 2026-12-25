// Ключ «Обход CDN» из подписки RedNetLine для XKeen (блок "xkeen" конфига сайта, только тарифы LTE).
//
// Сайт отдаёт готовый vless-outbound (тег «VLESS #1 CDN»). Панель ставит его в 04_outbounds.json вместо
// исходящего с тем же тегом (нет такого — не ставит: сменился бы исходящий по умолчанию), проверяет
// конфиг xray и перезапускает XKeen. Ключ приводится к плоскому формату VLESS (Xray 26.12+).
// Адрес края CDN, выбранный сторожем XKeen (IP вместо имени cdn.…), сохраняется.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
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

// xkApplyKeys — поставить ключ из подписки в XKeen. "" без ошибки — нечего ставить.
func xkApplyKeys() (string, error) {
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
	at := -1
	for i, o := range obs {
		if m, ok := o.(map[string]any); ok && m["tag"] == tag {
			at = i
			if old, ok := obAddress(m); ok && net.ParseIP(old) != nil {
				if na, _ := obAddress(nob); net.ParseIP(na) == nil {
					obSetAddress(nob, old) // край CDN, выбранный сторожем
				}
			}
		}
	}
	if at < 0 {
		// своего места для ключа в конфиге нет: вставка первым сменила бы исходящий по умолчанию
		first := ""
		if len(obs) > 0 {
			if m, ok := obs[0].(map[string]any); ok {
				first, _ = m["tag"].(string)
			}
		}
		return "", errors.New("в 04_outbounds.json нет исходящего «" + tag + "» (сейчас первым «" + first + "») — ключ обхода CDN не поставлен, нужна правка маршрутизации XKeen")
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
	os.WriteFile(p+".prev", cur, 0600)
	if err := writeSecret(p, nb); err != nil {
		return "", err
	}
	if err := xkwXrayTest(); err != nil {
		os.WriteFile(p, cur, 0600) // xray такой конфиг не принял — вернуть прежний
		return "", errors.New("xray не принял ключ из подписки — оставлен прежний")
	}
	log.Printf("xkeen: CDN bypass key from subscription applied (%s)", tag)
	if err := xkRestart(); err != nil {
		return "XKeen: ключ обхода CDN записан, перезапуск не удался — " + err.Error(), nil
	}
	return "XKeen: ключ обхода CDN из подписки поставлен", nil
}
