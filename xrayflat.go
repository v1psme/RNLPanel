// Xray 26.12 убрал у исходящих VLESS блок settings.vnext: адрес, порт и пользователь — прямо в settings
// («The feature VLESS outbound "settings.vnext" has been removed and migrated to flat "settings"»).
// Плоский формат понимают и прежние ядра (проверено на 26.11.9), поэтому конфиг переводится перед
// обновлением ядра — копия прежнего 04_outbounds.json остаётся рядом.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// vlessFlatStrict — то же, но отказ, если серверов (vnext) или пользователей больше одного: плоский формат
// хранит одного, остальные пропали бы молча.
func vlessFlatStrict(o map[string]any) (bool, error) {
	s, _ := o["settings"].(map[string]any)
	vn, _ := s["vnext"].([]any)
	if len(vn) > 1 {
		return false, fmt.Errorf("у исходящего «%v» серверов vnext: %d — в плоский формат переводится только один", o["tag"], len(vn))
	}
	if len(vn) == 1 {
		v, _ := vn[0].(map[string]any)
		if us, _ := v["users"].([]any); len(us) > 1 {
			return false, fmt.Errorf("у исходящего «%v» пользователей: %d — в плоский формат переводится только один", o["tag"], len(us))
		}
	}
	return vlessFlat(o), nil
}

// vlessFlat — перевести один outbound в плоский формат; true — что-то поменялось.
func vlessFlat(o map[string]any) bool {
	if o["protocol"] != "vless" {
		return false
	}
	s, _ := o["settings"].(map[string]any)
	vn, _ := s["vnext"].([]any)
	if len(vn) == 0 {
		return false
	}
	v, _ := vn[0].(map[string]any)
	if v == nil {
		return false
	}
	flat := map[string]any{}
	for k, x := range s {
		if k != "vnext" {
			flat[k] = x
		}
	}
	for _, k := range []string{"address", "port"} {
		if x, ok := v[k]; ok {
			flat[k] = x
		}
	}
	if us, _ := v["users"].([]any); len(us) > 0 {
		if u, ok := us[0].(map[string]any); ok {
			for k, x := range u {
				flat[k] = x
			}
		}
	}
	o["settings"] = flat
	return true
}

// flattenOutbounds — текст 04_outbounds.json в плоском формате; changed=false — переводить нечего.
func flattenOutbounds(b []byte) ([]byte, bool, error) {
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, false, fmt.Errorf("04_outbounds.json: %v", err)
	}
	obs, _ := doc["outbounds"].([]any)
	changed := false
	for _, x := range obs {
		o, ok := x.(map[string]any)
		if !ok {
			continue
		}
		c, err := vlessFlatStrict(o)
		if err != nil {
			return nil, false, err
		}
		changed = changed || c
	}
	if !changed {
		return b, false, nil
	}
	nb, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, false, err
	}
	return append(nb, '\n'), true, nil
}

func hasVnext(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "04_outbounds.json"))
	return err == nil && bytes.Contains(b, []byte(`"vnext"`))
}

// copyConfDir — копия каталога конфигов xray (только файлы верхнего уровня).
func copyConfDir(src, dst string) error {
	os.RemoveAll(dst)
	if err := os.MkdirAll(dst, 0700); err != nil {
		return err
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0600); err != nil {
			return err
		}
	}
	return nil
}

// flattenForCore — перевести 04_outbounds.json в плоский формат: сначала на копии каталога, которую должны
// принять и новое ядро, и работающее сейчас; потом — в рабочем каталоге (прежний файл — *.vnext-bak).
func flattenForCore(newBin string) error {
	xrayCfgMu.Lock()
	defer xrayCfgMu.Unlock()
	tmp := "/opt/tmp/rn-xray-flat"
	defer os.RemoveAll(tmp)
	if err := copyConfDir(xrayConfs, tmp); err != nil {
		return err
	}
	p := filepath.Join(xrayConfs, "04_outbounds.json")
	cur, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	nb, changed, err := flattenOutbounds(cur)
	if err != nil || !changed {
		return fmt.Errorf("нечего переводить (%v)", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "04_outbounds.json"), nb, 0600); err != nil {
		return err
	}
	jobLog("Xray 26.12+ не принимает settings.vnext — проверяю конфиг в плоском формате")
	if err := testXrayConfigDir(newBin, tmp); err != nil {
		return fmt.Errorf("новое ядро не принимает и плоский формат: %v", err)
	}
	if err := testXrayConfigDir(xrayBin, tmp); err != nil {
		return fmt.Errorf("работающее ядро не принимает плоский формат: %v", err)
	}
	if err := os.WriteFile(p+".vnext-bak", cur, 0600); err != nil {
		return err
	}
	if err := writeKeep(p, nb); err != nil {
		return err
	}
	jobLog("04_outbounds.json переведён в плоский формат VLESS (прежний — 04_outbounds.json.vnext-bak)")
	return nil
}
