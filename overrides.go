// Локальные правки client_config.toml, которые переживают применение ссылки (с сайта или вручную).
//
// Ссылка masterdns:// несёт весь конфиг целиком, и без этого файла её применение стирало бы правки,
// нужные конкретному каналу. Пример — LTE, где пачечная проверка резолверов (micro-burst) отбраковывает
// все резолверы, хотя обычный обмен работает. Правки хранятся в local_overrides.toml рядом с конфигом
// и вливаются в него при каждой записи (fixLocal). Правки, сделанные в конфиге руками (по SSH),
// панель подхватывает в этот файл перед перезаписью, если значение отличается от умолчания клиента.
package main

import (
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var ovPath = dir + "/local_overrides.toml"

// ключи, которые можно переопределять локально, и умолчания клиента MasterDnsVPN
var ovDefaults = map[string]string{
	"MICRO_BURST_TEST_ENABLED":   "true",
	"RECHECK_BURST_TEST_ENABLED": "true",
	"MAX_BURST_LOSS_RATIO":       "0.20",
}

var ovMu sync.Mutex

func validOverride(k, v string) bool {
	switch k {
	case "MICRO_BURST_TEST_ENABLED", "RECHECK_BURST_TEST_ENABLED":
		return v == "true" || v == "false"
	case "MAX_BURST_LOSS_RATIO":
		f, err := strconv.ParseFloat(v, 64)
		return err == nil && f >= 0 && f <= 1
	}
	return false
}

func isDefault(k, v string) bool {
	if k == "MAX_BURST_LOSS_RATIO" {
		a, err1 := strconv.ParseFloat(v, 64)
		b, _ := strconv.ParseFloat(ovDefaults[k], 64)
		return err1 == nil && a == b
	}
	return v == ovDefaults[k]
}

func loadOverrides() map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(ovPath)
	if err != nil {
		return m
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok || strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`)
		if validOverride(k, v) {
			m[k] = v
		}
	}
	return m
}

func saveOverrides(m map[string]string) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Локальные правки client_config.toml: панель вливает их при каждом применении ссылки.\n")
	for _, k := range keys {
		b.WriteString(k + " = " + m[k] + "\n")
	}
	if len(m) == 0 {
		err := os.Remove(ovPath)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	tmp := ovPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, ovPath)
}

// applyOverrides — вливает локальные правки в текст конфига.
func applyOverrides(txt string) string {
	ovMu.Lock()
	m := loadOverrides()
	ovMu.Unlock()
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		txt = cfgSet(txt, k, m[k])
	}
	return txt
}

// adoptOverrides — подхватить правки, сделанные в конфиге руками: ключ ещё не в файле правок,
// а в конфиге стоит не умолчание клиента. Вызывается перед каждой перезаписью конфига и при старте.
func adoptOverrides(cur string) {
	ovMu.Lock()
	defer ovMu.Unlock()
	m := loadOverrides()
	changed := false
	for k := range ovDefaults {
		if _, ok := m[k]; ok {
			continue
		}
		if v := strings.Trim(cfgGet(cur, k), `"`); v != "" && validOverride(k, v) && !isDefault(k, v) {
			m[k] = v
			changed = true
		}
	}
	if changed {
		saveOverrides(m)
	}
}

func adoptOverridesFromDisk() {
	if b, err := os.ReadFile(cfgPath); err == nil {
		adoptOverrides(string(b))
	}
}

// burstTestEnabled — пачечная проверка резолверов включена в действующем конфиге.
func burstTestEnabled(cfg string) bool {
	return strings.Trim(cfgGet(cfg, "MICRO_BURST_TEST_ENABLED"), `"`) != "false"
}

// setBurstTest — переключатель «Проверка резолверов пачкой». Вызывать под mu.
func setBurstTest(on bool) (bool, string, error) {
	cur, err := os.ReadFile(cfgPath)
	if err != nil {
		return false, "", errors.New("сначала настройте MasterDNS (ссылка из личного кабинета или привязка к подписке)")
	}
	ovMu.Lock()
	m := loadOverrides()
	v := strconv.FormatBool(on)
	m["MICRO_BURST_TEST_ENABLED"], m["RECHECK_BURST_TEST_ENABLED"] = v, v
	err = saveOverrides(m)
	ovMu.Unlock()
	if err != nil {
		return false, "", err
	}
	if err := writeCfg(fixLocal(string(cur))); err != nil {
		return false, "", err
	}
	what := map[bool]string{true: "Проверка резолверов пачкой включена.", false: "Проверка резолверов пачкой выключена."}[on]
	if pidOf("masterdns-clien") == "" {
		return true, what, nil
	}
	ok, msg := restartAndWait()
	return ok, what + " " + msg, nil
}

// overridesStatus — для панели: действующие локальные правки (секретов в них нет).
func overridesStatus() map[string]string {
	ovMu.Lock()
	defer ovMu.Unlock()
	return loadOverrides()
}

// burstHint — подсказка для «No valid connections found after MTU testing!» сразу после «Accepted»:
// сервер отвечает, а резолверы отбракованы — частый случай на LTE, где не проходит пачечная проверка.
func burstHint(lines []string) string {
	nv := -1
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.Contains(lines[i], "No valid connections found") {
			nv = i
			break
		}
	}
	if nv < 0 {
		return ""
	}
	accepted := false
	for _, l := range lines[:nv] {
		if strings.Contains(l, "Accepted") {
			accepted = true
		}
	}
	if !accepted {
		return ""
	}
	if cfg, err := os.ReadFile(cfgPath); err != nil || !burstTestEnabled(string(cfg)) {
		return ""
	}
	return " Сервер отвечает, но резолверы отбракованы — на LTE так бывает из-за пачечной проверки: выключите «Проверка резолверов пачкой» в разделе «DNS-резолверы»."
}
