package main

import (
	"os"
	"strings"
	"testing"
)

func setupOverrides(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	ovPath, cfgPath = d+"/local_overrides.toml", d+"/client_config.toml"
}

const linkCfg = "DOMAINS = [\"a.example\"]\nENCRYPTION_KEY = \"k\"\nMICRO_BURST_TEST_ENABLED = true\nMAX_BURST_LOSS_RATIO = 0.20\n"

func TestOverridesSurviveLinkApply(t *testing.T) {
	setupOverrides(t)
	// 49.1: правка сделана руками по SSH, файла правок ещё нет
	hand := strings.Replace(linkCfg, "MICRO_BURST_TEST_ENABLED = true", "MICRO_BURST_TEST_ENABLED = false", 1)
	hand = strings.Replace(hand, "0.20", "0.5", 1)
	os.WriteFile(cfgPath, []byte(hand), 0600)

	// применение ссылки (с сайта или вручную) идёт через writeCfg(fixLocal(...))
	if err := writeCfg(fixLocal(linkCfg)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(cfgPath)
	got := string(b)
	if cfgGet(got, "MICRO_BURST_TEST_ENABLED") != "false" || cfgGet(got, "MAX_BURST_LOSS_RATIO") != "0.5" {
		t.Fatalf("hand edits lost:\n%s", got)
	}
	if cfgGet(got, "LISTEN_PORT") != socksPrt {
		t.Errorf("fixLocal not applied")
	}
	m := loadOverrides()
	if m["MICRO_BURST_TEST_ENABLED"] != "false" || m["MAX_BURST_LOSS_RATIO"] != "0.5" {
		t.Errorf("overrides %v", m)
	}
	// умолчания не подхватываются
	if _, ok := m["RECHECK_BURST_TEST_ENABLED"]; ok {
		t.Errorf("default adopted: %v", m)
	}
	// сравнение с сайтом: после подхвата конфиг совпадает со ссылкой — лишнего перезапуска нет
	if fixLocal(got) != fixLocal(linkCfg) {
		t.Errorf("config differs from link after overrides")
	}
	st, _ := os.Stat(ovPath)
	if st.Mode().Perm() != 0600 {
		t.Errorf("overrides mode %v", st.Mode())
	}
}

func TestBurstToggleAndHint(t *testing.T) {
	setupOverrides(t)
	os.WriteFile(cfgPath, []byte(fixLocal(linkCfg)), 0600)
	if _, _, err := setBurstTest(false); err != nil { // клиент не запущен — без перезапуска
		t.Fatal(err)
	}
	b, _ := os.ReadFile(cfgPath)
	if burstTestEnabled(string(b)) || cfgGet(string(b), "RECHECK_BURST_TEST_ENABLED") != "false" {
		t.Fatalf("toggle off not written:\n%s", b)
	}
	writeCfg(fixLocal(linkCfg)) // новая ссылка — выключено остаётся
	b, _ = os.ReadFile(cfgPath)
	if burstTestEnabled(string(b)) {
		t.Fatal("toggle lost on link apply")
	}
	log := []string{"[INFO] Accepted", "[ERROR] No valid connections found after MTU testing!"}
	if burstHint(log) != "" {
		t.Error("hint shown while burst test is off")
	}
	setBurstTest(true)
	if burstHint(log) == "" {
		t.Error("no hint with burst test on")
	}
	if burstHint(log[1:]) != "" {
		t.Error("hint without Accepted")
	}
	writeCfg(fixLocal(strings.Replace(linkCfg, "= true", "= false", 1))) // явное «включено» тоже держится
	b, _ = os.ReadFile(cfgPath)
	if !burstTestEnabled(string(b)) {
		t.Error("explicit on lost")
	}
}

func TestOverridesIgnoreJunk(t *testing.T) {
	setupOverrides(t)
	os.WriteFile(ovPath, []byte("ENCRYPTION_KEY = x\nMAX_BURST_LOSS_RATIO = 7\nMICRO_BURST_TEST_ENABLED = maybe\n# c\n"), 0600)
	if m := loadOverrides(); len(m) != 0 {
		t.Errorf("junk accepted: %v", m)
	}
}
