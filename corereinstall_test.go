package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoreReinstall(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "rn-singbox")
	oBin, oInst, oRun, oSvc, oBak, oTmp := coreBinOf, coreInstallFn, coreRunning, coreSvc, coreBakDir, tmpFreeMB
	defer func() {
		coreBinOf, coreInstallFn, coreRunning, coreSvc, coreBakDir, tmpFreeMB = oBin, oInst, oRun, oSvc, oBak, oTmp
	}()
	coreBinOf = func(string) (string, string) { return bin, "SingBox" }
	coreBakDir = dir
	tmpFreeMB = func() int64 { return 500 }
	running := true
	var calls []string
	coreRunning = func(string) bool { return running }
	coreSvc = func(_, a string) error {
		calls = append(calls, a)
		running = a != "stop"
		return nil
	}
	reset := func() {
		os.WriteFile(bin, []byte("OLD"), 0755)
		running, calls = true, nil
	}

	// успех: старая версия убрана до установки, новая на месте, ядро снова запущено, копия удалена
	reset()
	coreInstallFn = map[string]func(string) (string, error){"singbox": func(string) (string, error) {
		if _, err := os.Stat(bin); err == nil {
			t.Fatal("старая версия должна быть убрана с /opt до установки новой")
		}
		return "ok.", os.WriteFile(bin, []byte("NEW"), 0755)
	}}
	msg, err := coreReinstall("singbox", "52")
	if err != nil || !strings.Contains(msg, "политиках") {
		t.Fatalf("success: %q %v", msg, err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "NEW" || !running {
		t.Fatalf("после обновления: %q running=%v", b, running)
	}
	if _, err := os.Stat(filepath.Join(dir, "rn-singbox.bak")); err == nil {
		t.Fatal("копия в /tmp не удалена")
	}

	// неудача установки: прежняя версия возвращена и запущена
	reset()
	coreInstallFn["singbox"] = func(string) (string, error) { return "", errors.New("сеть") }
	if _, err := coreReinstall("singbox", "52"); err == nil || !strings.Contains(err.Error(), "Прежняя версия возвращена и запущена") {
		t.Fatalf("rollback: %v", err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "OLD" || !running {
		t.Fatalf("после отката: %q running=%v", b, running)
	}
	if fi, _ := os.Stat(bin); fi.Mode().Perm() != 0755 {
		t.Fatalf("права: %v", fi.Mode())
	}

	// новая версия не запускается — откат
	reset()
	coreInstallFn["singbox"] = func(string) (string, error) { return "ok.", os.WriteFile(bin, []byte("NEW"), 0755) }
	coreSvc = func(_, a string) error {
		calls = append(calls, a)
		b, _ := os.ReadFile(bin)
		running = a != "stop" && string(b) == "OLD"
		return nil
	}
	if _, err := coreReinstall("singbox", "52"); err == nil || !strings.Contains(err.Error(), "не запустилась") {
		t.Fatalf("start fail: %v", err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "OLD" || !running {
		t.Fatalf("после отката (старт): %q running=%v", b, running)
	}

	// в /tmp нет места — ничего не трогаем
	reset()
	tmpFreeMB = func() int64 { return 1 }
	if _, err := coreReinstall("singbox", "52"); err == nil || len(calls) != 0 {
		t.Fatalf("no tmp: %v %v", err, calls)
	}
	if b, _ := os.ReadFile(bin); string(b) != "OLD" {
		t.Fatal("бинарник тронут без места в /tmp")
	}
}

func TestCoreRoomInPlace(t *testing.T) {
	var nr errCoreNoRoom
	if !errors.As(error(errCoreNoRoom{title: "SingBox", free: 43, need: 68}), &nr) || nr.need != 68 {
		t.Fatal("errCoreNoRoom")
	}
}
