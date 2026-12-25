package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSubGate(t *testing.T) {
	oldDir, oldLocked, oldOps, oldSvc := rnDir, subLocked, sgOps, sgSvc
	defer func() { rnDir, subLocked, sgOps, sgSvc = oldDir, oldLocked, oldOps, oldSvc }()
	rnDir = t.TempDir()
	sgSvc = filepath.Join(rnDir, "S99md")
	os.WriteFile(sgSvc, []byte("#!/bin/sh\n"), 0755)
	locked := true
	subLocked = func() bool { return locked }
	run := map[string]bool{"masterdns": true, "freeturn": true, "qwdtt": false, "xkeen": true}
	var log []string
	failStart := ""
	mk := func(n string, on bool) func() error {
		return func() error {
			if on && failStart == n {
				return errors.New("busy")
			}
			run[n] = on
			log = append(log, map[bool]string{true: "start ", false: "stop "}[on]+n)
			return nil
		}
	}
	is := func(n string) func() bool { return func() bool { return run[n] } }
	sgOps.mdRunning, sgOps.ftOn, sgOps.qwOn, sgOps.xkRunning = is("masterdns"), is("freeturn"), is("qwdtt"), is("xkeen")
	sgOps.mdStop, sgOps.ftStop, sgOps.qwStop, sgOps.xkStop = mk("masterdns", false), mk("freeturn", false), mk("qwdtt", false), mk("xkeen", false)
	sgOps.mdStart, sgOps.ftStart, sgOps.qwStart, sgOps.xkStart = mk("masterdns", true), mk("freeturn", true), mk("qwdtt", true), mk("xkeen", true)

	sgStep()
	if !slices.Equal(log, []string{"stop masterdns", "stop freeturn", "stop xkeen"}) {
		t.Fatal(log)
	}
	if fi, _ := os.Stat(sgSvc); fi.Mode().Perm()&0100 != 0 {
		t.Fatal("MasterDNS autostart left on")
	}
	// API: запуск запрещён, остановка — можно
	if !sgBlocked("/api/freeturn-run", "start") || sgBlocked("/api/freeturn-run", "stop") || !sgBlocked("/api/xkeen", "install") || !sgBlocked("/api/amnezia", "on") {
		t.Fatal("api gate")
	}
	// повтор ничего не делает
	log = nil
	sgStep()
	if len(log) != 0 {
		t.Fatal(log)
	}
	// привязали: запускается только остановленное панелью (qwdtt был выключен пользователем)
	locked, failStart = false, "xkeen"
	sgStep()
	if !slices.Equal(log, []string{"start masterdns", "start freeturn"}) || run["qwdtt"] {
		t.Fatal(log)
	}
	if fi, _ := os.Stat(sgSvc); fi.Mode().Perm()&0100 == 0 {
		t.Fatal("MasterDNS autostart not restored")
	}
	if sgBlocked("/api/freeturn-run", "start") {
		t.Fatal("still blocked")
	}
	// не запустившийся XKeen повторяется на следующем проходе
	log, failStart = nil, ""
	sgStep()
	if !slices.Equal(log, []string{"start xkeen"}) {
		t.Fatal(log)
	}
	if _, err := os.Stat(sgPath()); err == nil {
		t.Fatal("state not cleared")
	}
}
