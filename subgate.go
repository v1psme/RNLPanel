// Без привязки к подписке RedNetLine каналы не работают: всё, что на вкладке «Каналы», выдаётся
// подпиской (MasterDNS, FreeTurn, qwdtt, Amnezia VPN, XKeen — обход CDN).
//
// Пока роутер не привязан, панель останавливает работающие каналы и не даёт их запустить. Что она
// остановила сама, помнит в rnDir/subgate.json и после привязки запускает снова — то, что пользователь
// выключил сам, остаётся выключенным. Amnezia VPN гасит и поднимает amStep.
package main

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"slices"
	"sync"
	"time"
)

var sgSvc = svcPath // init-скрипт MasterDNS (в тестах — свой файл)

var errNeedSub = errors.New("сначала привяжите роутер к подписке RedNetLine: «Настройки» → «Подписка». Без подписки каналы не работают")

type subGateState struct {
	Stopped  []string `json:"stopped,omitempty"`  // что остановила панель: masterdns, freeturn, qwdtt, xkeen
	MDNSAuto bool     `json:"mdnsAuto,omitempty"` // у MasterDNS был включён автозапуск
	QWNode   string   `json:"qwNode,omitempty"`
}

var (
	sgMu   sync.Mutex
	sgPath = func() string { return rnDir + "/subgate.json" }
)

func sgLoad() subGateState {
	var s subGateState
	if b, err := os.ReadFile(sgPath()); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func sgSave(s subGateState) {
	if len(s.Stopped) == 0 {
		os.Remove(sgPath())
		return
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	writeSecret(sgPath(), b)
}

// subLocked — каналы заблокированы: роутер не привязан к подписке.
var subLocked = func() bool { return !isPaired() }

// Действия, которые без подписки запрещены (запуск и установка; остановка и удаление — можно).
var sgStartActions = map[string][]string{
	"/api/action":       {"start", "restart", "enable"},
	"/api/freeturn-run": {"start"},
	"/api/qwdtt-run":    {"start", "restart"},
	"/api/amnezia":      {"on", "apply", "adopt", "createPolicy"},
	"/api/xkeen":        {"start", "restart", "install"},
}

func sgBlocked(path, action string) bool {
	return slices.Contains(sgStartActions[path], action) && subLocked()
}

// Для проверок: что делает шаг со службами (подменяется в тестах).
var sgOps = struct {
	mdRunning, ftOn, qwOn, xkRunning   func() bool
	mdStop, ftStop, qwStop, xkStop     func() error
	mdStart, ftStart, qwStart, xkStart func() error
}{
	mdRunning: func() bool { return pidOf("masterdns-clien") != "" },
	ftOn:      func() bool { ftMu.Lock(); defer ftMu.Unlock(); ftLoad(); return ft.Enabled },
	qwOn:      func() bool { qwMu.Lock(); defer qwMu.Unlock(); qwLoad(); return qw.Enabled },
	xkRunning: func() bool { _, err := os.Stat(xkeenBin); return err == nil && pidOf("xray") != "" },
	mdStop: func() error {
		mu.Lock()
		defer mu.Unlock()
		svc("stop")
		if p := findProxy(); p.Name != "" && p.Up {
			ndm("interface " + p.Name + " down")
		}
		return nil
	},
	ftStop: func() error { _, err := ftStop(); return err },
	qwStop: func() error { _, err := qwStop(); return err },
	xkStop: func() error { return startXKeenJob("stop", "") },
	mdStart: func() error {
		mu.Lock()
		defer mu.Unlock()
		if p := findProxy(); p.Name != "" && !p.Up {
			ndm("interface " + p.Name + " up")
		}
		if ok, msg := restartAndWait(); !ok {
			return errors.New(msg)
		}
		return nil
	},
	ftStart: func() error { _, err := ftStart(""); return err },
	qwStart: nil, // задаётся в sgStep: нужна сохранённая нода
	xkStart: func() error { return startXKeenJob("start", "") },
}

func svcAutostart() bool {
	fi, err := os.Stat(sgSvc)
	return err == nil && fi.Mode().Perm()&0100 != 0
}

// sgStep — один проход: без подписки остановить, с подпиской вернуть остановленное панелью.
func sgStep() {
	sgMu.Lock()
	defer sgMu.Unlock()
	s := sgLoad()
	if subLocked() {
		changed := false
		stop := func(name string, on func() bool, f func() error) {
			if !on() {
				return
			}
			if err := f(); err != nil {
				log.Printf("subscription gate: stop %s: %v", name, err)
				return
			}
			log.Printf("subscription gate: %s stopped — router is not paired to a subscription", name)
			if !slices.Contains(s.Stopped, name) {
				s.Stopped = append(s.Stopped, name)
			}
			changed = true
		}
		if sgOps.mdRunning() {
			if !slices.Contains(s.Stopped, "masterdns") {
				s.MDNSAuto = svcAutostart()
			}
			stop("masterdns", sgOps.mdRunning, sgOps.mdStop)
		}
		if slices.Contains(s.Stopped, "masterdns") {
			os.Chmod(sgSvc, 0644) // не поднимать MasterDNS после перезагрузки роутера
		}
		if sgOps.qwOn() && !slices.Contains(s.Stopped, "qwdtt") {
			qwMu.Lock()
			s.QWNode = qw.Node
			qwMu.Unlock()
		}
		stop("freeturn", sgOps.ftOn, sgOps.ftStop)
		stop("qwdtt", sgOps.qwOn, sgOps.qwStop)
		stop("xkeen", sgOps.xkRunning, sgOps.xkStop)
		if changed {
			sgSave(s)
		}
		return
	}
	if len(s.Stopped) == 0 {
		return
	}
	qs := sgOps.qwStart
	if qs == nil {
		node := s.QWNode
		qs = func() error { _, err := qwStart(node, -1); return err }
	}
	starts := map[string]func() error{"masterdns": sgOps.mdStart, "freeturn": sgOps.ftStart, "qwdtt": qs, "xkeen": sgOps.xkStart}
	var left []string
	for _, name := range s.Stopped {
		if name == "masterdns" && s.MDNSAuto {
			os.Chmod(sgSvc, 0755)
		}
		if err := starts[name](); err != nil {
			log.Printf("subscription gate: start %s: %v", name, err)
			left = append(left, name) // повторю на следующем проходе
			continue
		}
		log.Printf("subscription gate: %s started again — router is paired", name)
	}
	s.Stopped = left
	sgSave(s)
}

func subGateLoop() {
	time.Sleep(40 * time.Second) // после старта каналов при загрузке
	for {
		sgStep()
		time.Sleep(30 * time.Second)
	}
}
