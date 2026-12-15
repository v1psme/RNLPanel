// Вотчдоги парка (скрипты xkeen-repo в /opt/sbin, запуск из cron): состояние и версия, только чтение.
//
// Версий внутри скриптов нет — сборка узнаётся по md5 файла. Скрипты не запускаются (даже с -v:
// xkeen-watchdog -v чинит по-настоящему). Журналы скриптов секретов не содержат.
package main

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	crontabPath = "/opt/var/spool/cron/crontabs/root"
	pwHeartbeat = "/tmp/proxy-watchdog"
	pwMarks     = "/opt/var/run/proxy-watchdog"
)

type wdSpec struct {
	Key, Title, Path, Log string
	Known                 map[string]string // первые 8 hex md5 → сборка
	OnlyIfExists          bool
}

var wdSpecs = []wdSpec{
	{Key: "xkeen-watchdog", Title: "xkeen-watchdog", Path: "/opt/sbin/xkeen-watchdog.sh", Log: "/opt/var/log/xkeen-watchdog.log",
		Known: map[string]string{"c1ca1b6c": "текущая"}},
	{Key: "proxy-watchdog", Title: "proxy-watchdog", Path: "/opt/sbin/proxy-watchdog.sh", Log: "/opt/var/log/proxy-watchdog.log",
		Known: map[string]string{"2628390d": "v2", "bee970bf": "v2 + rnkeenpanel"}},
	{Key: "freeturn-watchdog", Title: "freeturn-watchdog", Path: "/opt/sbin/freeturn-watchdog.sh", Log: "/opt/var/log/freeturn-watchdog.log",
		Known: map[string]string{"063e7e54": "v3"}, OnlyIfExists: true}, // AWGM в парке больше нет — только если остался
	{Key: "tunnel-probe", Title: "tunnel-probe", Path: "/opt/sbin/tunnel-probe.sh", Log: "/opt/var/log/tunnel-probe.log",
		Known: map[string]string{"2a109929": "текущая"}, OnlyIfExists: true},
}

type WatchdogStatus struct {
	Key     string   `json:"key"`
	Title   string   `json:"title"`
	Version string   `json:"version"`
	Cron    string   `json:"cron"`  // active | off | absent
	State   string   `json:"state"` // ok | warn | bad | off
	Note    string   `json:"note,omitempty"`
	Lines   []string `json:"lines,omitempty"` // последние строки журнала
	// управление (сторожа из релиза панели)
	Installed bool   `json:"installed"`
	Latest    string `json:"latest,omitempty"`    // версия в релизе
	Update    bool   `json:"update,omitempty"`    // в релизе другая версия
	Missing   string `json:"missing,omitempty"`   // чего нет на роутере для установки
	OffReason string `json:"offReason,omitempty"` // #off-<причина>
	About     string `json:"about,omitempty"`
	Managed   bool   `json:"managed,omitempty"` // есть в релизе — можно ставить/обновлять
	Removed   bool   `json:"removed,omitempty"` // пользователь удалил в панели
	Cadence   string `json:"cadence,omitempty"` // расписание из релиза
}

func fileMD5(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	s := md5.Sum(b)
	return hex.EncodeToString(s[:])[:8]
}

// cronState — строка скрипта в crontab: активна, закомментирована или её нет.
func cronState(tab, path string) string {
	st := "absent"
	for _, l := range strings.Split(tab, "\n") {
		if !strings.Contains(l, path) {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			st = "off"
			continue
		}
		return "active"
	}
	return st
}

var logTSRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})`)

func lineTime(l string) time.Time {
	m := logTSRe.FindStringSubmatch(l)
	if m == nil {
		return time.Time{}
	}
	t, _ := time.ParseInLocation("2006-01-02 15:04:05", m[1], time.Local)
	return t
}

func watchdogsStatus() resp {
	tabB, _ := os.ReadFile(crontabPath)
	tab := string(tabB)
	crond := pidOf("crond") != ""
	man, manErr := cachedWDManifest()
	choices := loadWDChoices()
	specs := slices.Clone(wdSpecs)
	inMan := map[string]wdScript{}
	if man != nil {
		for _, m := range man.Scripts {
			inMan[m.Key] = m
			if !slices.ContainsFunc(specs, func(w wdSpec) bool { return w.Key == m.Key }) {
				specs = append(specs, wdSpec{Key: m.Key, Title: m.Title, Path: m.Path, Log: m.Log})
			}
		}
	}
	var list []WatchdogStatus
	for _, w := range specs {
		sum := fileMD5(w.Path)
		m, managed := inMan[w.Key]
		if sum == "" && w.OnlyIfExists && !managed {
			continue
		}
		s := WatchdogStatus{Key: w.Key, Title: w.Title, Cron: cronState(tab, w.Path), Installed: sum != "",
			Managed: managed, Removed: slices.Contains(choices.Removed, w.Key), OffReason: cronOffReason(tab, w.Path)}
		if managed {
			s.Latest, s.About, s.Missing, s.Cadence = m.Version, m.About, wdMissing(m), m.Cron
			if m.Title != "" {
				s.Title = m.Title + " · " + w.Key
			}
		}
		if sum == "" {
			s.Version, s.State, s.Note = "не установлен", "off", ""
			if s.Cron == "active" {
				s.State, s.Note = "bad", "в cron есть, а скрипта нет"
			}
			list = append(list, s)
			continue
		}
		if v := scriptVersion(w.Path); v != "" {
			s.Version = "v" + v + " (" + sum + ")"
			s.Update = managed && v != m.Version
		} else if v, ok := w.Known[sum]; ok {
			s.Version = v + " (" + sum + ")"
			s.Update = managed
		} else {
			s.Version = "другая сборка (" + sum + ")"
			s.Update = managed
		}
		s.Lines = lastLines(w.Log, 3)
		switch {
		case s.Cron == "off":
			s.State, s.Note = "off", "отключён (строка в cron закомментирована"+map[bool]string{true: ": " + s.OffReason, false: ""}[s.OffReason != ""]+")"
		case s.Cron == "absent":
			s.State, s.Note = "off", "не запускается: нет строки в cron"
		case !crond:
			s.State, s.Note = "bad", "crond не работает — скрипт не запускается"
		default:
			s.State = "ok"
			switch w.Key {
			case "xkeen-watchdog":
				// молчит, когда всё хорошо; плохо — ERROR за последние 20 минут или xray не запущен
				if pidOf("xray") == "" {
					s.State, s.Note = "bad", "xray не запущен"
				}
				for _, l := range lastLines(w.Log, 20) {
					if strings.Contains(l, "ERROR") && time.Since(lineTime(l)) < 20*time.Minute {
						s.State, s.Note = "warn", "ошибка за последние 20 минут"
					}
				}
			case "proxy-watchdog":
				s.State, s.Note = proxyWatchdogHealth()
			}
		}
		list = append(list, s)
	}
	if _, err := os.Stat(xkeenInitd); err == nil {
		list = append([]WatchdogStatus{xkwStatus()}, list...) // встроенная проверка XKeen — первой
	}
	out := resp{"crond": crond, "list": list}
	if man != nil {
		out["release"] = man.tag
	} else if manErr != "" {
		out["releaseError"] = manErr
	}
	return out
}

// proxyWatchdogHealth — по файлам-пульсу /tmp/proxy-watchdog/*.fails|*.oks (переписываются каждую минуту),
// lock (старше 300 с — завис) и меткам «выключено сторожем».
func proxyWatchdogHealth() (string, string) {
	if st, err := os.Stat(pwHeartbeat + "/lock"); err == nil && time.Since(st.ModTime()) > 300*time.Second {
		return "bad", "завис (lock старше 5 минут)"
	}
	var newest time.Time
	files, _ := filepath.Glob(pwHeartbeat + "/*.fails")
	for _, f := range files {
		if st, err := os.Stat(f); err == nil && st.ModTime().After(newest) {
			newest = st.ModTime()
		}
	}
	state, note := "ok", ""
	if newest.IsZero() || time.Since(newest) > 3*time.Minute {
		state, note = "warn", "нет отметок проверки за 3 минуты"
	}
	marks, _ := filepath.Glob(pwMarks + "/*.down")
	if len(marks) > 0 {
		var n []string
		for _, m := range marks {
			n = append(n, strings.TrimSuffix(filepath.Base(m), ".down"))
		}
		if note != "" {
			note += "; "
		}
		note += "выключены сторожем: " + strings.Join(n, ", ")
		if state == "ok" {
			state = "warn"
		}
	}
	return state, note
}

// logSource — журнал по имени для /api/log?src=… (только из этого списка, произвольные пути не читаются).
func logSource(src string) string {
	switch src {
	case "panel":
		return "/opt/var/log/masterdns-ui.log"
	case "freeturn":
		return "/opt/var/log/rn-freeturn.log"
	case "qwdtt":
		return "/opt/var/log/rn-qwdtt.log"
	case "xkeen":
		return "/opt/var/log/xkeen-detached.log"
	case "xkeenjob":
		return xkeenJobLog
	case "mihomo":
		return mhLog
	}
	if src == "wd:"+xkwKey {
		return xkwLog
	}
	if k, ok := strings.CutPrefix(src, "wd:"); ok {
		for _, w := range wdSpecs {
			if w.Key == k {
				return w.Log
			}
		}
	}
	return ""
}

// fileTime — время изменения файла для подписи журнала ("" — файла нет).
func fileTime(p string) string {
	st, err := os.Stat(p)
	if err != nil {
		return ""
	}
	return st.ModTime().Format("02.01.2006 15:04:05")
}
