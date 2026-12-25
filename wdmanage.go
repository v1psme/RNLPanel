package main

// Управление сторожами парка из панели: установка, обновление, удаление, вкл/выкл.
//
// Сторожа выходят в релизах панели (папка watchdogs/ репозитория): скрипты + watchdogs.json (список
// с версиями и sha256). Панель берёт их, как свои компоненты: сначала зеркало подписки, потом GitHub,
// всегда с проверкой sha256 (и по SHA256SUMS / digest релиза, и по списку). Скрипты панель не запускает
// (xkeen-watchdog -v чинит по-настоящему) — только кладёт файл и правит строку в crontab.
//
// Два хозяина не спорят: явные решения пользователя (удалил / выключил) панель пишет в
// /opt/etc/rnkeenpanel/watchdogs.json — раскатки парка (xkeen-repo) их соблюдают.
// Выключенная строка cron — «#off-<причина> <строка>»; панель пишет #off-panel, любой #off-* считает выключенным.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const wdManifestName = "watchdogs.json"

type wdScript struct {
	Key      string   `json:"key"`
	File     string   `json:"file"`
	Version  string   `json:"version"`
	SHA256   string   `json:"sha256"`
	Path     string   `json:"path"`
	Cron     string   `json:"cron"`
	Log      string   `json:"log"`
	Requires []string `json:"requires"`
	Configs  []string `json:"configs"`
	State    []string `json:"state"`
	Title    string   `json:"title"`
	About    string   `json:"about"`
}

type wdManifest struct {
	Release string     `json:"release"`
	Scripts []wdScript `json:"scripts"`
	tag     string     // релиз панели, из которого взят список
	source  string
}

var (
	wdKeyRe   = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	wdFileRe  = regexp.MustCompile(`^[a-z0-9-]{1,40}\.sh$`)
	wdCronRe  = regexp.MustCompile(`^[0-9*/,-]+( [0-9*/,-]+){4}$`)
	wdVerRe   = regexp.MustCompile(`^[0-9A-Za-z.-]{1,16}$`)
	wdSumRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	wdLineVer = regexp.MustCompile(`(?m)^# rn-watchdog-version: *([0-9A-Za-z.-]{1,16}) *$`)
	wdOffRe   = regexp.MustCompile(`^#\s*(off-[A-Za-z0-9_-]+)?\s*`)

	// что должно быть на роутере для сторожа (неизвестное требование — не предлагаем установку)
	wdRequires = map[string]struct{ path, title string }{
		"xkeen": {"/opt/etc/init.d/S05xkeen", "XKeen"},
	}
	wdPanelState = rnDir + "/watchdogs.json" // var — для тестов
)

// validate — список из релиза годен: пути только в своих местах, расписание и суммы в формате.
func (m *wdManifest) validate() error {
	if len(m.Scripts) == 0 || len(m.Scripts) > 16 {
		return errors.New("в списке сторожей нет скриптов")
	}
	seen := map[string]bool{}
	for _, s := range m.Scripts {
		ok := wdKeyRe.MatchString(s.Key) && wdFileRe.MatchString(s.File) && s.Path == "/opt/sbin/"+s.File &&
			wdCronRe.MatchString(s.Cron) && wdVerRe.MatchString(s.Version) && wdSumRe.MatchString(strings.ToLower(s.SHA256)) &&
			strings.HasPrefix(s.Log, "/opt/var/log/") && !strings.Contains(s.Log, "..") && !seen[s.Key]
		for _, d := range s.State {
			// /tmp/mnt — флешки: файлы состояния сторожа там быть не могут, а удаляются они целиком
			ok = ok && (strings.HasPrefix(d, "/opt/var/run/") || strings.HasPrefix(d, "/tmp/")) && !strings.HasPrefix(d, "/tmp/mnt") &&
				!strings.Contains(d, "..") && len(d) > 14
		}
		if !ok {
			return fmt.Errorf("в списке сторожей неверная запись %q", s.Key)
		}
		seen[s.Key] = true
	}
	return nil
}

var (
	wdMu       sync.Mutex // операции со сторожами и crontab
	wdManMu    sync.Mutex
	wdMan      *wdManifest
	wdManAt    time.Time
	wdManErr   string
	wdManBusy  bool
	wdManFetch = fetchWDManifest // var — для тестов
)

// fetchWDManifest — список сторожей из последнего релиза панели (зеркало → GitHub), с проверкой sha256.
func fetchWDManifest() (*wdManifest, *release, error) {
	if repo == "" {
		return nil, nil, errors.New("в этой сборке панели не задан репозиторий")
	}
	rel, err := latestRelease(repo, wdManifestName)
	if err != nil {
		return nil, nil, err
	}
	a := rel.find(wdManifestName)
	if a == nil {
		return nil, nil, fmt.Errorf("в релизе %s ещё нет сторожей", rel.Tag)
	}
	sum, err := rel.sum(a)
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	if err := download(a, sum, func(r io.Reader) error {
		_, err := buf.ReadFrom(io.LimitReader(r, 1<<20)) // список сторожей — килобайты; больше — не он
		return err
	}); err != nil {
		return nil, nil, err
	}
	var m wdManifest
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		return nil, nil, errors.New("список сторожей в релизе не разобран")
	}
	if err := m.validate(); err != nil {
		return nil, nil, err
	}
	m.tag, m.source = rel.Tag, rel.Source
	return &m, rel, nil
}

// cachedWDManifest — список из кэша (10 мин); устарел — обновляется в фоне, статус не ждёт сети.
func cachedWDManifest() (*wdManifest, string) {
	wdManMu.Lock()
	defer wdManMu.Unlock()
	if (wdMan == nil || time.Since(wdManAt) > 10*time.Minute) && !wdManBusy {
		wdManBusy = true
		go func() {
			m, _, err := wdManFetch()
			wdManMu.Lock()
			defer wdManMu.Unlock()
			wdManBusy, wdManAt = false, time.Now()
			if err != nil {
				wdManErr = err.Error()
				return
			}
			wdMan, wdManErr = m, ""
		}()
	}
	return wdMan, wdManErr
}

// ---------- решения пользователя (их соблюдают раскатки парка) ----------

type wdChoices struct {
	Removed  []string `json:"removed"`
	Disabled []string `json:"disabled"`
}

func loadWDChoices() wdChoices {
	var c wdChoices
	if b, err := os.ReadFile(wdPanelState); err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}

func (c *wdChoices) set(key string, removed, disabled bool) error {
	upd := func(l []string, on bool) []string {
		l = slices.DeleteFunc(l, func(x string) bool { return x == key })
		if on {
			l = append(l, key)
		}
		slices.Sort(l)
		return l
	}
	c.Removed, c.Disabled = upd(c.Removed, removed), upd(c.Disabled, disabled)
	if c.Removed == nil {
		c.Removed = []string{}
	}
	if c.Disabled == nil {
		c.Disabled = []string{}
	}
	b, _ := json.MarshalIndent(c, "", " ")
	os.MkdirAll(rnDir, 0700)
	return writeSecret(wdPanelState, append(b, '\n'))
}

// ---------- crontab ----------

// cronEdit — переписать строки crontab, где упоминается path (fn: строка → новая строка, "" — удалить),
// add — добавить, если строк нет. Замена через rename — busybox crond перечитает расписание.
func cronEdit(path string, fn func(string) string, add string) error {
	b, err := os.ReadFile(crontabPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var out []string
	found := false
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if l == "" && len(out) == 0 && len(b) == 0 {
			continue
		}
		if cronMentions(l, path) {
			found = true
			if l = fn(l); l == "" {
				continue
			}
		}
		out = append(out, l)
	}
	if !found && add != "" {
		out = append(out, add)
	}
	text := strings.Join(out, "\n")
	if text != "" {
		text += "\n"
	}
	if text == string(b) {
		return nil
	}
	os.MkdirAll(filepath.Dir(crontabPath), 0755)
	tmp := crontabPath + ".rn"
	if err := os.WriteFile(tmp, []byte(text), 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, crontabPath); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// cronMentions — строка запускает именно этот скрипт (путь — отдельным словом, не «…sh.bak»).
func cronMentions(l, path string) bool {
	for _, f := range strings.Fields(l) {
		if f == path {
			return true
		}
	}
	return false
}

// cronOffReason — причина выключения строки сторожа: "panel", "weak-router"… ("" — включена или нет строки).
func cronOffReason(tab, path string) string {
	for _, l := range strings.Split(tab, "\n") {
		if !cronMentions(l, path) {
			continue
		}
		t := strings.TrimSpace(l)
		if !strings.HasPrefix(t, "#") {
			return ""
		}
		if m := wdOffRe.FindStringSubmatch(t); m != nil && m[1] != "" {
			return strings.TrimPrefix(m[1], "off-")
		}
		return "вручную"
	}
	return ""
}

func cronUncomment(l string) string { return wdOffRe.ReplaceAllString(strings.TrimSpace(l), "") }

// ---------- версии ----------

// scriptVersion — версия из строки «# rn-watchdog-version: N» ("" — нет строки или нет файла).
func scriptVersion(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	head := make([]byte, 2048)
	n, _ := f.Read(head)
	if m := wdLineVer.FindSubmatch(head[:n]); m != nil {
		return string(m[1])
	}
	return ""
}

func wdMissing(s wdScript) string {
	for _, r := range s.Requires {
		q, ok := wdRequires[r]
		if !ok {
			return r + " (панель такого не знает — обновите панель)"
		}
		if _, err := os.Stat(q.path); err != nil {
			return q.title
		}
	}
	return ""
}

// ---------- действия ----------

func wdAction(action, key string) (string, error) {
	if key == xkwKey {
		return xkwAction(action)
	}
	if !wdKeyRe.MatchString(key) {
		return "", errors.New("неизвестный сторож")
	}
	wdMu.Lock()
	defer wdMu.Unlock()
	switch action {
	case "install", "update":
		return wdInstall(key, action == "install")
	case "remove":
		return wdRemove(key)
	case "enable", "disable":
		return wdToggle(key, action == "enable")
	}
	return "", errors.New("неизвестное действие")
}

func wdFind(key string) (*wdManifest, *release, *wdScript, error) {
	m, rel, err := wdManFetch()
	if err != nil {
		return nil, nil, nil, err
	}
	wdManMu.Lock()
	wdMan, wdManAt, wdManErr = m, time.Now(), ""
	wdManMu.Unlock()
	for i := range m.Scripts {
		if m.Scripts[i].Key == key {
			return m, rel, &m.Scripts[i], nil
		}
	}
	return nil, nil, nil, fmt.Errorf("сторожа %s нет в релизе %s", key, m.tag)
}

// wdInstall — скачать (sha256 по релизу и по списку), .new → chmod → rename. Строка cron: есть — как есть
// (выключенный остаётся выключенным); нет — добавляет только установка: у обновления отсутствие строки —
// тоже состояние «не запускать», его не меняем.
func wdInstall(key string, addCron bool) (string, error) {
	_, rel, s, err := wdFind(key)
	if err != nil {
		return "", err
	}
	if miss := wdMissing(*s); miss != "" {
		return "", fmt.Errorf("%s нужен %s — на роутере его нет", s.Title, miss)
	}
	a := rel.find(s.File)
	if a == nil {
		return "", fmt.Errorf("в релизе %s нет файла %s", rel.Tag, s.File)
	}
	sum, err := rel.sum(a)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(sum, s.SHA256) {
		return "", fmt.Errorf("контрольная сумма %s в релизе не совпадает со списком сторожей — не ставлю", s.File)
	}
	was := scriptVersion(s.Path)
	_, statErr := os.Stat(s.Path)
	existed := statErr == nil
	tmp := s.Path + ".new"
	if err := download(a, sum, func(r io.Reader) error {
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.ReadFrom(r)
		return err
	}); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if v := scriptVersion(tmp); v != s.Version {
		os.Remove(tmp)
		return "", fmt.Errorf("в скачанном %s версия «%s», а в списке «%s» — не ставлю", s.File, v, s.Version)
	}
	os.Chmod(tmp, 0755)
	if err := os.Rename(tmp, s.Path); err != nil {
		os.Remove(tmp)
		return "", err
	}
	add := ""
	if addCron {
		add = s.Cron + " " + s.Path
	}
	if err := cronEdit(s.Path, func(l string) string { return l }, add); err != nil {
		return "", fmt.Errorf("скрипт установлен, но crontab не записан: %v", err)
	}
	c := loadWDChoices()
	if slices.Contains(c.Removed, key) {
		c.set(key, false, slices.Contains(c.Disabled, key))
	}
	tab, _ := os.ReadFile(crontabPath)
	msg := s.Title + " " + s.Version + " установлен (" + rel.Source + ")."
	if was != "" && was != s.Version {
		msg = s.Title + " обновлён: " + was + " → " + s.Version + " (" + rel.Source + ")."
	} else if existed && was == "" {
		msg = s.Title + " обновлён до " + s.Version + " (" + rel.Source + ")."
	} else if was == s.Version {
		msg = s.Title + " " + s.Version + " переустановлен (" + rel.Source + ")."
	}
	if !addCron && cronState(string(tab), s.Path) == "absent" {
		msg += " Строки в cron нет — он не запускается; «Включить» добавит её."
	} else if r := cronOffReason(string(tab), s.Path); r != "" {
		if r == "panel" {
			r = "в панели"
		}
		msg += " Он выключен (" + r + ") — включите, чтобы он запускался."
	}
	log.Printf("watchdog %s %s installed from %s %s", key, s.Version, rel.Tag, rel.Source)
	return msg, nil
}

// wdLocal — сведения о стороже для удаления/вкл-выкл: из списка релиза, иначе — известные панели.
func wdLocal(key string) (path string, state []string, title string) {
	if m, _ := cachedWDManifest(); m != nil {
		for _, s := range m.Scripts {
			if s.Key == key {
				return s.Path, s.State, s.Title
			}
		}
	}
	for _, w := range wdSpecs {
		if w.Key == key {
			return w.Path, nil, w.Title
		}
	}
	return "", nil, ""
}

func wdRemove(key string) (string, error) {
	path, state, title := wdLocal(key)
	if path == "" {
		return "", errors.New("неизвестный сторож")
	}
	if err := cronEdit(path, func(string) string { return "" }, ""); err != nil {
		return "", fmt.Errorf("не удалось убрать строку из crontab: %v", err)
	}
	note := ""
	if key == "proxy-watchdog" { // соединения, выключенные сторожем, без него сами не включатся
		var up []string
		marks, _ := filepath.Glob(pwMarks + "/*.down")
		for _, mk := range marks {
			n := strings.TrimSuffix(filepath.Base(mk), ".down")
			if proxyNameRe.MatchString(n) {
				if _, err := ndm("interface " + n + " up"); err == nil {
					up = append(up, n)
				}
			}
		}
		if len(up) > 0 {
			note = " Включены соединения, которые он выключил: " + strings.Join(up, ", ") + "."
		}
	}
	os.Remove(path)
	for _, d := range append(state, "/tmp/"+key) {
		os.RemoveAll(d)
	}
	c := loadWDChoices()
	c.set(key, true, false)
	log.Printf("watchdog %s removed", key)
	return title + " удалён (журнал и настройки оставлены)." + note, nil
}

func wdToggle(key string, on bool) (string, error) {
	path, _, title := wdLocal(key)
	if path == "" {
		return "", errors.New("неизвестный сторож")
	}
	if _, err := os.Stat(path); err != nil {
		return "", errors.New(title + " не установлен")
	}
	found := false
	err := cronEdit(path, func(l string) string {
		found = true
		t := strings.TrimSpace(l)
		if on {
			return cronUncomment(t)
		}
		if strings.HasPrefix(t, "#") {
			return l
		}
		return "#off-panel " + t
	}, "")
	if err != nil {
		return "", err
	}
	if !found {
		if !on {
			return title + " и так не запускается: строки в cron нет.", nil
		}
		_, _, s, err := wdFind(key)
		if err != nil {
			return "", errors.New("строки в cron нет, а расписание сторожа неизвестно: " + err.Error())
		}
		if err := cronEdit(path, func(l string) string { return l }, s.Cron+" "+path); err != nil {
			return "", err
		}
	}
	c := loadWDChoices()
	c.set(key, false, !on)
	log.Printf("watchdog %s enabled=%v", key, on)
	if on {
		return title + " включён.", nil
	}
	return title + " выключен (строка в cron закомментирована как #off-panel).", nil
}
