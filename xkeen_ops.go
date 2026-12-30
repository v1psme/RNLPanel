// XKeen: установка, обновление, запуск/остановка/перезапуск по кнопке.
//
// Всё делается штатными средствами XKeen в режиме без вопросов (`-i auto`, `-uk_post_update auto`,
// `-start`/`-stop`/`-restart`), с XKEEN_FOREGROUND=1, чтобы xkeen не уходил в фон и панель видела
// итог. Архив XKeen берётся из зеркала подписки (одобренная версия, sha256 из манифеста) или с GitHub
// (sha256 из digest) и раскладывается так же, как это делает официальный install.sh.
// Перед обновлением — полная копия для отката в /opt/var/backup-mig. Строки сторожей в cron
// возвращаются, если обновление их потеряло. Команда идёт фоном; ход и журнал — в /api/status и
// /api/log?src=xkeenjob.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	xkeenRepo   = "jameszeroX/XKeen"
	xkeenJobLog = "/opt/var/log/rn-xkeen-job.log"
	xkeenInitd  = "/opt/etc/init.d/S05xkeen"
)

type XKeenJob struct {
	Action  string `json:"action,omitempty"`
	Version string `json:"version,omitempty"`
	Running bool   `json:"running"`
	Started string `json:"started,omitempty"`
	Done    string `json:"done,omitempty"`
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

var (
	xjMu sync.Mutex
	xj   XKeenJob
)

func xkeenJob() XKeenJob {
	xjMu.Lock()
	defer xjMu.Unlock()
	return xj
}

var xkeenActions = map[string]string{
	"install": "Установка XKeen", "update": "Обновление XKeen",
	"start": "Запуск XKeen", "stop": "Остановка XKeen", "restart": "Перезапуск XKeen",
	"core": "Обновление ядра xray",
}

// startXKeenJob — запустить действие фоном; ошибка, если уже что-то идёт.
func startXKeenJob(action, ver string) error {
	title, ok := xkeenActions[action]
	if !ok {
		return errors.New("неизвестное действие")
	}
	_, installed := os.Stat(xkeenBin)
	if action == "install" && installed == nil {
		return errors.New("XKeen уже установлен — используйте «Обновить»")
	}
	if action != "install" && installed != nil {
		return errors.New("XKeen не установлен")
	}
	if err := watchdogWindow(time.Now()); err != nil {
		return err
	}
	if action == "install" || action == "update" || action == "core" {
		mirrorInvalidate() // одобренная версия — по свежему манифесту зеркала
	}
	if xkwBusy() {
		return errors.New("сейчас идёт проверка XKeen панелью — повторите через минуту")
	}
	if !speedMu.TryLock() { // не одновременно с замером скорости
		return errors.New("идёт замер скорости — дождитесь окончания")
	}
	xjMu.Lock()
	if xj.Running {
		xjMu.Unlock()
		speedMu.Unlock()
		return errors.New("уже выполняется: " + xkeenActions[xj.Action])
	}
	xj = XKeenJob{Action: action, Version: ver, Running: true, Started: time.Now().Format("02.01 15:04:05")}
	xjMu.Unlock()
	os.MkdirAll(filepath.Dir(xkeenJobLog), 0755)
	os.WriteFile(xkeenJobLog, []byte("=== "+time.Now().Format("2006-01-02 15:04:05")+" "+title+" ===\n"), 0644)
	go func() {
		defer speedMu.Unlock()
		msg, err := runXKeenAction(action, ver)
		ok := err == nil
		if err != nil {
			msg = err.Error()
		}
		jobLog("=== %s: %s ===", map[bool]string{true: "готово", false: "ошибка"}[ok], msg)
		log.Printf("xkeen %s: ok=%v %s", action, ok, msg)
		xjMu.Lock()
		xj.Running, xj.OK, xj.Message, xj.Done = false, ok, msg, time.Now().Format("02.01 15:04:05")
		xjMu.Unlock()
		if ok { // «Остановить» помним и после перезапуска панели: встроенная проверка не поднимет XKeen
			xkwSetStopped(action == "stop")
		}
	}()
	return nil
}

func jobLog(f string, a ...any) {
	fh, err := os.OpenFile(xkeenJobLog, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return
	}
	defer fh.Close()
	fmt.Fprintf(fh, f+"\n", a...)
}

// runLogged — команда с выводом в журнал задачи; xkeen не уходит в фон (XKEEN_FOREGROUND=1).
func runLogged(timeout time.Duration, name string, args ...string) error {
	fh, err := os.OpenFile(xkeenJobLog, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return err
	}
	defer fh.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "XKEEN_FOREGROUND=1", "TERM=dumb")
	cmd.Stdin = nil // вопросов быть не должно: режим auto
	cmd.Stdout, cmd.Stderr = fh, fh
	fmt.Fprintf(fh, "$ %s %s\n", name, strings.Join(args, " "))
	err = cmd.Run()
	if ctx.Err() != nil {
		return fmt.Errorf("%s не завершился за %v", filepath.Base(name), timeout)
	}
	return err
}

func runXKeenAction(action, ver string) (string, error) {
	switch action {
	case "start", "stop", "restart":
		if err := runLogged(8*time.Minute, xkeenBin, "-"+action); err != nil {
			return "", fmt.Errorf("xkeen -%s: %v", action, err)
		}
		switch action {
		case "stop":
			if pidOf("xray") != "" {
				return "", errors.New("xray всё ещё работает")
			}
			return "XKeen остановлен. Сторож xkeen-watchdog запустит его снова в течение 10 минут, если не отключить сторожа.", nil
		default:
			return verifyXKeen("XKeen " + map[string]string{"start": "запущен", "restart": "перезапущен"}[action])
		}
	case "core":
		return updateXrayCore(ver)
	case "install":
		ver, err := placeXKeenRelease(false, "")
		if err != nil {
			return "", err
		}
		// политика xkeen — до первого запуска XKeen, чтобы он сразу нашёл её метку (как new_router.sh)
		createdPolicy, perr := xkEnsurePolicy()
		if perr != nil {
			return "", perr
		}
		// geoipset=off: на парке он не нужен, меняет хук netfilter и ест память на mipsel
		args := []string{"-i", "auto", "cores=xray", "geo=on", "geoipset=off", "cron=off", "autostart=on"}
		if _, pin := showOnlyVersions("XTLS/Xray-core"); pin != "" {
			args = append(args, "xray="+pin)
		}
		if err := runLogged(8*time.Minute, xkeenBin, args...); err != nil {
			return "", fmt.Errorf("xkeen -i auto: %v", err)
		}
		if changed, err := xkEnsureServiceWG(createdPolicy); err != nil {
			jobLog("служебный WireGuard XKeen: %v", err)
		} else if changed {
			jobLog("перезапуск XKeen, чтобы он взял метку политики")
			runLogged(8*time.Minute, xkeenBin, "-restart")
		}
		// XKeen 2.2 оставляет вместо исходящих и маршрутизации заготовки — без ключа выхода нет.
		// Роутер привязан к подписке и в ней есть обход CDN — ключ ставится сразу (с SOCKS-входом для проверки).
		if b, err := os.ReadFile(xkwOutb()); err == nil && xrayTemplate(b, "outbounds") {
			if m, err := xkApplyInJob(); err != nil {
				jobLog("ключ из подписки: %v", err)
			} else {
				jobLog("%s", m)
			}
		}
		msg, err := verifyXKeen("XKeen " + ver + " установлен")
		const fleet = " Это ещё не рабочий узел парка: политика xkeen, соединение для Policy0, ключи и сторожа настраиваются отдельно (new_router.sh)."
		if err != nil {
			return "", errors.New(err.Error() + fleet)
		}
		return msg + fleet, nil
	case "update":
		cronBefore := crontabText()
		bak, err := backupXKeen(cronBefore)
		if err != nil {
			return "", fmt.Errorf("копия для отката не сделана, обновление не начато: %v", err)
		}
		jobLog("копия для отката: %s", bak)
		initBefore := fileSig(xkeenInitd)
		ver, err := placeXKeenRelease(true, ver)
		if err != nil {
			return "", err
		}
		// «-uk_post_update auto» ставит GeoIPSET, если нет его папки (на парке он выключен: geoipset=off
		// при установке — меняет хук netfilter и ест память). Пустая папка на время обновления — пропуск.
		madeIpset := false
		if _, err := os.Stat(xkeenIpsetDir); os.IsNotExist(err) {
			madeIpset = os.Mkdir(xkeenIpsetDir, 0700) == nil
		}
		perr := runLogged(8*time.Minute, xkeenBin, "-uk_post_update", "auto")
		if madeIpset {
			if os.Remove(xkeenIpsetDir) != nil { // не пусто — значит, XKeen всё-таки что-то туда положил
				jobLog("в %s появились файлы — оставлены", xkeenIpsetDir)
			}
		}
		restoreWatchdogCron(cronBefore)
		if a := fileSig(xkeenInitd); a != initBefore {
			jobLog("S05xkeen изменён: было %s, стало %s", initBefore, a)
		} else {
			jobLog("S05xkeen не изменился (%s)", a)
		}
		if perr != nil {
			return "", fmt.Errorf("xkeen -uk_post_update: %v (копия для отката: %s)", perr, bak)
		}
		return verifyXKeen("XKeen обновлён до " + ver + ". Копия для отката: " + bak)
	}
	return "", errors.New("неизвестное действие")
}

// placeXKeenRelease — скачать xkeen.tar.gz, проверить sha256 и разложить как install.sh:
// /opt/sbin/xkeen и /opt/sbin/.xkeen, старые — в *.old до успешной замены.
func placeXKeenRelease(requirePin bool, want string) (string, error) {
	// одобренная (pinned) версия из зеркала главнее «последней»; GitHub latest — только для установки
	// на непривязанный роутер, обновление без одобренной версии не делается. want — версия, выбранная
	// явно (проверка новой версии на одном роутере): из зеркала, иначе релиз GitHub с этим тегом.
	var rel *release
	if want != "" {
		if rel = mirrorReleaseTag(xkeenRepo, want, "xkeen.tar.gz"); rel == nil {
			r, err := ghTagRelease(xkeenRepo, want)
			if err != nil {
				return "", err
			}
			rel = r
		}
	} else if _, pin := showOnlyVersions(xkeenRepo); pin != "" {
		rel = mirrorReleaseTag(xkeenRepo, pin, "xkeen.tar.gz")
	}
	if rel == nil {
		if requirePin {
			return "", errors.New("нет одобренной версии XKeen в зеркале подписки — обновление не выполняется (привяжите роутер)")
		}
		r, err := ghLatestRelease(xkeenRepo)
		if err != nil {
			return "", err
		}
		rel = r
	}
	a := rel.find("xkeen.tar.gz")
	if a == nil {
		return "", fmt.Errorf("в релизе %s нет xkeen.tar.gz", rel.Tag)
	}
	sum, err := rel.sum(a)
	if err != nil {
		return "", err
	}
	jobLog("XKeen %s (%s), sha256 %s…", rel.Tag, rel.Source, sum[:12])
	var buf bytes.Buffer
	if err := download(a, sum, func(r io.Reader) error { _, err := io.Copy(&buf, io.LimitReader(r, 16<<20)); return err }); err != nil {
		return "", err
	}
	setPhase("", 0)
	stage := "/opt/tmp/rn-xkeen-stage"
	os.RemoveAll(stage)
	if err := untarGz(buf.Bytes(), stage); err != nil {
		os.RemoveAll(stage)
		return "", fmt.Errorf("архив XKeen: %v", err)
	}
	defer os.RemoveAll(stage)
	if _, err := os.Stat(stage + "/xkeen"); err != nil {
		return "", errors.New("в архиве нет xkeen")
	}
	if _, err := os.Stat(stage + "/_xkeen"); err != nil {
		return "", errors.New("в архиве нет _xkeen")
	}
	os.Chmod(stage+"/xkeen", 0755)
	os.Remove(xkeenBin + ".old")
	os.RemoveAll("/opt/sbin/.xkeen.old")
	if _, err := os.Stat(xkeenBin); err == nil {
		if err := os.Rename(xkeenBin, xkeenBin+".old"); err != nil {
			return "", err
		}
	}
	if _, err := os.Stat("/opt/sbin/.xkeen"); err == nil {
		if err := os.Rename("/opt/sbin/.xkeen", "/opt/sbin/.xkeen.old"); err != nil {
			os.Rename(xkeenBin+".old", xkeenBin)
			return "", err
		}
	}
	if err := os.Rename(stage+"/xkeen", xkeenBin); err != nil {
		os.Rename(xkeenBin+".old", xkeenBin)
		os.Rename("/opt/sbin/.xkeen.old", "/opt/sbin/.xkeen")
		return "", err
	}
	if err := os.Rename(stage+"/_xkeen", "/opt/sbin/.xkeen"); err != nil {
		os.Rename(xkeenBin+".old", xkeenBin)
		os.Rename("/opt/sbin/.xkeen.old", "/opt/sbin/.xkeen")
		return "", err
	}
	os.Remove(xkeenBin + ".old")
	os.RemoveAll("/opt/sbin/.xkeen.old")
	jobLog("файлы XKeen %s разложены", rel.Tag)
	return rel.Tag, nil
}

// mirrorReleaseTag — конкретная версия из зеркала (для одобренной, если она не «последняя»).
func mirrorReleaseTag(r, tag string, need ...string) *release {
	base, m, err := mirrorManifest()
	if err != nil {
		return nil
	}
	for name, t := range m {
		if !t.toolIs(r) {
			continue
		}
		rel := &release{Tag: tag, Source: "зеркало", Repo: r}
		for _, f := range t.Versions[tag] {
			if len(f.SHA256) == 64 {
				rel.Assets = append(rel.Assets, asset{Name: f.Name, Size: f.Size, Digest: "sha256:" + f.SHA256,
					URL: base + url.PathEscape(name) + "/" + url.PathEscape(tag) + "/" + url.PathEscape(f.Name)})
			}
		}
		for _, n := range need {
			if rel.find(n) == nil {
				return nil
			}
		}
		return rel
	}
	return nil
}

func untarGz(b []byte, dst string) error {
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(h.Name)
		if strings.HasPrefix(name, "..") || filepath.IsAbs(name) {
			return fmt.Errorf("недопустимый путь в архиве: %s", h.Name)
		}
		p := filepath.Join(dst, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			os.MkdirAll(filepath.Dir(p), 0755)
			f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(h.Mode)&0755|0600)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, io.LimitReader(tr, 8<<20))
			f.Close()
			if err != nil {
				return err
			}
		}
	}
}

func crontabText() string {
	b, _ := os.ReadFile(crontabPath)
	return string(b)
}

// backupXKeen — tar.gz всего, что затрагивает обновление, плюс crontab (как советует сторона xkeen).
func backupXKeen(cron string) (string, error) {
	dir := "/opt/var/backup-mig"
	os.MkdirAll(dir, 0700)
	out := dir + "/xkeen-" + time.Now().Format("20060102-150405") + ".tgz"
	os.WriteFile(dir+"/crontab-before-xkeen-update", []byte(cron), 0600)
	var paths []string
	for _, p := range []string{xkeenBin, "/opt/sbin/.xkeen", xkeenInitd, "/opt/etc/xkeen", "/opt/etc/xray", crontabPath, dir + "/crontab-before-xkeen-update"} {
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, p)
		}
	}
	// архив собирает сама панель: tar в Entware бывает busybox без создания архивов («invalid option -- 'c'»)
	err := tarGzPaths(out, paths)
	if err != nil {
		os.Remove(out)
		return "", err
	}
	os.Chmod(out, 0600)
	return out, nil
}

// restoreWatchdogCron — вернуть строки сторожей (наши скрипты /opt/sbin/*-watchdog.sh, tunnel-probe),
// если обновление XKeen переписало crontab без них. Свои строки XKeen не трогаем.
func restoreWatchdogCron(before string) {
	after := crontabText()
	var missing []string
	for _, l := range strings.Split(before, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || !(strings.Contains(t, "-watchdog.sh") || strings.Contains(t, "tunnel-probe.sh")) {
			continue
		}
		if !strings.Contains(after, t) {
			missing = append(missing, l)
		}
	}
	if len(missing) == 0 {
		jobLog("cron: строки сторожей на месте")
		return
	}
	if after != "" && !strings.HasSuffix(after, "\n") {
		after += "\n"
	}
	after += strings.Join(missing, "\n") + "\n"
	// замена через rename меняет mtime каталога — busybox crond перечитает расписание
	tmp := crontabPath + ".rn"
	if err := os.WriteFile(tmp, []byte(after), 0600); err != nil || os.Rename(tmp, crontabPath) != nil {
		os.Remove(tmp)
		jobLog("cron: не удалось вернуть строки сторожей")
		return
	}
	jobLog("cron: возвращены строки сторожей: %d", len(missing))
}

// verifyXKeen — xray запущен и выход через SOCKS работает (ждём до 2 минут: на mipsel старт долгий).
func verifyXKeen(okMsg string) (string, error) {
	end := time.Now().Add(2 * time.Minute)
	for time.Now().Before(end) {
		s := xkeenStatus()
		if s.Running && s.Socks != "" {
			if ip, err := exitIP(s.Socks); err == nil {
				mk := policyMarkCheck()
				jobLog("проверка: xray работает, выход %s; %s", ip, mk)
				return okMsg + ". Выход через XKeen: " + ip + "; " + mk + ".", nil
			}
		}
		time.Sleep(5 * time.Second)
	}
	if pidOf("xray") == "" {
		return "", errors.New(okMsg + ", но xray не запустился — смотрите журнал")
	}
	return "", errors.New(okMsg + ", xray работает, но выхода через него нет — смотрите журнал")
}

func exitIP(socks string) (string, error) {
	c := speedClient(socks)
	c.Timeout = 15 * time.Second
	r, err := c.Get("https://icanhazip.com")
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", r.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 100))
	return strings.TrimSpace(string(b)), nil
}

// watchdogWindow — не начинать, пока работает xkeen-watchdog или близко его запуск (*/10: :x9 и :x0),
// иначе он может запустить xray или перегенерировать хук посреди нашей команды.
func watchdogWindow(now time.Time) error {
	if m := now.Minute() % 10; m == 9 || m == 0 {
		return errors.New("сейчас запускается сторож xkeen-watchdog (каждые 10 минут) — повторите через 2 минуты")
	}
	if procRunning("xkeen-watchdog.sh") {
		return errors.New("сейчас работает сторож xkeen-watchdog — повторите через минуту")
	}
	return nil
}

func procRunning(sub string) bool {
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		if e.Name()[0] < '0' || e.Name()[0] > '9' {
			continue
		}
		if b, err := os.ReadFile("/proc/" + e.Name() + "/cmdline"); err == nil && strings.Contains(string(b), sub) {
			return true
		}
	}
	return false
}

// policyMarkCheck — метка политики xkeen в Keenetic совпадает с меткой в хуке netfilter (как проверяет xkeen-watchdog).
func policyMarkCheck() string {
	out, err := ndm("show ip policy")
	if err != nil {
		return "метку политики проверить не удалось"
	}
	pol := ""
	inX := false
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "policy,") {
			inX = strings.Contains(strings.ToLower(t), "description = xkeen:")
			continue
		}
		if inX && strings.HasPrefix(t, "mark:") {
			pol = strings.TrimSpace(strings.TrimPrefix(t, "mark:"))
			break
		}
	}
	b, _ := os.ReadFile("/opt/etc/ndm/netfilter.d/proxy.sh")
	hook := ""
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "policy_mark=") {
			hook = strings.Trim(strings.TrimPrefix(l, "policy_mark="), "'\" ")
		}
	}
	switch {
	case pol == "":
		return "политики xkeen в роутере нет"
	case hook == "":
		return "в хуке netfilter нет метки"
	case strings.TrimPrefix(strings.ToLower(hook), "0x") == strings.ToLower(pol):
		return "метка политики совпадает с хуком (0x" + pol + ")"
	}
	return "метка политики 0x" + pol + " НЕ совпадает с хуком " + hook
}

func fileSig(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return "нет"
	}
	return fmt.Sprintf("%d байт, md5 %s", len(b), fileMD5(p))
}

// xkEnsurePolicy — политика с описанием «xkeen», если её нет (true — создана сейчас).
// Существующую не трогаем, ищем только по описанию.
func xkEnsurePolicy() (bool, error) {
	rc, err := ndm("show running-config")
	if err != nil {
		return false, errors.New("не удалось прочитать конфигурацию Keenetic")
	}
	pols, _ := parsePolicies(rc)
	for _, p := range pols {
		if p.Protected {
			jobLog("политика xkeen уже есть (%s) — не трогаю", p.Name)
			return false, nil
		}
	}
	name := "xkeen"
	for _, p := range pols {
		if p.Name == name {
			name = freePolicyName(pols)
		}
	}
	for _, c := range []string{"ip policy " + name, "ip policy " + name + " description xkeen", "system configuration save"} {
		if out, err := ndm(c); err != nil {
			return false, fmt.Errorf("Keenetic не принял «%s»: %s", c, strings.TrimSpace(out))
		}
	}
	jobLog("создана политика %s (описание xkeen)", name)
	return true, nil
}

func freePolicyName(pols []PolicyInfo) string {
	used := map[string]bool{}
	for _, p := range pols {
		used[p.Name] = true
	}
	n := 0
	for used[fmt.Sprintf("Policy%d", n)] {
		n++
	}
	return fmt.Sprintf("Policy%d", n)
}

// xkEnsureServiceWG — служебный WireguardN «4xKeen» (9.9.9.9/24, MTU 1324, без пиров), если его нет; в только
// что созданной (или пустой) политике xkeen он становится единственным каналом. true — что-то изменено.
func xkEnsureServiceWG(policyNew bool) (bool, error) {
	rc, err := ndm("show running-config")
	if err != nil {
		return false, errors.New("не удалось прочитать конфигурацию Keenetic")
	}
	changed := false
	wg := ""
	wgs := parseWGs(rc)
	for _, w := range wgs {
		if w.Desc == xkServiceWGDesc {
			wg = w.Name
		}
	}
	if wg == "" {
		ndmCreateMu.Lock()
		defer ndmCreateMu.Unlock()
		used := map[string]bool{}
		for _, w := range wgs {
			used[w.Name] = true
		}
		if wg, err = pickFreeIface("Wireguard", used); err != nil {
			return false, err
		}
		for _, c := range []string{"interface " + wg, "interface " + wg + " description " + xkServiceWGDesc, "interface " + wg + " security-level public",
			"interface " + wg + " ip address 9.9.9.9 255.255.255.0", "interface " + wg + " ip mtu 1324", "interface " + wg + " ip tcp adjust-mss pmtu",
			"interface " + wg + " ip global auto", "interface " + wg + " up"} {
			if out, err := ndm(c); err != nil {
				ndm("no interface " + wg)
				return false, fmt.Errorf("Keenetic не принял «%s»: %s", c, strings.TrimSpace(out))
			}
		}
		jobLog("создан служебный %s «4xKeen»", wg)
		changed = true
		rc, _ = ndm("show running-config")
	} else {
		jobLog("служебный %s «4xKeen» уже есть — не трогаю", wg)
	}
	pols, _ := parsePolicies(rc)
	for _, p := range pols {
		if !p.Protected || (!policyNew && len(p.Permits) > 0) {
			continue
		}
		cmds := []string{"ip policy " + p.Name + " permit global " + wg}
		for _, n := range p.All {
			if n != wg {
				cmds = append(cmds, "no ip policy "+p.Name+" permit global "+n)
			}
		}
		for _, c := range cmds {
			ndm(c)
		}
		jobLog("политика %s: единственный канал — %s", p.Name, wg)
		changed = true
	}
	if changed {
		ndm("system configuration save")
	}
	return changed, nil
}
