// Обновление ядра xray в XKeen по кнопке — только до одобренной для парка версии (pin в зеркале подписки):
// настройки xhttp парка проверены на конкретной версии, новое ядро приходит сменой pin, а не кнопкой.
//
// Архив Xray-linux-<arch>.zip скачивается во временный файл на /opt (не в память: на mipsel её мало),
// sha256 сверяется с манифестом зеркала, из архива берётся только xray (на mipsel без FPU — xray_softfloat).
// Новое ядро должно ответить на `version` и принять рабочий конфиг (`run -test -confdir`); старое уходит
// в /opt/var/backup-mig/xray-<версия>-<время> (хранится одна, последняя копия). После замены —
// `xkeen -restart` и проверка выхода; не поднялось — старое ядро возвращается и XKeen перезапускается.
package main

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"log"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const xrayRepo = "XTLS/Xray-core"

// xrayAssetName — архив ядра под архитектуру роутера ("" — не поддерживается).
func xrayAssetName(goarch string) string {
	switch goarch {
	case "arm64":
		return "Xray-linux-arm64-v8a.zip"
	case "mipsle":
		return "Xray-linux-mips32le.zip"
	case "mips":
		return "Xray-linux-mips32.zip"
	case "arm":
		return "Xray-linux-arm32-v7a.zip"
	}
	return ""
}

// xrayTarget — выбранная пользователем версия ядра из зеркала подписки ("" — последняя в зеркале).
// Ставятся только версии, которые есть в зеркале (с проверенной sha256).
func xrayTarget(ver string) (*release, *asset, error) {
	name := xrayAssetName(runtime.GOARCH)
	if name == "" {
		return nil, nil, errors.New("для этой архитектуры роутера ядро xray не предусмотрено")
	}
	if ver == "" {
		if vs := mirrorVersions(xrayRepo); len(vs) > 0 {
			ver = vs[0]
		}
	}
	if ver == "" {
		return nil, nil, errors.New("нет версий xray в зеркале подписки (роутер не привязан?)")
	}
	rel := mirrorReleaseTag(xrayRepo, ver, name)
	if rel == nil {
		return nil, nil, fmt.Errorf("в зеркале нет %s для xray %s", name, ver)
	}
	a := rel.find(name)
	if a == nil {
		return nil, nil, fmt.Errorf("в релизе %s нет %s", rel.Tag, name)
	}
	return rel, a, nil
}

func sameXrayVersion(tag, cur string) bool {
	return cur != "" && strings.TrimPrefix(tag, "v") == strings.TrimPrefix(cur, "v")
}

// updateXrayCore — выполняется фоном из задачи XKeen (журнал — jobLog).
func updateXrayCore(ver string) (string, error) {
	rel, a, err := xrayTarget(ver)
	if err != nil {
		return "", err
	}
	cur := coreVersion(xrayBin, "version")
	if sameXrayVersion(rel.Tag, cur) {
		return "Ядро xray уже " + cur + " — менять нечего.", nil
	}
	sum, err := rel.sum(a)
	if err != nil {
		return "", err
	}
	jobLog("xray %s → %s (%s, %s), sha256 %s…", firstNonEmpty(cur, "?"), rel.Tag, a.Name, rel.Source, sum[:12])

	os.MkdirAll("/opt/tmp", 0755)
	zipPath := "/opt/tmp/rn-xray.zip"
	newBin := xrayBin + ".new"
	defer os.Remove(zipPath)
	defer os.Remove(newBin)
	f, err := os.OpenFile(zipPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	err = download(a, sum, func(r io.Reader) error { _, err := io.Copy(f, r); return err })
	f.Close()
	setPhase("", 0)
	if err != nil {
		return "", err
	}
	if err := extractZipFile(zipPath, "xray", newBin, 128<<20); err != nil {
		return "", fmt.Errorf("архив xray: %v", err)
	}
	nv, verr := binVersion(newBin)
	if verr != nil && runtime.GOARCH == "mipsle" {
		// роутеры без FPU (класс KN-1212): та же сборка без плавающей точки, как в new_router.sh
		jobLog("xray не запустился (%v) — беру xray_softfloat", verr)
		if extractZipFile(zipPath, "xray_softfloat", newBin, 128<<20) == nil {
			nv, verr = binVersion(newBin)
		}
	}
	if verr != nil {
		return "", errors.New("новое ядро xray не запускается на этом роутере — оставлено старое")
	}
	jobLog("новое ядро отвечает: %s", nv)

	// проверка рабочего конфига новым ядром; на роутере с малым запасом памяти — при остановленном xray,
	// чтобы не выбить работающий по нехватке памяти
	stopped := false
	if memAvailableMB() < 100 {
		jobLog("свободной памяти %d МБ — проверяю конфиг при остановленном XKeen", memAvailableMB())
		if err := runLogged(8*time.Minute, xkeenBin, "-stop"); err != nil {
			runLogged(8*time.Minute, xkeenBin, "-start")
			return "", fmt.Errorf("xkeen -stop: %v", err)
		}
		stopped = true
	}
	err = testXrayConfig(newBin)
	if err != nil && hasVnext(xrayConfs) {
		// Xray 26.12+: settings.vnext убран — перевести конфиг в плоский формат, если его примут оба ядра
		if ferr := flattenForCore(newBin); ferr != nil {
			jobLog("перевод конфига в плоский формат VLESS не вышел: %v", ferr)
		} else {
			err = nil
		}
	}
	if err != nil {
		if stopped {
			runLogged(8*time.Minute, xkeenBin, "-start")
		}
		return "", fmt.Errorf("новое ядро %s не принимает рабочий конфиг — оставлено старое: %v", nv, err)
	}
	jobLog("рабочий конфиг новым ядром принят")

	prev := xrayBackupPath(cur, time.Now())
	if err := os.MkdirAll(filepath.Dir(prev), 0755); err != nil {
		return "", err
	}
	if err := moveFile(xrayBin, prev); err != nil {
		if stopped {
			runLogged(8*time.Minute, xkeenBin, "-start")
		}
		return "", fmt.Errorf("старое ядро не отложено: %v", err)
	}
	if err := os.Rename(newBin, xrayBin); err != nil {
		moveFile(prev, xrayBin)
		if stopped {
			runLogged(8*time.Minute, xkeenBin, "-start")
		}
		return "", err
	}
	pruneXrayBackups(prev)
	jobLog("ядро заменено, старое — %s", prev)
	rerr := runLogged(8*time.Minute, xkeenBin, "-restart")
	msg, verr := verifyXKeen("Ядро xray обновлено: " + firstNonEmpty(cur, "?") + " → " + nv)
	if rerr == nil && verr == nil {
		return msg + " Старое ядро сохранено как " + prev + ".", nil
	}
	// откат
	why := strings.TrimSpace(fmt.Sprint(firstErr(rerr, verr)))
	if out := xrayRunProbe(); out != "" {
		why += "; xray: " + out
	}
	jobLog("после замены XKeen не заработал (%s) — возвращаю старое ядро", why)
	log.Printf("xkeen core %s: did not work (%s), rolling back", nv, why)
	os.Remove(xrayBin)
	if err := moveFile(prev, xrayBin); err != nil {
		return "", fmt.Errorf("новое ядро не заработало, и старое вернуть не удалось: %v — старое лежит в %s", err, prev)
	}
	runLogged(8*time.Minute, xkeenBin, "-restart")
	if _, err := verifyXKeen("Возвращено старое ядро"); err != nil {
		return "", errors.New("новое ядро не заработало; старое возвращено, но XKeen пока не работает — смотрите журнал")
	}
	return "", errors.New("новое ядро " + nv + " не заработало (" + why + ") — возвращено старое " + firstNonEmpty(cur, "") + ", XKeen работает")
}

// extractZipFile — достать один файл (по имени в корне или в любой папке архива) в dst с правами 0755.
func extractZipFile(zipPath, name, dst string, max int64) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, zf := range zr.File {
		base := zf.Name[strings.LastIndex(zf.Name, "/")+1:]
		if base != name || zf.FileInfo().IsDir() {
			continue
		}
		if zf.UncompressedSize64 > uint64(max) {
			return errors.New("файл в архиве слишком большой")
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		defer rc.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
		if err != nil {
			return err
		}
		n, err := io.Copy(out, io.LimitReader(rc, max+1))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err == nil && n > max {
			err = errors.New("файл в архиве слишком большой")
		}
		if err != nil {
			os.Remove(dst)
		}
		return err
	}
	return errors.New("в архиве нет " + name)
}

func binVersion(bin string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
	v := coreVerRe.FindString(strings.SplitN(string(out), "\n", 2)[0])
	if v == "" {
		if err == nil {
			err = errors.New("нет версии в ответе")
		}
		return "", err
	}
	return v, nil
}

// testXrayConfig — `xray run -test` на рабочих конфигах XKeen (последние строки вывода — в журнал).
func testXrayConfig(bin string) error { return testXrayConfigDir(bin, xrayConfs) }

var testXrayConfigDir = func(bin, dir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "run", "-test", "-confdir", dir)
	cmd.Env = xrayEnv()
	out, err := cmd.CombinedOutput()
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 6 {
		lines = lines[len(lines)-6:]
	}
	for _, l := range lines {
		jobLog("  %s", l)
	}
	return err
}

func memAvailableMB() int {
	b, _ := os.ReadFile("/proc/meminfo")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemAvailable:" {
			n, _ := strconv.Atoi(f[1])
			return n / 1024
		}
	}
	return 0
}

const xrayBackupDir = "/opt/var/backup-mig"

func xrayBackupPath(cur string, now time.Time) string {
	if cur == "" {
		cur = "unknown"
	}
	return filepath.Join(xrayBackupDir, "xray-"+cur+"-"+now.Format("20060102-150405"))
}

// pruneXrayBackups — оставить только последнюю копию старого ядра.
func pruneXrayBackups(keep string) {
	old, _ := filepath.Glob(filepath.Join(xrayBackupDir, "xray-*"))
	for _, p := range old {
		if p != keep && !strings.HasSuffix(p, ".tgz") {
			os.Remove(p)
		}
	}
}

// moveFile — rename, а между разными файловыми системами — копия с удалением.
func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, _ := in.Stat()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, st.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return err
	}
	return os.Remove(src)
}

// mirrorVersions — версии инструмента в зеркале подписки, новые первыми.
func mirrorVersions(repo string) []string {
	_, m, err := mirrorManifest()
	if err != nil {
		return nil
	}
	for _, t := range m {
		if !t.toolIs(repo) {
			continue
		}
		var out []string
		for v := range t.Versions {
			out = append(out, v)
		}
		sort.Slice(out, func(i, j int) bool { return semverNewer(out[i], out[j]) })
		return out
	}
	return nil
}

func firstErr(es ...error) error {
	for _, e := range es {
		if e != nil {
			return e
		}
	}
	return nil
}

// xrayRunProbe — если xray не запущен: что он пишет при запуске с рабочим конфигом (последняя строка
// с ошибкой, без UUID). Пусто — xray работает или причину не узнать.
func xrayRunProbe() string {
	if pidOf("xray") != "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, xrayBin, "run", "-test", "-confdir", xrayConfs)
	cmd.Env = xrayEnv()
	out, err := cmd.CombinedOutput()
	if err == nil {
		return ""
	}
	return xrayWhy(out)
}
