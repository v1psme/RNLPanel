// Обновление ядра xray в XKeen по кнопке (одобренная версия из зеркала подписки или последняя).
//
// Архив Xray-linux-<arch>.zip скачивается во временный файл на /opt (не в память: на mipsel её мало),
// sha256 сверяется с манифестом зеркала или digest GitHub, из архива берётся только файл xray.
// Новое ядро проверяется запуском `xray version`, старое остаётся рядом как xray.prev; после замены —
// `xkeen -restart` и проверка выхода. Не поднялось — старое ядро возвращается и XKeen перезапускается.
package main

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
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

// xrayTarget — какую сборку ставить: "pinned" — одобренная для парка (только из зеркала), "latest" — последняя.
func xrayTarget(which string) (*release, *asset, error) {
	name := xrayAssetName(runtime.GOARCH)
	if name == "" {
		return nil, nil, errors.New("для этой архитектуры роутера ядро xray не предусмотрено")
	}
	var rel *release
	switch which {
	case "pinned":
		_, pin := showOnlyVersions(xrayRepo)
		if pin == "" {
			return nil, nil, errors.New("нет одобренной версии xray в зеркале подписки (роутер не привязан?)")
		}
		if rel = mirrorReleaseTag(xrayRepo, pin, name); rel == nil {
			return nil, nil, fmt.Errorf("в зеркале нет %s для xray %s", name, pin)
		}
	case "latest":
		r, err := latestRelease(xrayRepo, name)
		if err != nil {
			return nil, nil, err
		}
		rel = r
	default:
		return nil, nil, errors.New("неизвестная версия ядра")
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
func updateXrayCore(which string) (string, error) {
	rel, a, err := xrayTarget(which)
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	out, _ := exec.CommandContext(ctx, newBin, "version").CombinedOutput()
	cancel()
	nv := coreVerRe.FindString(strings.SplitN(string(out), "\n", 2)[0])
	if nv == "" {
		return "", errors.New("новое ядро xray не запускается на этом роутере — оставлено старое")
	}
	jobLog("новое ядро отвечает: %s", nv)

	prev := xrayBin + ".prev"
	os.Remove(prev)
	if err := os.Rename(xrayBin, prev); err != nil {
		return "", fmt.Errorf("старое ядро не отложено: %v", err)
	}
	if err := os.Rename(newBin, xrayBin); err != nil {
		os.Rename(prev, xrayBin)
		return "", err
	}
	jobLog("ядро заменено, старое — %s", prev)
	rerr := runLogged(8*time.Minute, xkeenBin, "-restart")
	msg, verr := verifyXKeen("Ядро xray обновлено: " + firstNonEmpty(cur, "?") + " → " + nv)
	if rerr == nil && verr == nil {
		return msg + " Старое ядро сохранено как " + prev + ".", nil
	}
	// откат
	jobLog("после замены XKeen не заработал (%v %v) — возвращаю старое ядро", rerr, verr)
	os.Remove(xrayBin)
	if err := os.Rename(prev, xrayBin); err != nil {
		return "", fmt.Errorf("новое ядро не заработало, и старое вернуть не удалось: %v — старое лежит в %s", err, prev)
	}
	runLogged(8*time.Minute, xkeenBin, "-restart")
	if _, err := verifyXKeen("Возвращено старое ядро"); err != nil {
		return "", errors.New("новое ядро не заработало; старое возвращено, но XKeen пока не работает — смотрите журнал")
	}
	return "", errors.New("новое ядро " + nv + " не заработало — возвращено старое " + firstNonEmpty(cur, "") + ", XKeen работает")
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
