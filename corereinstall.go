package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"syscall"
)

// Обновление ядра «на месте»: когда Entware во встроенной памяти роутера, новая версия не
// помещается на /opt рядом со старой. Тогда старая на время уходит в /tmp (оперативная память),
// новая ставится на её место. Proxy-соединения Keenetic не трогаются, поэтому их места в
// политиках и маршрутизация DNS через них сохраняются; туннели и подписки тоже.
// Если новая версия не встала — старая возвращается и запускается как была.

// errCoreNoRoom — новой версии не хватает места рядом со старой, но хватит вместо неё.
type errCoreNoRoom struct {
	title      string
	free, need int64
}

func (e errCoreNoRoom) Error() string {
	return fmt.Sprintf("на /opt свободно %d МБ, а для новой версии %s рядом со старой нужно ~%d МБ. "+
		"Можно обновить на месте: старая версия на время установки уйдёт в оперативную память роутера", e.free, e.title, e.need)
}

var coreBinOf = func(core string) (bin, title string) {
	if core == "singbox" {
		return sbBin, "SingBox"
	}
	return mhBin, "Mihomo"
}

// coreRoom — проверка места перед установкой ядра core. Не хватает, но хватит, если убрать
// установленную версию этого же ядра — errCoreNoRoom (панель предложит обновить на месте).
func coreRoom(core string, need int64) error {
	bin, title := coreBinOf(core)
	err := coreSpaceCheck(title, need)
	if err == nil {
		return nil
	}
	if cur := fileMB(bin); cur > 0 && optFreeMB()+cur >= need {
		return errCoreNoRoom{title: title, free: optFreeMB(), need: need}
	}
	return err
}

var tmpFreeMB = func() int64 {
	var fs syscall.Statfs_t
	if syscall.Statfs("/tmp", &fs) != nil {
		return 0
	}
	return int64(fs.Bavail) * int64(fs.Bsize) >> 20
}

func copyFileMode(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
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
	return nil
}

// для тестов
var (
	coreInstallFn = map[string]func(string) (string, error){"mihomo": func(v string) (string, error) { return mhInstall(v) }, "singbox": func(v string) (string, error) { return sbInstall(v) }}
	coreRunning   = func(core string) bool {
		if core == "singbox" {
			return pidOf("rn-singbox") != ""
		}
		return mihomoRunning()
	}
	coreSvc = func(core, action string) error {
		if core == "singbox" {
			return sbService(action)
		}
		return mihomoService(action)
	}
	coreBakDir = "/tmp"
)

// coreReinstall — поставить версию ver ядра core вместо установленной, когда рядом не помещается.
func coreReinstall(core, ver string) (string, error) {
	if core != "mihomo" && core != "singbox" {
		return "", errors.New("неизвестное ядро")
	}
	bin, title := coreBinOf(core)
	fi, err := os.Stat(bin)
	if err != nil {
		return coreInstallFn[core](ver) // нечего замещать — обычная установка
	}
	size := (fi.Size() + 1<<20 - 1) >> 20
	if t := tmpFreeMB(); t < size+16 {
		return "", fmt.Errorf("в оперативной памяти роутера (/tmp) свободно %d МБ — не хватает, чтобы на время сохранить текущую версию %s (%d МБ). Обновление отменено, всё осталось как было", t, title, size)
	}
	bak := coreBakDir + "/rn-" + core + ".bak"
	if err := copyFileMode(bin, bak, 0755); err != nil {
		return "", fmt.Errorf("не удалось сохранить текущую версию %s в оперативную память: %v. Обновление отменено", title, err)
	}
	defer os.Remove(bak)
	was := coreRunning(core)
	if was {
		coreSvc(core, "stop")
	}
	restore := func(cause error) (string, error) {
		os.Remove(bin + ".new")
		if err := copyFileMode(bak, bin, 0755); err != nil {
			log.Printf("proxy core: %s: вернуть прежнюю версию не удалось: %v", title, err)
			return "", fmt.Errorf("%s не обновился (%v), и вернуть прежнюю версию не удалось (%v) — установите %s снова кнопкой «Установить»", title, cause, err, title)
		}
		if was {
			coreSvc(core, "start")
		}
		log.Printf("proxy core: %s не обновился на месте (%v), прежняя версия возвращена", title, cause)
		return "", fmt.Errorf("%s не обновился (%v). Прежняя версия возвращена%s", title, cause, map[bool]string{true: " и запущена", false: ""}[was])
	}
	if err := os.Remove(bin); err != nil {
		return restore(err)
	}
	log.Printf("proxy core: %s: прежняя версия на время обновления перенесена в %s", title, bak)
	msg, err := coreInstallFn[core](ver)
	if err != nil {
		return restore(err)
	}
	if _, err := os.Stat(bin); err != nil {
		return restore(errors.New("новая версия не записалась"))
	}
	if was && !coreRunning(core) {
		if err := coreSvc(core, "start"); err != nil || !coreRunning(core) {
			return restore(fmt.Errorf("новая версия не запустилась%s", map[bool]string{true: ": " + fmt.Sprint(err), false: ""}[err != nil]))
		}
	}
	return msg + " Обновлено на месте: Proxy-соединения, их места в политиках и маршрутизация DNS сохранены.", nil
}
