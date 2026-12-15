// Ограничение журналов: файл больше 512 КБ обрезается до последних 256 КБ (по границе строки).
//
// Обрезка на месте (copytruncate): процессы пишут в журналы через O_APPEND (>> в sh), поэтому файл
// нельзя подменять переименованием — писатель продолжил бы писать в удалённый файл. Обрезаются только
// журналы панели и её компонентов, а из журналов сторожей xkeen-repo — только xkeen-watchdog и tunnel-probe
// (согласовано с xkeen-repo 12.12; proxy-watchdog и freeturn-watchdog обрезают себя сами переименованием —
// их не трогаем) и не в тот момент, когда xkeen-watchdog.sh работает.
package main

import (
	"bytes"
	"io"
	"log"
	"os"
	"time"
)

const (
	logMax  = 512 << 10
	logKeep = 256 << 10
)

var trimmedLogs = []string{
	"/opt/var/log/masterdns.log",
	"/opt/var/log/masterdns-ui.log",
	mhLog,
	xkeenJobLog,
	"/opt/var/log/rn-freeturn.log",
	"/opt/var/log/rn-qwdtt.log",
	"/opt/var/log/rn-asic.log",
	"/opt/var/log/rn-xkeen-watch.log",
}

// trimLog — обрезать файл до последних keep байт, если он больше max; true — обрезан.
func trimLog(path string, max, keep int64) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return false, nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() <= max {
		return false, err
	}
	if _, err := f.Seek(-keep, io.SeekEnd); err != nil {
		return false, err
	}
	tail, err := io.ReadAll(f)
	if err != nil {
		return false, err
	}
	if i := bytes.IndexByte(tail, '\n'); i >= 0 && i < len(tail)-1 {
		tail = tail[i+1:] // с начала целой строки
	}
	if err := f.Truncate(0); err != nil {
		return false, err
	}
	if _, err := f.WriteAt(tail, 0); err != nil {
		return false, err
	}
	return true, nil
}

var trimmedWdLogs = []string{
	"/opt/var/log/xkeen-watchdog.log",
	"/opt/var/log/tunnel-probe.log",
}

func logTrimLoop() {
	for {
		list := trimmedLogs
		if !procRunning("xkeen-watchdog.sh") {
			list = append(append([]string{}, trimmedLogs...), trimmedWdLogs...)
		}
		for _, p := range list {
			if ok, err := trimLog(p, logMax, logKeep); ok {
				log.Printf("log %s trimmed to %d KB", p, logKeep>>10)
			} else if err != nil {
				log.Printf("log %s: trim: %v", p, err)
			}
		}
		time.Sleep(time.Hour)
	}
}
