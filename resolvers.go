package main

// Автообновление DNS-резолверов MasterDNS с сайта RedNetLine.
//
// GET {сайт}/api/public/masterdns/resolvers — без авторизации, ответ:
//
//	{"version":1,"rev":"2026-12-25T10:00:00Z","resolvers":["77.88.8.8:53","77.88.8.1"]}
//
// С ETag (304 — без изменений). Список применяется, только если отличается от текущего;
// работающий клиент MasterDNS при этом перезапускается. Ручное сохранение списка выключает
// автообновление, чтобы сайт не затёр правку.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	resSitePath = "/api/public/masterdns/resolvers"
	resSyncTTL  = 6 * time.Hour
	resMax      = 100
)

var (
	resIPRe  = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?$`)
	resWake  = make(chan struct{}, 1)
	rsMu     sync.Mutex
	resState struct {
		At    time.Time
		Err   string
		Rev   string
		ETag  string
		Count int
	}
)

// parseResolverList — проверка и нормализация (IP → IP:53), без повторов.
func parseResolverList(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, l := range in {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if !resIPRe.MatchString(l) {
			return nil, fmt.Errorf("неверный адрес: %s", shorten(l, 40))
		}
		if !strings.Contains(l, ":") {
			l += ":53"
		}
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("список пуст")
	}
	if len(out) > resMax {
		return nil, fmt.Errorf("в списке больше %d адресов", resMax)
	}
	return out, nil
}

// fetchSiteResolvers — nil без ошибки, если на сайте ничего не изменилось (304).
func fetchSiteResolvers(etag string) ([]string, string, string, error) {
	code, b, h, err := siteCall("GET", resSitePath, "", etag, nil)
	if err != nil {
		var se *siteErr
		if errors.As(err, &se) && se.Status == 404 {
			return nil, "", "", errors.New("на сайте пока нет списка резолверов")
		}
		return nil, "", "", err
	}
	if code == 304 {
		return nil, "", etag, nil
	}
	var j struct {
		Version   int      `json:"version"`
		Rev       string   `json:"rev"`
		Resolvers []string `json:"resolvers"`
	}
	if json.Unmarshal(b, &j) != nil || j.Version != 1 {
		return nil, "", "", errors.New("сайт прислал список неизвестного формата — обновите панель")
	}
	list, err := parseResolverList(j.Resolvers)
	if err != nil {
		return nil, "", "", fmt.Errorf("список с сайта не подошёл: %v", err)
	}
	return list, j.Rev, h.Get("ETag"), nil
}

// syncResolvers — скачать и применить. force — без ETag (при включении галочки).
func syncResolvers(force bool) (string, error) {
	rsMu.Lock()
	etag := resState.ETag
	rsMu.Unlock()
	if force {
		etag = ""
	}
	list, rev, tag, err := fetchSiteResolvers(etag)
	rsMu.Lock()
	resState.At = time.Now()
	if err != nil {
		resState.Err = err.Error()
		rsMu.Unlock()
		return "", err
	}
	resState.Err, resState.ETag = "", tag
	if list == nil {
		rsMu.Unlock()
		return "Резолверы с сайта не изменились.", nil
	}
	resState.Rev, resState.Count = rev, len(list)
	rsMu.Unlock()
	if strings.Join(list, "\n") == strings.Join(currentResolvers(), "\n") {
		return fmt.Sprintf("Резолверы совпадают с сайтом (%d).", len(list)), nil
	}
	if !getSettings().ResolversAuto { // выключили, пока шёл запрос
		return "", errors.New("автообновление резолверов выключено")
	}
	mu.Lock()
	defer mu.Unlock()
	if err := writeSecret(resPath, []byte(strings.Join(list, "\n")+"\n")); err != nil {
		return "", err
	}
	log.Printf("resolvers: %d from site (rev %s)", len(list), rev)
	m := fmt.Sprintf("Резолверы обновлены с сайта (%d).", len(list))
	if pidOf("masterdns-clien") == "" {
		return m, nil
	}
	_, msg := restartAndWait()
	return m + " " + msg, nil
}

// currentResolvers — как в файле, с портом (resolvers() для показа порт 53 убирает).
func currentResolvers() []string {
	b, _ := os.ReadFile(resPath)
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && l[0] >= '0' && l[0] <= '9' {
			if !strings.Contains(l, ":") {
				l += ":53"
			}
			out = append(out, l)
		}
	}
	return out
}

func resolversLoop() {
	time.Sleep(90 * time.Second) // дать подняться интернету и туннелю
	force := false
	for {
		rsMu.Lock()
		due := time.Since(resState.At) >= resSyncTTL
		rsMu.Unlock()
		if getSettings().ResolversAuto && (due || force) {
			if m, err := syncResolvers(force); err != nil {
				log.Printf("resolvers: %v", err)
			} else if !strings.HasPrefix(m, "Резолверы с сайта не изменились") {
				log.Printf("resolvers: %s", m)
			}
		}
		force = false
		select {
		case <-time.After(10 * time.Minute):
		case <-resWake:
			force = true
		}
	}
}

func resSyncStatus() resp {
	rsMu.Lock()
	defer rsMu.Unlock()
	r := resp{"count": resState.Count, "err": resState.Err}
	if !resState.At.IsZero() {
		r["at"] = resState.At.Format("02.01 15:04")
	}
	return r
}
