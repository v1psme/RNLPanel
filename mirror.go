// Зеркало бинарников на сайте подписки: https://<site>/dl/manifest.json и /dl/<tool>/<tag>/<file>.
//
// Привязанная панель берёт версии и файлы оттуда (тот же Bearer-токен, что и для /api/device/*),
// sha256 — из манифеста (сайт сверил его с апстримом). Если роутер не привязан, зеркало недоступно
// или в нём нет нужной сборки — как раньше, GitHub. Версия «latest» в зеркале может быть закреплённой
// (pinned) — это одобренная для серверов версия, её и ставим.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type mirrorFile struct {
	Name     string `json:"name"`
	Arch     string `json:"arch"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	Verified bool   `json:"verified"`
}

type mirrorTool struct {
	Repo     string                  `json:"repo"`
	Aliases  []string                `json:"aliases"` // прежние имена репозитория
	Latest   string                  `json:"latest"`
	Pinned   []string                `json:"pinned"`
	Versions map[string][]mirrorFile `json:"versions"`
}

var (
	mfMu   sync.Mutex
	mfAt   time.Time
	mfBase string
	mfTok  string
	mfData map[string]mirrorTool
	mfErr  error
)

const mirrorTTL = 10 * time.Minute

// mirrorAuth — адрес зеркала и токен; пусто, если роутер не привязан.
func mirrorAuth() (base, token, id string) {
	devMu.Lock()
	defer devMu.Unlock()
	if dev.Token == "" {
		return "", "", ""
	}
	s := dev.Site
	if s == "" {
		s = defaultSite
	}
	return strings.TrimRight(s, "/") + "/dl/", dev.Token, dev.ID
}

// mirrorInvalidate — забыть манифест зеркала: следующий запрос возьмёт свежий (проверка по кнопке,
// установка и обновление компонентов не должны идти по списку версий 10-минутной давности).
func mirrorInvalidate() {
	mfMu.Lock()
	mfAt = time.Time{}
	mfMu.Unlock()
}

func mirrorManifest() (string, map[string]mirrorTool, error) {
	base, tok, _ := mirrorAuth()
	if tok == "" {
		return "", nil, fmt.Errorf("роутер не привязан")
	}
	mfMu.Lock()
	defer mfMu.Unlock()
	if mfBase == base && mfTok == tok && time.Since(mfAt) < mirrorTTL {
		return mfBase, mfData, mfErr
	}
	mfBase, mfTok, mfAt, mfData, mfErr = base, tok, time.Now(), nil, nil
	r, err := fetch(base + "manifest.json")
	if err != nil {
		mfErr = err
		return base, nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		mfErr = fmt.Errorf("зеркало ответило %d", r.StatusCode)
		return base, nil, mfErr
	}
	var m map[string]mirrorTool
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&m); err != nil {
		mfErr = fmt.Errorf("манифест зеркала: %v", err)
		return base, nil, mfErr
	}
	mfData = m
	return base, m, nil
}

// mirrorRelease — релиз репозитория r из зеркала; nil, если зеркала нет или в нём нет всех нужных файлов.
func mirrorRelease(r string, need []string) *release {
	if isOwnRepo(r) { // без подписи релиз своего репозитория не установить — такое зеркало пропускаем
		need = append(append([]string{}, need...), "SHA256SUMS", "SHA256SUMS.sig")
	}
	base, m, err := mirrorManifest()
	if err != nil {
		return nil
	}
	for name, t := range m {
		if !t.toolIs(r) || t.Latest == "" {
			continue
		}
		rel := &release{Tag: t.Latest, Source: "зеркало", Repo: r}
		for _, f := range t.Versions[t.Latest] {
			if len(f.SHA256) != 64 {
				continue
			}
			rel.Assets = append(rel.Assets, asset{
				Name: f.Name, Size: f.Size, Digest: "sha256:" + f.SHA256,
				URL: base + url.PathEscape(name) + "/" + url.PathEscape(t.Latest) + "/" + url.PathEscape(f.Name),
			})
		}
		for _, n := range need {
			if rel.find(n) == nil {
				logOnce("mirror-miss:"+name+t.Latest+n, "mirror: %s %s has no %s, using GitHub", name, t.Latest, n)
				return nil
			}
		}
		return rel
	}
	return nil
}

// fetch — GET с User-Agent панели; к адресам зеркала добавляется токен устройства.
func fetch(u string) (*http.Response, error) {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "RNKeenPanel/"+version)
	if base, tok, id := mirrorAuth(); tok != "" && strings.HasPrefix(u, base) {
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("X-Device-Id", id)
	}
	return gh.Do(req)
}

// latestRelease — последний релиз: из зеркала, если роутер привязан и там есть все файлы need,
// иначе с GitHub.
func latestRelease(r string, need ...string) (*release, error) {
	if rel := mirrorRelease(r, need); rel != nil {
		return rel, nil
	}
	return ghLatestRelease(r)
}

// repoAliases — прежние имена репозиториев (GitHub перенаправляет их на новые).
var repoAliases = map[string]string{
	"v1psme/rnkeenpanel":  "v1psme/rnlpanel",
	"v1psme/masterdns-ui": "v1psme/rnlpanel",
}

func canonRepo(r string) string {
	r = strings.ToLower(strings.TrimSpace(r))
	if a, ok := repoAliases[r]; ok {
		return a
	}
	return r
}

// sameRepo — один и тот же репозиторий с учётом переименований.
func sameRepo(a, b string) bool { return canonRepo(a) == canonRepo(b) }

// toolIs — запись зеркала относится к репозиторию r (по имени, прежним именам из манифеста или repoAliases).
func (t mirrorTool) toolIs(r string) bool {
	if sameRepo(t.Repo, r) {
		return true
	}
	for _, a := range t.Aliases {
		if sameRepo(a, r) {
			return true
		}
	}
	return false
}

var (
	onceMu   sync.Mutex
	onceSeen = map[string]bool{}
)

// logOnce — сообщение в журнал один раз за запуск панели (повторяющиеся проверки не засоряют журнал).
func logOnce(key, f string, a ...any) {
	onceMu.Lock()
	seen := onceSeen[key]
	onceSeen[key] = true
	onceMu.Unlock()
	if !seen {
		log.Printf(f, a...)
	}
}
