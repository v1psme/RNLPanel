// Клиенты FreeTurn и qwdtt: установка и обновление бинарников с GitHub.
//
// FreeTurn — релизы апстрима hackdiaz-dev/free-turn-proxy (голые бинарники + sha256 в digest/checksums.txt).
// qwdtt — наша сборка апстримного go_client (SpaceNeuroX/proxy-turn-vk-android, GPL-3.0), выкладывается
// в релизах самой панели вместе с qwdtt-version.txt. Версии клиентов должны подходить к серверам, поэтому
// автообновления у них нет, а диапазон версий с сайта (min/maxClientVersion) соблюдается.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

const freeturnRepo = "hackdiaz-dev/free-turn-proxy"

type clientSpec struct {
	Key, Title string
	Bin        string // путь бинарника на роутере
	Proc       string // имя процесса (pidof)
}

var (
	ftSpec = clientSpec{Key: "freeturn", Title: "FreeTurn", Bin: "/opt/sbin/rn-freeturn", Proc: "rn-freeturn"}
	qwSpec = clientSpec{Key: "qwdtt", Title: "qwdtt", Bin: "/opt/sbin/rn-qwdtt", Proc: "rn-qwdtt"}
)

func (c clientSpec) verPath() string { return rnDir + "/" + c.Key + ".version" }

// installed — версия установленного клиента ("" — не установлен).
func (c clientSpec) installed() string {
	if _, err := os.Stat(c.Bin); err != nil {
		return ""
	}
	b, _ := os.ReadFile(c.verPath())
	if v := strings.TrimSpace(string(b)); v != "" {
		return v
	}
	return "установлен (версия неизвестна)"
}

func freeturnAsset() string {
	m := map[string]string{"arm64": "arm64", "arm": "armv7", "mipsle": "mipsle-softfloat", "mips": "mips-softfloat", "amd64": "amd64", "386": "386"}
	return "client-linux-" + m[runtime.GOARCH]
}

func qwdttAsset() string { return "qwdtt-client-linux-" + runtime.GOARCH }

// ---------- последние версии (кэш вместе с проверкой обновлений) ----------

type ClientUpdates struct {
	FreeTurn string `json:"freeturn,omitempty"`
	QWDTT    string `json:"qwdtt,omitempty"`
	ASIC     string `json:"asic,omitempty"`
	// XKeen и ядро xray — только показ (обновляет их сторона xkeen, не панель)
	XKeen           string   `json:"xkeen,omitempty"`
	XKeenPinned     string   `json:"xkeenPinned,omitempty"`
	Xray            string   `json:"xray,omitempty"`
	XrayPinned      string   `json:"xrayPinned,omitempty"`
	XrayVersions    []string `json:"xrayVersions,omitempty"`
	Mihomo          string   `json:"mihomo,omitempty"`
	MihomoVersions  []string `json:"mihomoVersions,omitempty"`
	Singbox         string   `json:"singbox,omitempty"`
	SingboxPinned   string   `json:"singboxPinned,omitempty"`
	SingboxVersions []string `json:"singboxVersions,omitempty"`
	MihomoPinned    string   `json:"mihomoPinned,omitempty"`
	Error           string   `json:"error,omitempty"`
}

var (
	cuMu sync.Mutex
	cu   ClientUpdates
)

// readAsset — небольшой текстовый файл из релиза (например, qwdtt-version.txt).
func readAsset(rel *release, name string) string {
	a := rel.find(name)
	if a == nil {
		return ""
	}
	r, err := fetch(a.URL)
	if err != nil {
		return ""
	}
	defer r.Body.Close()
	if r.StatusCode != 200 { // иначе текст страницы ошибки принимался за номер версии
		log.Printf("readAsset %s: HTTP %d (%s)", name, r.StatusCode, urlNoQuery(a.URL))
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 256))
	return strings.TrimSpace(string(b))
}

func checkClientUpdates() ClientUpdates {
	var u ClientUpdates
	var errs []string
	if r, err := latestRelease(freeturnRepo, freeturnAsset()); err == nil {
		u.FreeTurn = r.Tag
	} else {
		errs = append(errs, "FreeTurn: "+err.Error())
	}
	if repo != "" {
		if r, err := latestRelease(repo, qwdttAsset(), "qwdtt-version.txt"); err == nil {
			u.QWDTT = readAsset(r, "qwdtt-version.txt")
		}
		if r, err := latestRelease(repo, asicAsset()); err == nil {
			u.ASIC = r.Tag
		}
	}
	u.XKeen, u.XKeenPinned = showOnlyVersions("jameszeroX/XKeen")
	u.Xray, u.XrayPinned = showOnlyVersions("XTLS/Xray-core")
	u.XrayVersions = mirrorVersions(xrayRepo)
	u.Mihomo, u.MihomoPinned = showOnlyVersions(mhRepo)
	u.Singbox, u.SingboxPinned = showOnlyVersions(sbRepo)
	if u.SingboxVersions = mirrorVersions(sbRepo); len(u.SingboxVersions) == 0 {
		u.SingboxVersions = ghStableTagsAny(sbRepo, 6)
	}
	if u.MihomoVersions = mirrorVersions(mhRepo); len(u.MihomoVersions) == 0 {
		u.MihomoVersions = ghStableTags(mhRepo, 10)
	}
	u.Error = strings.Join(errs, "; ")
	cuMu.Lock()
	cu = u
	cuMu.Unlock()
	return u
}

func cachedClientUpdates() ClientUpdates {
	cuMu.Lock()
	defer cuMu.Unlock()
	return cu
}

// ---------- диапазон версий с сайта ----------

func siteVersionRange(key string) (min, max string) {
	devMu.Lock()
	defer devMu.Unlock()
	c := devState.cfg
	if c == nil || dev.Token == "" {
		return "", ""
	}
	if key == "freeturn" && c.FreeTurn != nil {
		if c.FreeTurn.MinClientVersion != nil {
			min = *c.FreeTurn.MinClientVersion
		}
		if c.FreeTurn.MaxClientVersion != nil {
			max = *c.FreeTurn.MaxClientVersion
		}
	}
	return
}

func versionAllowed(v, min, max string) error {
	if min != "" && semverNewer(min, v) {
		return fmt.Errorf("версия %s ниже минимальной для сервера (%s)", v, min)
	}
	if max != "" && semverNewer(v, max) {
		return fmt.Errorf("версия %s новее, чем поддерживает сервер (до %s) — подождите обновления сервера", v, max)
	}
	return nil
}

// ---------- установка ----------

// installClient скачивает последний бинарник, проверяет sha256 и запуск на этом роутере, заменяет атомарно.
func installClient(c clientSpec) (string, error) {
	setPhase("check", 0)
	defer setPhase("", 0)
	var rel *release
	var err error
	var assetName, ver string
	switch c.Key {
	case "freeturn":
		if rel, err = latestRelease(freeturnRepo, freeturnAsset()); err != nil {
			return "", err
		}
		assetName, ver = freeturnAsset(), rel.Tag
	case "qwdtt":
		if repo == "" {
			return "", errors.New("в этой сборке панели не задан репозиторий")
		}
		if rel, err = latestRelease(repo, qwdttAsset(), "qwdtt-version.txt"); err != nil {
			return "", err
		}
		assetName, ver = qwdttAsset(), readAsset(rel, "qwdtt-version.txt")
		if ver == "" {
			return "", fmt.Errorf("в релизе панели %s ещё нет сборки qwdtt", rel.Tag)
		}
	case "asic":
		if repo == "" {
			return "", errors.New("в этой сборке панели не задан репозиторий")
		}
		if rel, err = latestRelease(repo, asicAsset()); err != nil {
			return "", err
		}
		assetName, ver = asicAsset(), rel.Tag
	default:
		return "", errors.New("неизвестный клиент")
	}
	min, max := siteVersionRange(c.Key)
	if err := versionAllowed(ver, min, max); err != nil {
		return "", err
	}
	if cur := c.installed(); cur == ver {
		return c.Title + " уже последней версии (" + ver + ").", nil
	}
	a := rel.find(assetName)
	if a == nil {
		return "", fmt.Errorf("в релизе %s нет сборки для этого роутера (%s)", rel.Tag, assetName)
	}
	tmp := c.Bin + ".new"
	if err := fetchAndCheck(rel, a, tmp); err != nil {
		// старые MIPS (MT7628 / 24KEc): сборки на новом Go там падают — пробуем сборку «-old» на старом Go
		old := oldBuild(rel, c, assetName)
		if old == nil {
			return "", err
		}
		log.Printf("%s: %s не запускается (%v), пробую %s", c.Key, assetName, err, old.Name)
		if err2 := fetchAndCheck(rel, old, tmp); err2 != nil {
			return "", fmt.Errorf("%v; сборка для старых роутеров тоже не подошла: %v", err, err2)
		}
	}
	wasRunning := pidOf(c.Proc) != ""
	if err := os.Rename(tmp, c.Bin); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := writeSecret(c.verPath(), []byte(ver+"\n")); err != nil {
		log.Printf("%s version file: %v", c.Key, err)
	}
	msg := c.Title + " " + ver + " установлен (" + rel.Source + ")."
	if wasRunning {
		exec.Command("killall", c.Proc).Run() // служба клиента перезапустит его уже новым бинарником
		msg += " Клиент перезапускается."
	}
	log.Print(msg)
	return msg, nil
}

// runsHere — бинарник запускается на этом роутере (не «exec format error»). У клиентов нет -version,
// поэтому достаточно, что -h отработал и процесс завершился сам.
func runsHere(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-h")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return errors.New("скачанный клиент не завершился за 10 с — не установлен")
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(out) > 0 {
			return nil // справка вывелась, код возврата у -h бывает ненулевым
		}
		return errors.New("скачанный клиент не запускается на этом роутере: " + err.Error())
	}
	return nil
}

func removeClient(c clientSpec) (string, error) {
	if pidOf(c.Proc) != "" {
		return "", errors.New("сначала остановите " + c.Title)
	}
	os.Remove(c.Bin)
	os.Remove(c.verPath())
	return c.Title + " удалён.", nil
}

func clientsStatus() resp {
	u := cachedClientUpdates()
	one := func(c clientSpec, latest string) resp {
		inst := c.installed()
		min, max := siteVersionRange(c.Key)
		r := resp{"installed": inst, "latest": latest, "running": pidOf(c.Proc) != ""}
		if latest != "" && inst != latest {
			if err := versionAllowed(latest, min, max); err != nil {
				r["blocked"] = err.Error()
			} else {
				r["new"] = true
			}
		}
		return r
	}
	return resp{"freeturn": one(ftSpec, u.FreeTurn), "qwdtt": one(qwSpec, u.QWDTT), "asic": one(asicSpec, u.ASIC), "error": u.Error}
}

// showOnlyVersions — последняя и одобренная (pinned) версии из зеркала; без привязки — последняя с GitHub.
func showOnlyVersions(r string) (latest, pinned string) {
	if _, m, err := mirrorManifest(); err == nil {
		for _, t := range m {
			if t.toolIs(r) {
				if len(t.Pinned) > 0 {
					pinned = t.Pinned[len(t.Pinned)-1]
				}
				return t.Latest, pinned
			}
		}
	}
	if rel, err := ghLatestRelease(r); err == nil {
		return rel.Tag, ""
	}
	return "", ""
}

// fetchAndCheck — скачать ассет с проверкой sha256 в tmp и убедиться, что он запускается здесь.
func fetchAndCheck(rel *release, a *asset, tmp string) error {
	sum, err := rel.sum(a)
	if err != nil {
		return err
	}
	err = download(a, sum, func(r io.Reader) error {
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(f, r)
		return err
	})
	if err == nil {
		err = runsHere(tmp)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// oldBuild — сборка «<имя>-old» (qwdtt на старом Go для MIPS без новых возможностей ядра/CPU).
// Если её нет в зеркале — тот же релиз панели с GitHub.
func oldBuild(rel *release, c clientSpec, name string) *asset {
	if c.Key != "qwdtt" || (runtime.GOARCH != "mipsle" && runtime.GOARCH != "mips") {
		return nil
	}
	if a := rel.find(name + "-old"); a != nil {
		return a
	}
	if gr, err := ghReleaseByTag(repo, rel.Tag); err == nil {
		if a := gr.find(name + "-old"); a != nil {
			*rel = *gr // контрольная сумма берётся из того же релиза
			return rel.find(name + "-old")
		}
	}
	return nil
}
