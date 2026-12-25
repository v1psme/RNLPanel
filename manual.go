// Ручной ввод данных подписки для FreeTurn и qwdtt (MasterDNS — /api/link в main.go).
//
// Ссылки — как их показывает личный кабинет:
//   - FreeTurn: freeturn://<base64url JSON> по одной на локацию (v, provider, peer, …, name, mtu, wg;
//     поле vk — только в старых ссылках, с 12.12 сайт его не кладёт);
//   - qwdtt:    qwdtt://config?name=…&pass=…&peer=…&workers=…&mode=…&auth=teams (vk=… — только в старых ссылках)
//
// Ссылки содержат секреты (ключ WireGuard, пароль): хранятся в rnDir/manual-links.json (0600) и наружу
// не отдаются — в статусе только имя, адрес сервера и счётчики. Ручной ввод отключает обновление этого
// канала с сайта (как для MasterDNS); «Брать с сайта» возвращает его.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

var manualPath = func() string { return rnDir + "/manual-links.json" }

type manualLinks struct {
	FreeTurn []string `json:"freeturn,omitempty"`
	QWDTT    string   `json:"qwdtt,omitempty"`
}

var mlMu sync.Mutex

func loadManual() manualLinks {
	var m manualLinks
	if b, err := os.ReadFile(manualPath()); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

func saveManual(m manualLinks) error {
	b, _ := json.MarshalIndent(m, "", " ")
	return writeSecret(manualPath(), b)
}

// FreeTurnLink — разобранная ссылка FreeTurn (секретные поля не выводятся).
type FreeTurnLink struct {
	V        int    `json:"v"`
	Provider string `json:"provider"`
	Peer     string `json:"peer"`
	Name     string `json:"name"`
	VK       string `json:"vk,omitempty"`
	WG       string `json:"wg,omitempty"`
	// параметры клиента из ссылки сайта
	Transport string `json:"transport,omitempty"`
	Mode      string `json:"mode,omitempty"`
	N         int    `json:"n,omitempty"`
	SPC       int    `json:"spc,omitempty"`
	DNS       string `json:"dns,omitempty"`
	CID       string `json:"cid,omitempty"`
	MTU       int    `json:"mtu,omitempty"`
}

func parseFreeTurnLink(l string) (FreeTurnLink, error) {
	var f FreeTurnLink
	l = strings.TrimSpace(l)
	if !strings.HasPrefix(l, "freeturn://") {
		return f, errors.New("ссылка FreeTurn должна начинаться с freeturn://")
	}
	b64 := strings.TrimRight(strings.TrimPrefix(l, "freeturn://"), "=")
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(b64)
	}
	if err != nil || json.Unmarshal(raw, &f) != nil {
		return f, errors.New("ссылка FreeTurn повреждена или обрезана — скопируйте целиком")
	}
	if _, _, err := net.SplitHostPort(f.Peer); err != nil || f.Name == "" {
		return f, errors.New("в ссылке FreeTurn нет сервера (peer) или названия")
	}
	if f.WG == "" {
		return f, errors.New("в ссылке FreeTurn нет настроек WireGuard")
	}
	return f, nil
}

// QWDTTLink — разобранная ссылка qwdtt.
type QWDTTLink struct {
	Name, Peer, Pass, Workers, Mode string
	Auth                            string // "teams" — гость VK Teams, хэши звонков VK не нужны
	VK                              []string
}

func parseQWDTTLink(l string) (QWDTTLink, error) {
	var q QWDTTLink
	l = strings.TrimSpace(l)
	u, err := url.Parse(l)
	if err != nil || u.Scheme != "qwdtt" {
		return q, errors.New("ссылка qwdtt должна начинаться с qwdtt://")
	}
	v := u.Query()
	q.Name, q.Peer, q.Pass, q.Workers, q.Mode = v.Get("name"), v.Get("peer"), v.Get("pass"), v.Get("workers"), v.Get("mode")
	if q.Workers != "" {
		if n, err := strconv.Atoi(q.Workers); err != nil || n < 0 || n > 64 {
			return q, errors.New("в ссылке qwdtt workers — число от 0 до 64")
		}
	}
	q.Auth = strings.ToLower(strings.TrimSpace(v.Get("auth")))
	if q.Auth != "" && !qwdttAuthOK.MatchString(q.Auth) {
		return q, errors.New("в ссылке qwdtt неизвестный способ входа auth=" + q.Auth)
	}
	for _, h := range strings.Split(v.Get("vk"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			q.VK = append(q.VK, h)
		}
	}
	if q.Peer == "" || q.Pass == "" {
		return q, errors.New("в ссылке qwdtt нет сервера (peer) или пароля — скопируйте целиком")
	}
	return q, nil
}

var qwdttAuthOK = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,15}$`)

// qwdttAuthArgs — ключи клиента qwdtt для способа входа из ссылки: auth=teams → -vk-auth teams.
func qwdttAuthArgs(q QWDTTLink) []string {
	if q.Auth == "" {
		return nil
	}
	return []string{"-vk-auth", q.Auth}
}

// vkCount — сколько ссылок в поле через запятую (пустое поле — 0).
func vkCount(s string) int {
	n := 0
	for _, x := range strings.Split(s, ",") {
		if strings.TrimSpace(x) != "" {
			n++
		}
	}
	return n
}

// setManual — сохранить ручные ссылки сервиса (text — по одной в строке); пустой text — ошибка.
func setManual(service, text string) (string, error) {
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return "", errors.New("вставьте ссылку")
	}
	mlMu.Lock()
	defer mlMu.Unlock()
	m := loadManual()
	var msg string
	switch service {
	case "freeturn":
		var names []string
		for i, l := range lines {
			f, err := parseFreeTurnLink(l)
			if err != nil {
				return "", fmt.Errorf("строка %d: %v", i+1, err)
			}
			names = append(names, f.Name)
		}
		m.FreeTurn = lines
		msg = fmt.Sprintf("Сохранено ссылок FreeTurn: %d (%s).", len(lines), strings.Join(names, ", "))
	case "qwdtt":
		if len(lines) != 1 {
			return "", errors.New("нужна одна ссылка qwdtt")
		}
		q, err := parseQWDTTLink(lines[0])
		if err != nil {
			return "", err
		}
		m.QWDTT = lines[0]
		msg = "Ссылка qwdtt сохранена (" + firstNonEmpty(q.Name, q.Peer) + ")."
	default:
		return "", errors.New("неизвестный сервис")
	}
	if err := saveManual(m); err != nil {
		return "", err
	}
	markManual(service)
	if isPaired() {
		msg += " Обновление этого канала с сайта отключено — вернуть можно кнопкой «Брать с сайта»."
	}
	return msg + " Подключение через Keenetic появится в следующей версии панели.", nil
}

// clearManual — убрать ручные ссылки и снова брать канал с сайта.
func clearManual(service string) error {
	mlMu.Lock()
	m := loadManual()
	switch service {
	case "freeturn":
		m.FreeTurn = nil
	case "qwdtt":
		m.QWDTT = ""
	default:
		mlMu.Unlock()
		return errors.New("неизвестный сервис")
	}
	err := saveManual(m)
	mlMu.Unlock()
	devMu.Lock()
	delete(dev.Manual, service)
	dev.ETag = ""
	saveDevice()
	devMu.Unlock()
	return err
}

func isPaired() bool {
	devMu.Lock()
	defer devMu.Unlock()
	return dev.Token != ""
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// manualStatus — для панели: что введено вручную (без паролей, ключей и ссылок VK).
func manualStatus() resp {
	mlMu.Lock()
	m := loadManual()
	mlMu.Unlock()
	r := resp{}
	var ft []resp
	for _, l := range m.FreeTurn {
		if f, err := parseFreeTurnLink(l); err == nil {
			ft = append(ft, resp{"name": f.Name, "peer": f.Peer, "provider": f.Provider, "vkLinks": vkCount(f.VK)})
		}
	}
	if len(ft) > 0 {
		r["freeturn"] = ft
	}
	if m.QWDTT != "" {
		if q, err := parseQWDTTLink(m.QWDTT); err == nil {
			r["qwdtt"] = resp{"name": q.Name, "peer": q.Peer, "workers": q.Workers, "mode": q.Mode, "auth": q.Auth, "vkLinks": len(q.VK)}
		}
	}
	r["manualFreeturn"], r["manualQwdtt"] = isManual("freeturn"), isManual("qwdtt")
	return r
}
