package main

// Подпись релизов панели. CI подписывает SHA256SUMS ключом ed25519 (секрет репозитория
// RNL_SIGNING_KEY), подпись — SHA256SUMS.sig (base64). Для файлов своего репозитория
// (панель, модуль ASIC, qwdtt, сторожа) контрольная сумма берётся только из подписанного
// SHA256SUMS, откуда бы ни скачивался релиз: взломанное зеркало не подсунет свой файл
// вместе со своей суммой.

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"strings"
)

const releasePubKey = "GAgNzcWQ9Rukl9c2hcW7JLBROOAA61q+H7DcfHxaEEI="

var releasePub = releasePubKey // var: тесты подставляют свой ключ

const ownRepo = "v1psme/RNLPanel"

func isOwnRepo(r string) bool {
	return r != "" && (sameRepo(r, ownRepo) || (repo != "" && sameRepo(r, repo)))
}

// verifySums — проверить подпись и вернуть содержимое SHA256SUMS.
func verifySums(sums, sig []byte) error {
	pub, err := base64.StdEncoding.DecodeString(releasePub)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("в панели нет ключа проверки релизов")
	}
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), sums, s) {
		return errors.New("подпись SHA256SUMS не совпала — релиз не установлен")
	}
	return nil
}

func (r *release) fetchSmall(name string) ([]byte, error) {
	a := r.find(name)
	if a == nil {
		return nil, errors.New("в релизе " + r.Tag + " нет " + name)
	}
	resp, err := fetch(a.URL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("не удалось скачать " + name)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// signedSum — sha256 файла из подписанного SHA256SUMS.
func (r *release) signedSum(name string) (string, error) {
	sums, err := r.fetchSmall("SHA256SUMS")
	if err != nil {
		return "", err
	}
	sig, err := r.fetchSmall("SHA256SUMS.sig")
	if err != nil {
		return "", errors.New("релиз " + r.Tag + " не подписан — не устанавливаю")
	}
	if err := verifySums(sums, sig); err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(sums), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name && wdSumRe.MatchString(strings.ToLower(f[0])) {
			return strings.ToLower(f[0]), nil
		}
	}
	return "", errors.New("в подписанном SHA256SUMS нет " + name)
}
