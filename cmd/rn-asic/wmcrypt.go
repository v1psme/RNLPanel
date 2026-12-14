package main

// Шифрованный API Whatsminer (v2.0.x) для команд управления. Порядок (как в документации MicroBT):
//  1. {"cmd":"get_token"} → time, salt, newsalt
//  2. key = md5crypt(пароль admin, salt) (часть после последнего «$»); ключ AES-256 = sha256(key)
//  3. sign = md5crypt(key+time, newsalt) (часть после «$»); добавляется в команду как "token"
//  4. команда шифруется AES-256-ECB (дополнение нулями до 16 байт), base64: {"enc":1,"data":"…"}
//  5. ответ {"enc":"…"} расшифровывается тем же ключом.
// Включить запись по API на ASIC нужно в WhatsMinerTool (по умолчанию у многих включено).

import (
	"bytes"
	"crypto/aes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const wmDefaultUser, wmDefaultPass = "admin", "admin"

const md5itoa = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// md5crypt — классический $1$ (FreeBSD MD5 crypt). Возвращает «$1$salt$hash».
func md5crypt(pw, salt string) string {
	if len(salt) > 8 {
		salt = salt[:8]
	}
	const magic = "$1$"
	p, s := []byte(pw), []byte(salt)
	alt := md5.New()
	alt.Write(p)
	alt.Write(s)
	alt.Write(p)
	altSum := alt.Sum(nil)
	h := md5.New()
	h.Write(p)
	h.Write([]byte(magic))
	h.Write(s)
	for i := len(p); i > 0; i -= 16 {
		n := i
		if n > 16 {
			n = 16
		}
		h.Write(altSum[:n])
	}
	for i := len(p); i > 0; i >>= 1 {
		if i&1 == 1 {
			h.Write([]byte{0})
		} else {
			h.Write(p[:1])
		}
	}
	sum := h.Sum(nil)
	for i := 0; i < 1000; i++ {
		x := md5.New()
		if i&1 == 1 {
			x.Write(p)
		} else {
			x.Write(sum)
		}
		if i%3 != 0 {
			x.Write(s)
		}
		if i%7 != 0 {
			x.Write(p)
		}
		if i&1 == 1 {
			x.Write(sum)
		} else {
			x.Write(p)
		}
		sum = x.Sum(nil)
	}
	var out []byte
	enc := func(a, b, c byte, n int) {
		v := uint(a)<<16 | uint(b)<<8 | uint(c)
		for ; n > 0; n-- {
			out = append(out, md5itoa[v&0x3f])
			v >>= 6
		}
	}
	enc(sum[0], sum[6], sum[12], 4)
	enc(sum[1], sum[7], sum[13], 4)
	enc(sum[2], sum[8], sum[14], 4)
	enc(sum[3], sum[9], sum[15], 4)
	enc(sum[4], sum[10], sum[5], 4)
	enc(0, 0, sum[11], 2)
	return magic + salt + "$" + string(out)
}

func cryptTail(s string) string { return s[strings.LastIndex(s, "$")+1:] }

type wmSession struct {
	key  []byte // AES-256
	sign string
}

func wmLogin(ip, pass string) (*wmSession, error) {
	r, err := wmCmd(ip, map[string]any{"cmd": "get_token"})
	if err != nil {
		return nil, err
	}
	m := wmMsg(r)
	if m == nil {
		return nil, fmt.Errorf("Whatsminer не выдал токен: %v", r["Msg"])
	}
	tm, salt, newsalt := str(m["time"]), str(m["salt"]), str(m["newsalt"])
	if salt == "" || newsalt == "" {
		return nil, errors.New("Whatsminer не выдал соль")
	}
	key := cryptTail(md5crypt(pass, salt))
	k := sha256.Sum256([]byte(key))
	return &wmSession{key: k[:], sign: cryptTail(md5crypt(key+tm, newsalt))}, nil
}

func aesECB(key, data []byte, decrypt bool) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(data)%16 != 0 {
		return nil, errors.New("длина не кратна 16")
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += 16 {
		if decrypt {
			b.Decrypt(out[i:i+16], data[i:i+16])
		} else {
			b.Encrypt(out[i:i+16], data[i:i+16])
		}
	}
	return out, nil
}

// wmEncCmd — зашифрованная команда управления; ответ — расшифрованный JSON.
func wmEncCmd(ip, pass string, cmd map[string]any) (map[string]any, error) {
	s, err := wmLogin(ip, pass)
	if err != nil {
		return nil, err
	}
	cmd["token"] = s.sign
	plain, _ := json.Marshal(cmd)
	if pad := len(plain) % 16; pad != 0 {
		plain = append(plain, bytes.Repeat([]byte{0}, 16-pad)...)
	}
	ct, err := aesECB(s.key, plain, false)
	if err != nil {
		return nil, err
	}
	req, _ := json.Marshal(map[string]any{"enc": 1, "data": base64.StdEncoding.EncodeToString(ct)})
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "4028"), 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	raw, _ := io.ReadAll(io.LimitReader(c, 1<<20))
	var env map[string]any
	if err := json.Unmarshal(bytes.TrimRight(raw, "\x00 \r\n"), &env); err != nil {
		return nil, fmt.Errorf("ответ Whatsminer не разобран: %v", err)
	}
	enc, ok := env["enc"].(string)
	if !ok { // ошибка приходит открытым текстом (неверный пароль, запись по API выключена)
		return env, wmErr(env)
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, err
	}
	pt, err := aesECB(s.key, b, true)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(bytes.TrimRight(pt, "\x00"), &out); err != nil {
		return nil, fmt.Errorf("ответ не расшифрован — проверьте пароль admin: %v", err)
	}
	return out, wmErr(out)
}

func wmErr(m map[string]any) error {
	if str(m["STATUS"]) == "E" {
		code := int(num(m["Code"]))
		msg := str(m["Msg"])
		switch code {
		case 23, 132, 135, 136:
			return fmt.Errorf("%w (Whatsminer: %s)", errAuth, msg)
		case 45:
			return errWMNoWrite
		}
		if strings.Contains(strings.ToLower(msg), "password") {
			return fmt.Errorf("Whatsminer просит сменить пароль: %s — смените его в WhatsMinerTool и впишите новый в «Данные входа»", msg)
		}
		return fmt.Errorf("Whatsminer: %s (код %d)", msg, code)
	}
	return nil
}

// wmSetPower: on — power_on, off — power_off (майнинг останавливается, плата управления работает).
func wmSetPower(ip, pass string, on bool) error {
	cmd := map[string]any{"cmd": "power_off", "respbefore": "true"}
	if on {
		cmd = map[string]any{"cmd": "power_on"}
	}
	_, err := wmEncCmd(ip, pass, cmd)
	return err
}

var errWMNoWrite = errors.New("на Whatsminer выключена запись по API — WhatsMinerTool: Remote Ctrl → Miner API Switch → Enable (прошивка требует сначала сменить стандартный пароль admin; новый пароль впишите в «Данные входа»)")

// wmApply: on / off / low / normal / high.
func wmApply(ip, pass, action string) error {
	switch action {
	case "on", "off":
		return wmSetPower(ip, pass, action == "on")
	case "low", "normal", "high":
		_, err := wmEncCmd(ip, pass, map[string]any{"cmd": "set_" + action + "_power"})
		return err
	}
	return errors.New("неизвестное действие для Whatsminer")
}
