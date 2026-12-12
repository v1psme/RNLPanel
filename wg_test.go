package main

import (
	"strings"
	"testing"
)

const testWGConf = `[Interface]
MTU = 1280
PrivateKey = aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=
Address = 10.66.0.1/32
DNS = 1.1.1.1

[Peer]
PublicKey = d29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGU=
AllowedIPs = 0.0.0.0/0
Endpoint = 127.0.0.1:9102
PersistentKeepalive = 25
`

func TestParseWGConf(t *testing.T) {
	c, err := parseWGConf(testWGConf)
	if err != nil || c.Address != "10.66.0.1" || c.MTU != 1280 || c.Keepalive != 25 || !strings.HasPrefix(c.PublicKey, "d29y") {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := parseWGConf("[Interface]\nAddress = 10.0.0.1/32\n"); err == nil {
		t.Fatal("no keys accepted")
	}
	if r := redactKeys("bad key aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28= here"); strings.Contains(r, "aGVs") {
		t.Fatal(r)
	}
}

func TestParseWGs(t *testing.T) {
	rc := `interface Wireguard1
    description "RN qwdtt RedNet-amster"
    ip address 10.66.0.1 255.255.255.255
    wireguard peer d29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGU=
        endpoint 127.0.0.1:9102
        keepalive-interval 25
    !
    up
!
interface Wireguard3
!
`
	l := parseWGs(rc)
	if len(l) != 2 || l[0].Desc != "RN qwdtt RedNet-amster" || l[0].Endpoint != "127.0.0.1:9102" || len(l[0].Peers) != 1 || l[0].Address != "10.66.0.1" {
		t.Fatalf("%+v", l)
	}
	if freeWGName(l) != "Wireguard0" {
		t.Fatal(freeWGName(l))
	}
}

func TestQWEnv(t *testing.T) {
	e := qwEnv(QWDTTLink{Peer: "cdn02.vkname.com", Pass: "a'b$c", Workers: "18", Auth: "teams"}, qwState{})
	if !strings.Contains(e, `PASS='a'\''b$c'`) || !strings.Contains(e, "PEER='cdn02.vkname.com:56000'") || !strings.Contains(e, "N=18") || !strings.Contains(e, "AUTH='teams'") {
		t.Fatal(e)
	}
	if !strings.Contains(e, "CAP='auto'") || !strings.Contains(e, "OBFS='audio'") || !strings.Contains(e, "TT=''") {
		t.Fatal(e)
	}
	e = qwEnv(QWDTTLink{Peer: "x.example:5000", Pass: "p", VK: []string{"h1", "h2"}}, qwState{Workers: 4, PassOver: "new", TurnTr: "tcp"})
	if !strings.Contains(e, "PEER='x.example:5000'") || !strings.Contains(e, "AUTH='anonymous'") || !strings.Contains(e, "VK='h1,h2'") || !strings.Contains(e, "N=4") || !strings.Contains(e, "PASS='new'") || !strings.Contains(e, "TT='tcp'") {
		t.Fatal(e)
	}
}
