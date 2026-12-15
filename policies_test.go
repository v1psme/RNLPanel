package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const testRC = `ip policy Policy0
    description wg0
    permit global Proxy2
    permit global Wireguard2
    no permit global Proxy0
    no permit global ISP
!
ip policy xkeen
    description xkeen
    permit global Wireguard9
    no permit global Proxy2
!
interface Proxy3
    description "Mihomo: \xd0\xa1\xd0\xbf\xd0\xb1"
!
ip hotspot
    policy Home permit
    host 78:df:72:12:f7:7d permit
    host 78:df:72:12:f7:7d policy Policy0
    host aa:bb:cc:dd:ee:ff policy xkeen
!
`

const testHS = `
             host: 
                  mac: 90:e4:68:88:e7:cc
                  via: 90:e4:68:88:e7:cc
                   ip: 192.168.98.118
             hostname: 
                 name: TV_ZAL

            interface: 
                       id: Bridge0
                     name: Home
              description: Home network

               policy: Policy0
               active: yes

             host: 
                  mac: b8:87:6e:aa:68:25
                   ip: 192.168.98.155
             hostname: phone
                 name: 
            interface: 
                     name: Home
               active: no
`

func TestParsePolicies(t *testing.T) {
	pols, hosts := parsePolicies(testRC)
	if len(pols) != 2 || pols[0].Desc != "wg0" || len(pols[0].Permits) != 2 || pols[0].Permits[1] != "Wireguard2" || len(pols[0].All) != 4 || pols[0].Hosts != 1 {
		t.Fatalf("%+v", pols)
	}
	if !pols[1].Protected || pols[0].Protected || isProtectedPolicy("xkeen", "") || !isProtectedPolicy("Policy7", "XKeen") {
		t.Fatal("protected")
	}
	if hosts["78:df:72:12:f7:7d"] != "Policy0" {
		t.Fatal(hosts)
	}
	if d := ifaceDescs(testRC)["Proxy3"]; d != "Mihomo: Спб" {
		t.Fatal(d)
	}
}

func TestParseHotspot(t *testing.T) {
	h := parseHotspot(testHS)
	if len(h) != 2 || h[0].Name != "TV_ZAL" || h[0].IP != "192.168.98.118" || h[0].Policy != "Policy0" || !h[0].Active {
		t.Fatalf("%+v", h)
	}
	if h[1].Name != "" || h[1].Hostname != "phone" || h[1].Active {
		t.Fatalf("%+v", h[1])
	}
}

func TestServiceIfaces(t *testing.T) {
	pols := []PolicyInfo{{Name: "Policy5", Desc: "xkeen", Permits: []string{"Wireguard9"}, Protected: true}, {Name: "Policy0", Permits: []string{"Proxy1"}}}
	m := serviceIfaces(pols, map[string]string{"Wireguard9": "4xKeen", "Proxy1": "xkeenSock5", "Wireguard0": "central"})
	if m["Wireguard9"] == "" || m["Proxy1"] == "" || m["Wireguard0"] != "" {
		t.Fatal(m)
	}
}

func TestPolicyEmptyPermitsNotNull(t *testing.T) {
	pols, _ := parsePolicies("ip policy Policy1\n    description \"Empty\"\n!\n")
	if len(pols) != 1 || pols[0].Permits == nil || pols[0].All == nil {
		t.Fatal(pols)
	}
	b, _ := json.Marshal(pols[0])
	if strings.Contains(string(b), "null") {
		t.Fatal(string(b))
	}
}
