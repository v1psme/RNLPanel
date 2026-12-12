package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestCronState(t *testing.T) {
	tab := "*/10 * * * * /opt/sbin/xkeen-watchdog.sh\n#off-03.12 */10 * * * * /opt/sbin/freeturn-watchdog.sh\n* * * * * /opt/sbin/proxy-watchdog.sh\n"
	for p, want := range map[string]string{"/opt/sbin/xkeen-watchdog.sh": "active", "/opt/sbin/freeturn-watchdog.sh": "off", "/opt/sbin/tunnel-probe.sh": "absent"} {
		if got := cronState(tab, p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
}

func TestXrayStatusNoSecrets(t *testing.T) {
	d := t.TempDir()
	xrayConfs = d
	os.WriteFile(d+"/03_inbounds.json", []byte(`{"inbounds":[{"port":1181,"protocol":"tunnel","tag":"redirect"},{"port":1080,"listen":"127.0.0.1","protocol":"socks","tag":"socks"}]}`), 0600)
	os.WriteFile(d+"/04_outbounds.json", []byte(`{"outbounds":[{"tag":"VLESS #1 CDN","protocol":"vless","settings":{"vnext":[{"address":"188.72.112.1","port":443,"users":[{"id":"SECRET-UUID"}]}]},
	 "streamSettings":{"network":"xhttp","tlsSettings":{"serverName":"cdn.example"},"xhttpSettings":{"host":"cdn.example"}}},{"tag":"direct","protocol":"freedom"}]}`), 0600)
	ins, outs := readXray()
	if xraySocks(ins) != "127.0.0.1:1080" {
		t.Errorf("socks %q", xraySocks(ins))
	}
	if len(outs) != 2 || outs[0].Settings.Vnext[0].Address != "188.72.112.1" || outs[0].Stream.Network != "xhttp" {
		t.Errorf("outs %+v", outs)
	}
	b, _ := json.Marshal(XOutbound{Tag: outs[0].Tag, Address: outs[0].Settings.Vnext[0].Address})
	if strings.Contains(string(b), "SECRET") {
		t.Error("id leaked")
	}
}
