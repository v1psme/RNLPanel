package main

import (
	"strings"
	"testing"
)

func TestXrayWhy(t *testing.T) {
	out := `2026/12/25 18:28:32.182221 [Info] infra/conf/serial: Reading config: &{Name:/opt/etc/xray/configs/06_policy.json Format:json}
Failed to start: main: failed to load config files: [/opt/etc/xray/configs/01_log.json /opt/etc/xray/configs/04_outbounds.json] > infra/conf: failed to build outbound config with tag X > id 0a1b2c3d-1111-2222-3333-444455556666 is bad
`
	w := xrayWhy([]byte(out))
	if strings.Contains(w, "0a1b2c3d") || strings.Contains(w, "/opt/etc") || !strings.Contains(w, "failed to build outbound config with tag X") {
		t.Fatal(w)
	}
	if xrayWhy([]byte("2026 [Info] ok\n")) != "" {
		t.Fatal("info line taken as error")
	}
}
