package vlink

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRNXhttpRealityLink(t *testing.T) {
	l := "vless://4a891f57-8cb3-4410-83e1-c87d9e48b304@example.com:443?encryption=none&extra=%7B%22mode%22%3A%22packet-up%22%2C%22xPaddingBytes%22%3A%22100-1000%22%7D&fp=chrome&host=example.com&mode=packet-up&path=%2Fv2%2Fapi%2Fuploads&pbk=_egyoB-yb7kBTHEW-u5W57cIsG2BmSsfXxQMR2oKDyw&security=reality&sid=cfe2147ff9d35a&sni=example.com&spx=%2F&support-x25519mlkem768=true&type=xhttp&x_padding_bytes=100-1000#SPb%20Reality"
	p, err := ParseLink(l)
	if err != nil {
		t.Fatal(err)
	}
	var o map[string]any
	json.Unmarshal(p.Outbound, &o)
	b, _ := json.Marshal(o)
	s := string(b)
	for _, want := range []string{`"type":"vless"`, `"reality"`, `"xhttp"`, `packet-up`, `/v2/api/uploads`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in %s", want, s)
		}
	}
	if p.Label != "SPb Reality" {
		t.Fatal(p.Label)
	}
	t.Log(s)
}
