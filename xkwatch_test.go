package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const xkwOutbJSON = `{
  "outbounds": [
    {
      "tag": "vless-reality",
      "protocol": "vless",
      "settings": { "vnext": [ { "address": "10.0.0.1", "port": 443, "users": [ { "id": "x" } ] } ] },
      "streamSettings": { "network": "xhttp", "security": "tls",
        "tlsSettings": { "serverName": "edge.example" },
        "xhttpSettings": { "path": "/api/up" } }
    },
    { "tag": "direct", "protocol": "freedom" }
  ]
}
`

func xkwTestEnv(t *testing.T) (dir string, restore func()) {
	d := t.TempDir()
	oc, ol, oe, or_, ox := xrayConfs, xkwLog, xkwEdges, xkwResolv, xkwRecheck
	of, ot, ok := xkwEdgeOKFn, xkwXrayTest, xkwXkeen
	xrayConfs, xkwLog, xkwEdges, xkwResolv, xkwRecheck = d, filepath.Join(d, "w.log"), filepath.Join(d, "edges.txt"), filepath.Join(d, "resolv.conf"), 0
	os.WriteFile(filepath.Join(d, "04_outbounds.json"), []byte(xkwOutbJSON), 0644)
	return d, func() {
		xrayConfs, xkwLog, xkwEdges, xkwResolv, xkwRecheck = oc, ol, oe, or_, ox
		xkwEdgeOKFn, xkwXrayTest, xkwXkeen = of, ot, ok
	}
}

func TestXkwEdgeTarget(t *testing.T) {
	tg, ok := xkwEdgeTarget([]byte(xkwOutbJSON))
	if !ok || tg.active != "10.0.0.1" || tg.host != "edge.example" || tg.path != "/api/up/" {
		t.Fatal(tg, ok)
	}
	if _, ok := xkwEdgeTarget([]byte(`{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"1.1.1.1"}]}}]}`)); ok {
		t.Fatal("no host must not be ok")
	}
}

func TestXkwSwitchEdge(t *testing.T) {
	d, restore := xkwTestEnv(t)
	defer restore()
	os.WriteFile(xkwEdges, []byte("10.0.0.1\n10.0.0.2\n10.0.0.3\n"), 0644)
	alive := map[string]bool{"10.0.0.3": true}
	xkwEdgeOKFn = func(ip, host, path string) bool { return host == "edge.example" && path == "/api/up/" && alive[ip] }
	xkwXrayTest = func() error { return nil }
	var calls []string
	xkwXkeen = func(arg string, _ time.Duration) error { calls = append(calls, arg); return nil }
	var errs, fixes []string
	bad := func(f string, a ...any) { errs = append(errs, f) }
	fix := func(f string, a ...any) { fixes = append(fixes, f) }
	xkwCheckEdge(true, bad, fix)
	b, _ := os.ReadFile(filepath.Join(d, "04_outbounds.json"))
	if !strings.Contains(string(b), `"address": "10.0.0.3"`) || len(fixes) != 1 || len(calls) != 1 || calls[0] != "-restart" {
		t.Fatal(string(b), fixes, calls, errs)
	}
	// остальной файл не тронут (только адрес)
	if strings.Replace(string(b), "10.0.0.3", "10.0.0.1", 1) != xkwOutbJSON {
		t.Fatal("file changed beyond the address")
	}
	// xray -test не прошёл — вернуть как было
	os.WriteFile(filepath.Join(d, "04_outbounds.json"), []byte(xkwOutbJSON), 0644)
	xkwXrayTest = func() error { return errors.New("bad config") }
	errs, fixes, calls = nil, nil, nil
	xkwCheckEdge(false, bad, fix)
	b, _ = os.ReadFile(filepath.Join(d, "04_outbounds.json"))
	if string(b) != xkwOutbJSON || len(errs) != 1 || len(calls) != 0 {
		t.Fatal("must roll back", string(b), errs, calls)
	}
	// все мёртвы, DNS тоже — ничего не меняем
	alive = map[string]bool{}
	oldDNS := xkwDNSEdges
	xkwDNSEdges = func(string) []string { return []string{"10.0.0.9"} }
	defer func() { xkwDNSEdges = oldDNS }()
	xkwXrayTest = func() error { return nil }
	errs = nil
	xkwCheckEdge(false, bad, fix)
	if b, _ = os.ReadFile(filepath.Join(d, "04_outbounds.json")); string(b) != xkwOutbJSON || len(errs) != 1 {
		t.Fatal("all dead must change nothing", errs)
	}
	// живой адрес из DNS — добавлен в список и прописан
	alive = map[string]bool{"10.0.0.9": true}
	xkwCheckEdge(false, bad, fix)
	e, _ := os.ReadFile(xkwEdges)
	b, _ = os.ReadFile(filepath.Join(d, "04_outbounds.json"))
	if !strings.HasSuffix(string(e), "10.0.0.9\n") || !strings.Contains(string(b), `"10.0.0.9"`) {
		t.Fatal(string(e), string(b))
	}
}

func TestXkwResolv(t *testing.T) {
	_, restore := xkwTestEnv(t)
	defer restore()
	os.WriteFile(xkwResolv, []byte("nameserver 127.0.0.1\n"), 0644)
	var fixes []string
	xkwCheckResolv(func(string, ...any) {}, func(f string, a ...any) { fixes = append(fixes, f) })
	b, _ := os.ReadFile(xkwResolv)
	if !strings.Contains(string(b), "8.8.8.8") || len(fixes) != 1 {
		t.Fatal(string(b))
	}
	fixes = nil
	xkwCheckResolv(func(string, ...any) {}, func(f string, a ...any) { fixes = append(fixes, f) })
	if len(fixes) != 0 {
		t.Fatal("must not rewrite a good resolv.conf")
	}
}

func TestXkwStopMarkPersists(t *testing.T) {
	d := t.TempDir()
	old := xkwStopMark
	xkwStopMark = filepath.Join(d, "xkeen-stopped")
	defer func() { xkwStopMark = old }()
	if xkwStoppedByPanel() {
		t.Fatal("no mark → not stopped")
	}
	xkwSetStopped(true)
	if pidOf("xray") == "" && !xkwStoppedByPanel() {
		t.Fatal("mark must survive (simulated restart reads the file)")
	}
	xkwSetStopped(false)
	if _, err := os.Stat(xkwStopMark); err == nil || xkwStoppedByPanel() {
		t.Fatal("start must clear the mark")
	}
}
