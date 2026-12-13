package main

import (
	"strconv"
	"testing"
	"time"
)

func TestMdDead(t *testing.T) {
	line := func(ts string, sent, acked int, pct string) string {
		return ts + " [MasterDnsVPN Client] [INFO] Resolver Samples (include probes; decay over time): Sent " +
			itoa(sent) + " pkts | Acked " + itoa(acked) + " | Lost 9 (" + pct + "%) | Active Streams: 0\n"
	}
	now, _ := time.ParseInLocation("2006/01/02 15:04:05", "2026/12/13 09:00:00", time.Local)
	dead := line("2026/12/13 08:57:38", 1362, 0, "104.3") + line("2026/12/13 08:58:38", 1400, 0, "103.0") + line("2026/12/13 08:59:38", 1420, 0, "101.0")
	ok := line("2026/12/13 08:57:38", 1363, 1366, "0.0") + line("2026/12/13 08:58:38", 1593, 1596, "0.0") + line("2026/12/13 08:59:38", 1601, 1604, "0.0")
	old := time.Time{}
	if !mdDead(parseMdSamples(dead), old, now) {
		t.Fatal("dead session not detected")
	}
	if mdDead(parseMdSamples(ok), old, now) {
		t.Fatal("healthy session flagged")
	}
	mixed := line("2026/12/13 08:57:38", 1362, 0, "100") + line("2026/12/13 08:58:38", 1400, 300, "60") + line("2026/12/13 08:59:38", 1420, 0, "99")
	if mdDead(parseMdSamples(mixed), old, now) {
		t.Fatal("recovering session flagged")
	}
	if mdDead(parseMdSamples(dead), now.Add(-90*time.Second), now) {
		t.Fatal("samples before restart must not count")
	}
	if mdDead(parseMdSamples(dead), old, now.Add(10*time.Minute)) {
		t.Fatal("stale samples must not count")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
