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
	now, _ := time.ParseInLocation("2006/01/02 15:04:05", "2026/12/13 09:00:00", time.UTC)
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

func TestMdLogClock(t *testing.T) {
	// журнал в UTC, панель в МСК: последняя строка 15:30:15 UTC записана в 18:30:20 МСК
	msk := time.FixedZone("MSK", 3*3600)
	text := "2026/12/14 15:29:15 [INFO] Resolver Samples x Sent 40 pkts | Acked 0 | Lost 40 (100%)\n2026/12/14 15:30:15 [INFO] other line\n"
	mt := time.Date(2026, 12, 14, 18, 30, 20, 0, msk)
	off := mdLogClock(text, mt)
	ss := parseMdSamples(text)
	got := ss[0].At.Add(off)
	if d := mt.Sub(got); d < 60*time.Second || d > 70*time.Second {
		t.Fatalf("sample age %v, want ~65s (off %v)", d, off)
	}
	if mdLogClock("no stamps", mt) != 0 {
		t.Fatal("want 0 without stamps")
	}
}

func TestMdLogClockForeignMtime(t *testing.T) {
	msk := time.FixedZone("MSK", 3*3600)
	text := "2026/12/14 15:30:15 [INFO] x\n"
	// mtime сдвинут на 7 минут сверх пояса (обрезка журнала) — сдвигу не верим
	if off := mdLogClock(text, time.Date(2026, 12, 14, 18, 37, 15, 0, msk)); off != mdClockUnknown {
		t.Fatal(off)
	}
}
