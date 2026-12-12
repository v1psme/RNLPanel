package main

import "testing"

func TestParseWdLog(t *testing.T) {
	log := `2026-12-12 09:40:00 ERROR: политика с описанием 'xkeen' не найдена!
  Доступные:
  Политика создана заново как 'xkeen'
2026-12-12 09:45:00 ERROR: описание политики 'xkeen' = '' (должно быть 'xkeen')
2026-12-12 09:45:01   Описание исправлено
2026-12-12 09:50:00 ERROR: CDN 188.72.112.1 отвечает, но через XKeen трафик не идёт (msk / cdn04 / WARP?)
2026-12-12 10:00:00 ERROR: CDN 188.72.112.1 отвечает, но через XKeen трафик не идёт (msk / cdn04 / WARP?)
2026-12-12 10:10:00 ERROR: CDN 188.72.112.2 отвечает, но через XKeen трафик не идёт (msk / cdn04 / WARP?)
2026-12-12 20:25:31 Proxy1 «xKeenProxy»: нет выхода через 127.0.0.1:1087 (3 проверок подряд) — выключено, политика перейдёт на следующий
2026-12-12 20:29:01 Proxy1 «xKeenProxy»: канал снова работает — включено
2026-12-12 22:22:11 Proxy3 «Mihomo: \xd0\xa1\xd0\xbf\xd0\xb1»: нет выхода через 127.0.0.1:12000 (3 проверок подряд) — выключено
2026-12-12 22:30:00 OK: policy=xkeen mark=0xffffaac hook=0xffffaac xray=2495
2026-12-03 00:10:01 qwdtt: handshake нет, перезапуск был 20 мин назад — жду
2026-12-10 21:00:01 ERROR: resolv.conf сброшен (нет внешнего DNS) — восстанавливаю
2026-12-10 21:00:01 resolv.conf восстановлен
`
	ev := parseWdLog(log)
	if len(ev) != 9 {
		for _, e := range ev {
			t.Logf("%+v", e)
		}
		t.Fatalf("events %d", len(ev))
	}
	want := []struct {
		level, object string
		count         int
	}{
		{"fix", "политика xkeen", 1},
		{"fix", "политика xkeen", 1},
		{"bad", "CDN", 3},
		{"fix", "Proxy1 «xKeenProxy»", 1},
		{"ok", "Proxy1 «xKeenProxy»", 1},
		{"fix", "Proxy3 «Mihomo: Спб»", 1},
		{"ok", "проверка", 1},
		{"info", "qwdtt", 1},
		{"fix", "DNS", 1},
	}
	for i, w := range want {
		e := ev[i]
		if e.Level != w.level || e.Object != w.object || e.Count != w.count {
			t.Errorf("%d: got %s/%s/%d want %s/%s/%d (%s)", i, e.Level, e.Object, e.Count, w.level, w.object, w.count, e.Text)
		}
	}
	if ev[0].More[1] != "Политика создана заново как 'xkeen'" || ev[2].Last != "2026-12-12 10:10:00" || ev[1].More[0] != "Описание исправлено" {
		t.Fatalf("%+v %+v", ev[0], ev[1])
	}
	if len(ev[8].More) != 1 || ev[8].More[0] != "resolv.conf восстановлен" {
		t.Fatalf("same-second continuation: %+v", ev[8])
	}
	if ev[3].Hint == "" || ev[0].Hint == "" {
		t.Fatal("hints")
	}
}
