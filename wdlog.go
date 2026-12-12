// Удобный журнал сторожей: строки журнала → события (уровень, объект, текст), повторы подряд свёрнуты.
//
// Форматы — как пишут скрипты xkeen-repo: «ГГГГ-ММ-ДД ЧЧ:ММ:СС текст»; строки, начинающиеся с пробелов,
// продолжают предыдущее событие (у xkeen-watchdog: «ERROR: …» и ниже «  Описание исправлено»).
// Уровень определяется по словам: проблема (bad), действие сторожа (fix), всё хорошо (ok), сведения (info).
package main

import (
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

type WdEvent struct {
	First  string   `json:"first"`          // время первого в серии
	Last   string   `json:"last,omitempty"` // время последнего, если повторялось
	Count  int      `json:"count"`          // сколько раз подряд
	Level  string   `json:"level"`          // bad | fix | ok | info
	Object string   `json:"object"`         // о чём событие: Proxy1 «xKeenProxy», freeturn, политика, CDN…
	Text   string   `json:"text"`           // текст первой строки без времени
	More   []string `json:"more,omitempty"` // строки-продолжения (что сделано)
	Hint   string   `json:"hint,omitempty"` // что это значит
	key    string
}

var (
	wdTSRe      = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (.*)$`)
	wdProxyRe   = regexp.MustCompile(`^(Proxy\d+ «[^»]*»)`)
	wdPrefixRe  = regexp.MustCompile(`^(freeturn|qwdtt|wdtt|masterdns|xkeen):\s`)
	wdNormRe    = regexp.MustCompile(`\d+(\.\d+){3}(:\d+)?|pid=\d+|xray=\d+|\b\d+\b`)
	wdBadWords  = []string{"error", "не найден", "не отвечает", "не идёт", "нет выхода", "отказывает", "не работает", "не запущен", "сброшен", "нет интерфейса", "handshake нет"}
	wdFixWords  = []string{"перезапуск", "исправлен", "восстанавл", "восстановлен", "создана заново", "переключаю", "выключено"}
	wdOkWords   = []string{"ok:", "снова работает", "включено"}
	wdInfoWords = []string{"не вмешиваемся", "жду", "ничего не меняю", "зона awgm"}
)

func wdHas(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// wdLevel — уровень события по тексту (с учётом строк-продолжений).
func wdLevel(text string, more []string) string {
	l := strings.ToLower(text)
	all := strings.ToLower(text + " " + strings.Join(more, " "))
	switch {
	case wdHas(l, wdOkWords) && !strings.Contains(l, "выключено"):
		return "ok"
	case wdHas(l, wdInfoWords):
		return "info"
	case strings.Contains(l, "выключено"):
		return "fix" // proxy-watchdog выключил канал — политика перешла на следующий
	case wdHas(l, wdBadWords) && wdHas(all, wdFixWords):
		return "fix" // проблема, которую сторож тут же исправил
	case wdHas(l, wdBadWords):
		return "bad"
	case wdHas(l, wdFixWords):
		return "fix"
	}
	return "info"
}

func wdObject(text string) string {
	if m := wdProxyRe.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	if m := wdPrefixRe.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	l := strings.ToLower(text)
	switch {
	case strings.Contains(l, "политик"):
		return "политика xkeen"
	case strings.Contains(l, "cdn"):
		return "CDN"
	case strings.Contains(l, "resolv.conf") || strings.Contains(l, "dns"):
		return "DNS"
	case strings.HasPrefix(l, "ok:"):
		return "проверка"
	case strings.Contains(l, "клиент"):
		return "клиент"
	case strings.Contains(l, "интерфейс"):
		return "интерфейс"
	}
	return "прочее"
}

// wdHint — пояснение к частым сообщениям (только то, что следует из самого текста).
func wdHint(text string) string {
	l := strings.ToLower(text)
	switch {
	case strings.Contains(l, "нет выхода через") && strings.Contains(l, "выключено"):
		return "Канал не работал 3 проверки подряд — сторож выключил соединение, трафик политики ушёл на следующий канал."
	case strings.Contains(l, "снова работает"):
		return "Канал ожил — сторож включил соединение обратно."
	case strings.Contains(l, "политика с описанием 'xkeen' не найдена"):
		return "Политика xkeen пропала из Keenetic (обычно после перезагрузки) — сторож создаёт её заново."
	case strings.Contains(l, "через xkeen трафик не идёт"):
		return "Сервер CDN доступен, но выхода через XKeen нет — проблема на стороне сервера или WARP."
	case strings.Contains(l, "ни один адрес"):
		return "Ни один адрес CDN не отвечает — сторож ничего не меняет и ждёт."
	case strings.Contains(l, "resolv.conf"):
		return "Роутер потерял внешний DNS — сторож вернул настройки."
	case strings.Contains(l, "отказывает в анонимном входе"):
		return "VK больше не пускает в звонок без входа — нужны новые ссылки, перезапуск не поможет."
	case strings.HasPrefix(l, "ok:"):
		return "Проверка прошла: политика, метка трафика и xray на месте."
	}
	return ""
}

// parseWdLog — события из текста журнала, старые первыми; повторы подряд свёрнуты.
func parseWdLog(text string) []WdEvent { return collapseWd(parseWdRaw(text)) }

func collapseWd(raw []WdEvent) []WdEvent {
	var out []WdEvent
	for _, e := range raw {
		if n := len(out); n > 0 && out[n-1].key == e.key {
			out[n-1].Count++
			out[n-1].Last = e.First
		} else {
			out = append(out, e)
		}
	}
	return out
}

// parseWdRaw — события без свёртки. Строка с тем же временем, что и предыдущее событие, и без «ERROR»
// считается продолжением (сторож пишет «… — восстанавливаю» и следом «… восстановлен»).
func parseWdRaw(text string) []WdEvent {
	var out []WdEvent
	var cur *WdEvent
	flush := func() {
		if cur == nil {
			return
		}
		cur.Level, cur.Object, cur.Hint = wdLevel(cur.Text, cur.More), wdObject(cur.Text), wdHint(cur.Text)
		cur.key = wdNormRe.ReplaceAllString(cur.Text+"|"+strings.Join(cur.More, "|"), "#")
		out = append(out, *cur)
		cur = nil
	}
	for _, raw := range strings.Split(text, "\n") {
		raw = unescapeHexBytes(strings.TrimRight(raw, "\r"))
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if m := wdTSRe.FindStringSubmatch(raw); m != nil {
			t := strings.TrimSpace(m[2])
			if t == "" {
				continue
			}
			indented := strings.HasPrefix(m[2], " ") || strings.HasPrefix(m[2], "\t") // «ВРЕМЯ   Описание исправлено»
			if cur != nil && (indented || cur.First == m[1] && !strings.HasPrefix(t, "ERROR") && !wdProxyRe.MatchString(t)) {
				if len(cur.More) < 10 {
					cur.More = append(cur.More, t)
				}
				continue
			}
			flush()
			cur = &WdEvent{First: m[1], Count: 1, Text: strings.TrimSpace(m[2])}
			continue
		}
		if cur != nil && (strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")) {
			if t := strings.TrimSpace(raw); t != "" && len(cur.More) < 10 {
				cur.More = append(cur.More, t)
			}
			continue
		}
		flush()
		cur = &WdEvent{Count: 1, Text: strings.TrimSpace(raw)}
	}
	flush()
	return out
}

// wdLogEvents — события журнала сторожа (последние 512 КБ файла), новые первыми, не больше limit,
// и сводка за последние сутки.
func wdLogEvents(key string, limit int) resp {
	path := logSource("wd:" + key)
	if path == "" {
		return resp{"error": "неизвестный сторож"}
	}
	f, err := os.Open(path)
	if err != nil {
		return resp{"events": []WdEvent{}, "updated": ""}
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 512<<10 {
		f.Seek(-512<<10, io.SeekEnd)
	}
	b, _ := io.ReadAll(f)
	text := string(b)
	if i := strings.IndexByte(text, '\n'); len(b) == 512<<10 && i >= 0 {
		text = text[i+1:] // первая строка обрезана
	}
	raw := parseWdRaw(text)
	day := map[string]int{"bad": 0, "fix": 0, "ok": 0, "info": 0}
	var lastBad, lastOK string
	since := time.Now().Add(-24 * time.Hour)
	objs := map[string]int{}
	for _, e := range raw { // сводка — по каждому событию, до свёртки
		if tt, err := time.ParseInLocation("2006-01-02 15:04:05", e.First, time.Local); err == nil && tt.After(since) {
			day[e.Level]++
		}
		if e.Level == "bad" || e.Level == "fix" {
			lastBad = e.First
		}
		if e.Level == "ok" {
			lastOK = e.First
		}
		objs[e.Object]++
	}
	ev := collapseWd(raw)
	// новые первыми
	for i, j := 0, len(ev)-1; i < j; i, j = i+1, j-1 {
		ev[i], ev[j] = ev[j], ev[i]
	}
	if len(ev) > limit {
		ev = ev[:limit]
	}
	return resp{"events": ev, "day": day, "lastProblem": lastBad, "lastOK": lastOK, "objects": objs, "updated": fileTime(path)}
}
