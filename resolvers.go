package main

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const resMax = 100

var resIPRe = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?$`)

// parseResolverList — проверка и нормализация (IP → IP:53), без повторов.
func parseResolverList(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, l := range in {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if !resIPRe.MatchString(l) {
			return nil, fmt.Errorf("неверный адрес: %s", shorten(l, 40))
		}
		if !strings.Contains(l, ":") {
			l += ":53"
		}
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("список пуст")
	}
	if len(out) > resMax {
		return nil, fmt.Errorf("в списке больше %d адресов", resMax)
	}
	return out, nil
}
