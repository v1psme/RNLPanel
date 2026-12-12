package vlink

import (
	"bytes"
	"errors"
)

// mieru в RedNetLine Panel не поддерживается (разбор тянет protobuf и библиотеку mieru —
// лишние мегабайты на роутере). Ссылки и записи подписок mieru пропускаются с понятной ошибкой.
var errNoMieru = errors.New("mieru в RedNetLine Panel не поддерживается")

func parseMieruStandard(string) ([]ParsedOutbound, error) { return nil, errNoMieru }
func parseMieruSimple(string) ([]ParsedOutbound, error)   { return nil, errNoMieru }
func mapClashMieru(map[string]any) (*ParsedOutbound, error) {
	return nil, errNoMieru
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func stripUTF8BOM(body []byte) []byte { return bytes.TrimPrefix(body, utf8BOM) }
