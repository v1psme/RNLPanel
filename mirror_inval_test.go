package main

import (
	"testing"
	"time"
)

func TestMirrorInvalidate(t *testing.T) {
	mfMu.Lock()
	mfAt = time.Now()
	mfMu.Unlock()
	mirrorInvalidate()
	mfMu.Lock()
	defer mfMu.Unlock()
	if time.Since(mfAt) < mirrorTTL {
		t.Fatal("manifest cache still fresh after invalidate")
	}
}
