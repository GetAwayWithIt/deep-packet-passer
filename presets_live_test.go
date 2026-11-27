//go:build windows

package main

import (
	"context"
	"os"
	"testing"
	"time"
)

// DPP_LIVE=1 ile: test sitelerini DoH ile çözüp bypass olmadan bağlanmayı dener.
func TestProbeLive(t *testing.T) {
	if os.Getenv("DPP_LIVE") == "" {
		t.Skip("DPP_LIVE=1 ile çalıştır")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, h := range probeHosts {
		ip, err := resolveDoH(ctx, defaultConfig().DoH, h)
		if err != nil {
			t.Errorf("%s çözülemedi: %v", h, err)
			continue
		}
		t.Logf("%s → %s, bypass olmadan: %v", h, ip, probe(ip, h, 4*time.Second))
	}
}
