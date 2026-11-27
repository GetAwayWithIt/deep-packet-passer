//go:build windows

package main

import (
	"os"
	"testing"
)

// DPP_LIVE=1 go test -run DoHLive  (internet kullanır)
func TestDoHLive(t *testing.T) {
	if os.Getenv("DPP_LIVE") == "" {
		t.Skip("DPP_LIVE ayarlı değil")
	}
	d := newDNSProxy(0, "https://1.1.1.1/dns-query", false)
	q := dnsQuery("discord.com")
	r, err := d.resolve(q)
	if err != nil {
		t.Fatal(err)
	}
	if r[0] != q[0] || r[1] != q[1] || r[3]&0x0f != 0 || be16(r[6:]) == 0 {
		t.Fatalf("beklenmeyen cevap: % x", r[:12])
	}
	t.Logf("%d bayt cevap, %d kayıt", len(r), be16(r[6:]))
}
