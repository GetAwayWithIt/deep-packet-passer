package main

import (
	"context"
	"testing"
	"time"
)

// Kontrolün kararı ile gerçek siteye yapılan bağlantı aynı şeyi söylemeli.
func TestSahteKontrolLive(t *testing.T) {
	live(t)
	ip, err := lookupA(newDoHClient(mobilDoH, false), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, y := range []mobilYontem{mobilYontemler[1], {Ad: "TTL 40 (sunucuya ulaşır)", Bol: true, Sahte: 40}} {
		var k sahteKontrol
		b := time.Now()
		ok := k.uygun(context.Background(), "x", y)
		sure := time.Since(b).Round(time.Millisecond)
		gercek := mobilProbe(context.Background(), ip, "example.com", y)
		t.Logf("%s: kontrol %v (%v), saklandı %v, gerçek: %v", y.Ad, ok, sure, len(k.m) == 1, gercek)
		if ok != (gercek == nil) {
			t.Error("kontrol yanlış karar verdi")
		}
	}
}
