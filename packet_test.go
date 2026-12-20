package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func clientHello(host string) []byte { return buildClientHello(host) }

func TestFakePayload(t *testing.T) {
	real := clientHello("discord.com")
	fake := fakePayload(real)
	if len(fake) != len(real) {
		t.Fatal("sahte paketin boyu farklı")
	}
	off, n, ok := findSNI(fake)
	if !ok || n != len("discord.com") || string(fake[off:off+n]) == "discord.com" {
		t.Fatalf("sahte SNI yanlış: %q", fake[off:off+n])
	}
	// SNI bulunamazsa w3.org için üretilmiş ClientHello dönmeli
	f2 := fakePayload([]byte{0x16, 0x03, 0x01, 0, 5, 1, 0, 0, 1, 0})
	if off, n, ok := findSNI(f2); !ok || string(f2[off:off+n]) != "www.w3.org" {
		t.Fatal("yedek sahte ClientHello bozuk")
	}
}

func ipv4Packet(payload []byte) []byte {
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(40+len(payload)))
	binary.BigEndian.PutUint16(ip[4:], 1000)
	ip[8], ip[9] = 64, 6
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	binary.BigEndian.PutUint32(tcp[4:], 0xFFFFFFF0) // seq taşmasını da test etsin
	tcp[12] = 5 << 4
	tcp[13] = 0x18 // PSH|ACK
	return append(append(ip, tcp...), payload...)
}

func TestFindSNI(t *testing.T) {
	ch := clientHello("discord.com")
	off, n, ok := findSNI(ch)
	if !ok || string(ch[off:off+n]) != "discord.com" {
		t.Fatalf("SNI bulunamadı: ok=%v", ok)
	}
	if _, _, ok := findSNI(ch[:off-2]); ok {
		t.Fatal("yarım pakette yanlış SNI bulundu")
	}
	if _, _, ok := findSNI([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n.....................")); ok {
		t.Fatal("TLS olmayan veride SNI bulundu")
	}
}

func TestSplitIPv4(t *testing.T) {
	ch := clientHello("discord.com")
	p, ok := parseTCP(ipv4Packet(ch))
	if !ok {
		t.Fatal("paket ayrıştırılamadı")
	}
	spec, _ := parseSplitSpec("1,sni")
	points, host := spec.splitPoints(p.payload())
	if host != "discord.com" || len(points) != 2 || points[0] != 1 {
		t.Fatalf("noktalar=%v host=%q", points, host)
	}

	segs := buildSegments(p, points, false)
	if len(segs) != 3 {
		t.Fatalf("%d parça", len(segs))
	}
	var joined []byte
	wantSeq := uint32(0xFFFFFFF0)
	for i, s := range segs {
		q, ok := parseTCP(s)
		if !ok {
			t.Fatalf("parça %d bozuk", i)
		}
		if got := binary.BigEndian.Uint32(s[24:]); got != wantSeq {
			t.Fatalf("parça %d seq=%x beklenen %x", i, got, wantSeq)
		}
		if psh := s[33]&0x08 != 0; psh != (i == len(segs)-1) {
			t.Fatalf("parça %d PSH=%v", i, psh)
		}
		if bytes.Contains(q.payload(), []byte("discord.com")) {
			t.Fatal("ad hâlâ tek parçada")
		}
		wantSeq += uint32(len(q.payload()))
		joined = append(joined, q.payload()...)
	}
	if !bytes.Equal(joined, ch) {
		t.Fatal("parçalar birleşince orijinal payload çıkmıyor")
	}
}

func TestReverseAndFallback(t *testing.T) {
	p, _ := parseTCP(ipv4Packet([]byte{0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 9, 9, 9, 9}))
	spec, _ := parseSplitSpec("sni")
	points, host := spec.splitPoints(p.payload())
	if host != "" || len(points) != 1 || points[0] != 2 {
		t.Fatalf("yedek bölme yanlış: %v %q", points, host)
	}
	segs := buildSegments(p, points, true)
	if q0, _ := parseTCP(segs[0]); len(q0.payload()) != 8 {
		t.Fatal("ters sıralama çalışmıyor")
	}
}

func TestParseSplitSpec(t *testing.T) {
	if _, err := parseSplitSpec("1,abc"); err == nil {
		t.Fatal("hatalı girdi kabul edildi")
	}
}

func TestParseSplitSpecEmpty(t *testing.T) {
	sp, err := parseSplitSpec("")
	if err != nil {
		t.Fatal(err)
	}
	if pts, _ := sp.splitPoints(make([]byte, 200)); len(pts) != 0 {
		t.Fatalf("boş bölme ayarı paketi bölmemeli, kesim noktaları: %v", pts)
	}
}

func TestSkipHost(t *testing.T) {
	for host, want := range map[string]bool{
		"yokatlas.yok.gov.tr": true,
		"WWW.TURKIYE.GOV.TR.": true,
		"deu.edu.tr":          true,
		"gov.tr":              true,
		"discord.com":         false,
		"notgov.tr":           false,
		"":                    false,
	} {
		if got := skipHost(host); got != want {
			t.Errorf("skipHost(%q) = %v, istenen %v", host, got, want)
		}
	}
}
