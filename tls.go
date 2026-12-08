package main

import (
	"encoding/binary"
	"math/rand/v2"
	"strings"
)

// findSNI, TLS ClientHello içindeki sunucu adının (SNI) başlangıcını ve uzunluğunu bulur.
// Paket yarım olabilir (büyük ClientHello'lar birden fazla TCP paketine yayılır),
// o yüzden her okumada sınır kontrolü var.
func findSNI(p []byte) (off, n int, ok bool) {
	// 5 bayt kayıt başlığı + 4 bayt el sıkışma başlığı + 2 sürüm + 32 rastgele = 43
	if len(p) < 44 || p[0] != 0x16 || p[5] != 0x01 {
		return 0, 0, false
	}
	i := 43
	i += 1 + int(p[i]) // oturum kimliği
	if i+2 > len(p) {
		return 0, 0, false
	}
	i += 2 + be16(p[i:]) // şifre takımları
	if i+1 > len(p) {
		return 0, 0, false
	}
	i += 1 + int(p[i]) // sıkıştırma yöntemleri
	i += 2             // uzantıların toplam uzunluğu
	for i+4 <= len(p) {
		typ, l := be16(p[i:]), be16(p[i+2:])
		i += 4
		if typ == 0 { // server_name
			// liste uzunluğu (2) + ad türü (1) + ad uzunluğu (2)
			if i+5 > len(p) || p[i+2] != 0 {
				return 0, 0, false
			}
			nl := be16(p[i+3:])
			start := i + 5
			if nl == 0 || start+nl > len(p) {
				return 0, 0, false
			}
			return start, nl, true
		}
		i += l
	}
	return 0, 0, false
}

func be16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

// buildClientHello, verilen ad için asgari ama geçerli yapıda bir TLS ClientHello üretir.
func buildClientHello(host string) []byte {
	name := []byte(host)
	var ext []byte
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(name)+3)) // liste uzunluğu
	ext = append(ext, 0)                                          // ad türü: host_name
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(name)))
	ext = append(ext, name...)
	sni := binary.BigEndian.AppendUint16([]byte{0, 0}, uint16(len(ext)))
	sni = append(sni, ext...)
	exts := append([]byte{0x00, 0x17, 0x00, 0x00}, sni...) // extended_master_secret + SNI

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)          // rastgele
	body = append(body, 4, 1, 2, 3, 4)                // oturum kimliği
	body = append(body, 0, 4, 0x13, 0x01, 0x13, 0x02) // şifre takımları
	body = append(body, 1, 0)                         // sıkıştırma
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := []byte{0x01, 0, byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := binary.BigEndian.AppendUint16([]byte{0x16, 0x03, 0x01}, uint16(len(hs)))
	return append(rec, hs...)
}

// fakePayload, DPI'ı kandırmak için sahte bir ClientHello döndürür: gerçek paketin kopyası,
// sadece sunucu adı aynı uzunlukta rastgele bir adla değiştirilmiş. SNI bulunamazsa
// www.w3.org için üretilmiş küçük bir ClientHello döner.
func fakePayload(real []byte) []byte {
	off, n, ok := findSNI(real)
	if !ok {
		return buildClientHello("www.w3.org")
	}
	f := append([]byte(nil), real...)
	for i := 0; i < n; i++ {
		f[off+i] = 'a' + byte(rand.IntN(26))
	}
	if n > 5 {
		copy(f[off+n-4:], ".com")
	}
	return f
}

// skipList, ClientHello'su bölünmeyen alan adları. Türkiye'de devlet ve
// üniversite siteleri engellenmiyor; bazılarının önündeki güvenlik cihazı
// (ör. yokatlas.yok.gov.tr) bölünmüş ClientHello'yu "protocol version"
// uyarısıyla reddediyor.
var skipList = []string{"gov.tr", "edu.tr"}

func skipHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, s := range skipList {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}
