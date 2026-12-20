package main

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// tcpPacket, ham bir IPv4/IPv6 + TCP paketinin başlık sınırları.
type tcpPacket struct {
	raw       []byte // IP başlığından payload sonuna kadar
	ipv6      bool
	ipHdrLen  int
	tcpHdrLen int
}

func parseTCP(b []byte) (tcpPacket, bool) {
	var p tcpPacket
	if len(b) < 20 {
		return p, false
	}
	switch b[0] >> 4 {
	case 4:
		p.ipHdrLen = int(b[0]&0x0f) * 4
		if p.ipHdrLen < 20 || b[9] != 6 {
			return p, false
		}
		total := be16(b[2:])
		if total > len(b) || total < p.ipHdrLen {
			return p, false
		}
		p.raw = b[:total]
	case 6:
		// Uzantı başlıklı IPv6 paketlerini olduğu gibi geçiriyoruz.
		if len(b) < 40 || b[6] != 6 {
			return p, false
		}
		p.ipv6 = true
		p.ipHdrLen = 40
		total := 40 + be16(b[4:])
		if total > len(b) {
			return p, false
		}
		p.raw = b[:total]
	default:
		return p, false
	}
	if len(p.raw) < p.ipHdrLen+20 {
		return p, false
	}
	p.tcpHdrLen = int(p.raw[p.ipHdrLen+12]>>4) * 4
	if p.tcpHdrLen < 20 || p.ipHdrLen+p.tcpHdrLen > len(p.raw) {
		return p, false
	}
	return p, true
}

func (p tcpPacket) payload() []byte { return p.raw[p.ipHdrLen+p.tcpHdrLen:] }

// splitSpec, payload'ın nereden bölüneceği: sabit konumlar ve/veya SNI'nin ortası.
type splitSpec struct {
	fixed []int
	sni   bool
}

func parseSplitSpec(s string) (splitSpec, error) {
	var sp splitSpec
	if strings.TrimSpace(s) == "" { // bölme yok (ör. sadece DoH): paketler olduğu gibi geçer
		return sp, nil
	}
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "sni" {
			sp.sni = true
			continue
		}
		n, err := strconv.Atoi(tok)
		if err != nil || n <= 0 {
			return sp, fmt.Errorf("geçersiz bölme konumu %q (sayı ya da 'sni' olmalı)", tok)
		}
		sp.fixed = append(sp.fixed, n)
	}
	return sp, nil
}

// splitPoints, payload içindeki kesim noktalarını sıralı ve tekrarsız döndürür.
// SNI istenip bulunamazsa 2. bayttan böler.
func (sp splitSpec) splitPoints(payload []byte) (points []int, host string) {
	cand := append([]int(nil), sp.fixed...)
	if sp.sni {
		if off, n, ok := findSNI(payload); ok {
			host = string(payload[off : off+n])
			cand = append(cand, off+n/2)
		} else if len(sp.fixed) == 0 {
			cand = append(cand, 2)
		}
	}
	sort.Ints(cand)
	for _, c := range cand {
		if c > 0 && c < len(payload) && (len(points) == 0 || points[len(points)-1] != c) {
			points = append(points, c)
		}
	}
	return points, host
}

// buildSegments, paketi verilen noktalardan ayrı TCP paketlerine böler.
// Sağlama toplamları hesaplanmaz, gönderen taraf hesaplar.
func buildSegments(p tcpPacket, points []int, reverse bool) [][]byte {
	hdrLen := p.ipHdrLen + p.tcpHdrLen
	pl := p.payload()
	seq := binary.BigEndian.Uint32(p.raw[p.ipHdrLen+4:])
	var ipID uint16
	if !p.ipv6 {
		ipID = binary.BigEndian.Uint16(p.raw[4:])
	}

	bounds := append(append([]int{0}, points...), len(pl))
	segs := make([][]byte, 0, len(bounds)-1)
	for i := 0; i+1 < len(bounds); i++ {
		start, end := bounds[i], bounds[i+1]
		s := make([]byte, hdrLen+end-start)
		copy(s, p.raw[:hdrLen])
		copy(s[hdrLen:], pl[start:end])
		if p.ipv6 {
			binary.BigEndian.PutUint16(s[4:], uint16(len(s)-40))
		} else {
			binary.BigEndian.PutUint16(s[2:], uint16(len(s)))
			binary.BigEndian.PutUint16(s[4:], ipID+uint16(i))
		}
		binary.BigEndian.PutUint32(s[p.ipHdrLen+4:], seq+uint32(start))
		if end != len(pl) {
			s[p.ipHdrLen+13] &^= 0x08 // PSH sadece son parçada
		}
		segs = append(segs, s)
	}
	if reverse {
		for i, j := 0, len(segs)-1; i < j; i, j = i+1, j-1 {
			segs[i], segs[j] = segs[j], segs[i]
		}
	}
	return segs
}

// fakeSpec, gerçek ClientHello'dan önce gönderilecek sahte paket yöntemleri.
type fakeSpec struct {
	ttl, seq, chksum bool
	ttlVal           uint8
}

func parseFakeSpec(s string, ttl int) (fakeSpec, error) {
	f := fakeSpec{ttlVal: uint8(ttl)}
	if s == "" {
		return f, nil
	}
	if ttl < 1 || ttl > 64 {
		return f, fmt.Errorf("ttl 1-64 arası olmalı")
	}
	for _, tok := range strings.Split(s, ",") {
		switch strings.TrimSpace(tok) {
		case "ttl":
			f.ttl = true
		case "seq":
			f.seq = true
		case "chksum":
			f.chksum = true
		default:
			return f, fmt.Errorf("bilinmeyen sahte paket yöntemi %q (ttl, seq, chksum)", tok)
		}
	}
	return f, nil
}

func (f fakeSpec) enabled() bool { return f.ttl || f.seq || f.chksum }

// fakePacket, gönderilmeye hazır sahte paket. badSumOff > 0 ise sağlama toplamı
// hesaplandıktan sonra o konumdaki TCP checksum bozulmalı.
type fakePacket struct {
	data      []byte
	badSumOff int
}

func (f fakeSpec) packets(p tcpPacket) []fakePacket {
	var out []fakePacket
	pl := fakePayload(p.payload())
	if f.ttl {
		d := withPayload(p, pl)
		if p.ipv6 {
			d[7] = f.ttlVal
		} else {
			d[8] = f.ttlVal
		}
		out = append(out, fakePacket{data: d})
	}
	if f.seq {
		d := withPayload(p, pl)
		seq := binary.BigEndian.Uint32(d[p.ipHdrLen+4:])
		binary.BigEndian.PutUint32(d[p.ipHdrLen+4:], seq-10000)
		out = append(out, fakePacket{data: d})
	}
	if f.chksum {
		out = append(out, fakePacket{data: withPayload(p, pl), badSumOff: p.ipHdrLen + 16})
	}
	return out
}

// withPayload, paketin başlıklarını koruyup payload'ı değiştirir.
func withPayload(p tcpPacket, pl []byte) []byte {
	hdr := p.ipHdrLen + p.tcpHdrLen
	s := make([]byte, hdr+len(pl))
	copy(s, p.raw[:hdr])
	copy(s[hdr:], pl)
	if p.ipv6 {
		binary.BigEndian.PutUint16(s[4:], uint16(len(s)-40))
	} else {
		binary.BigEndian.PutUint16(s[2:], uint16(len(s)))
	}
	return s
}
