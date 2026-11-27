package main

import "encoding/binary"

// udpPacket, ham bir IPv4/IPv6 + UDP paketinin sınırları.
type udpPacket struct {
	raw      []byte
	ipv6     bool
	ipHdrLen int
}

func parseUDP(b []byte) (udpPacket, bool) {
	var p udpPacket
	if len(b) < 28 {
		return p, false
	}
	switch b[0] >> 4 {
	case 4:
		p.ipHdrLen = int(b[0]&0x0f) * 4
		if p.ipHdrLen < 20 || b[9] != 17 {
			return p, false
		}
		total := be16(b[2:])
		if total > len(b) || total < p.ipHdrLen+8 {
			return p, false
		}
		p.raw = b[:total]
	case 6:
		if len(b) < 48 || b[6] != 17 {
			return p, false
		}
		p.ipv6, p.ipHdrLen = true, 40
		total := 40 + be16(b[4:])
		if total > len(b) || total < 48 {
			return p, false
		}
		p.raw = b[:total]
	default:
		return p, false
	}
	return p, true
}

func (p udpPacket) payload() []byte { return p.raw[p.ipHdrLen+8:] }

// buildReply, giden bir UDP sorgusuna karşılık, adresleri ve portları ters çevrilmiş
// bir cevap paketi üretir. Sağlama toplamları gönderen taraf hesaplar.
func buildReply(q udpPacket, data []byte) []byte {
	h := q.ipHdrLen
	r := make([]byte, h+8+len(data))
	copy(r, q.raw[:h])
	if q.ipv6 {
		copy(r[8:24], q.raw[24:40])
		copy(r[24:40], q.raw[8:24])
		binary.BigEndian.PutUint16(r[4:], uint16(8+len(data)))
		r[7] = 64 // hop limit
	} else {
		copy(r[12:16], q.raw[16:20])
		copy(r[16:20], q.raw[12:16])
		binary.BigEndian.PutUint16(r[2:], uint16(len(r)))
		binary.BigEndian.PutUint16(r[4:], 0)
		r[8] = 64 // TTL
	}
	copy(r[h:h+2], q.raw[h+2:h+4]) // kaynak port <- hedef port
	copy(r[h+2:h+4], q.raw[h:h+2])
	binary.BigEndian.PutUint16(r[h+4:], uint16(8+len(data)))
	copy(r[h+8:], data)
	return r
}
