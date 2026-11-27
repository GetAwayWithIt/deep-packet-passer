package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func dnsQuery(name string) []byte {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range bytes.Split([]byte(name), []byte(".")) {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1) // tür A, sınıf IN
}

func udp4Packet(payload []byte) []byte {
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 128, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(28+len(payload)))
	copy(ip[12:], []byte{192, 168, 1, 5})
	copy(ip[16:], []byte{10, 19, 164, 3})
	u := make([]byte, 8)
	binary.BigEndian.PutUint16(u[0:], 51000)
	binary.BigEndian.PutUint16(u[2:], 53)
	binary.BigEndian.PutUint16(u[4:], uint16(8+len(payload)))
	return append(append(ip, u...), payload...)
}

func TestBuildReplyIPv4(t *testing.T) {
	q, ok := parseUDP(udp4Packet(dnsQuery("discord.com")))
	if !ok {
		t.Fatal("UDP ayrıştırılamadı")
	}
	answer := []byte("0123456789abcdefghij")
	r := buildReply(q, answer)
	p, ok := parseUDP(r)
	if !ok {
		t.Fatal("cevap paketi bozuk")
	}
	if !bytes.Equal(r[12:16], []byte{10, 19, 164, 3}) || !bytes.Equal(r[16:20], []byte{192, 168, 1, 5}) {
		t.Fatal("IP adresleri ters çevrilmemiş")
	}
	if be16(r[20:]) != 53 || be16(r[22:]) != 51000 {
		t.Fatal("portlar ters çevrilmemiş")
	}
	if be16(r[24:]) != 8+len(answer) || !bytes.Equal(p.payload(), answer) {
		t.Fatal("UDP uzunluğu veya veri yanlış")
	}
}
