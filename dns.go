//go:build windows

package main

import (
	"log"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Giden DNS sorgularını (UDP 53) yakalar, DoH ile çözer ve cevabı içeri enjekte eder.
// Operatör DNS'i hiç görmediği için zehirli cevap gelmez.
const dnsFilter = "outbound and !loopback and !impostor and udp.DstPort == 53"

type dnsProxy struct {
	*dohClient
	h       syscall.Handle
	sendMu  sync.Mutex
	ok, bad atomic.Uint64
	lastOK  atomic.Int64 // son başarılı DoH cevabının zamanı (UnixNano)
}

func newDNSProxy(h syscall.Handle, url string, verbose bool) *dnsProxy {
	return &dnsProxy{dohClient: newDoHClient(url, verbose), h: h}
}

func (d *dnsProxy) run(closing *atomic.Bool) {
	buf := make([]byte, 0xFFFF)
	for {
		var addr wdAddress
		n, err := wdRecv(d.h, buf, &addr)
		if err != nil {
			if closing.Load() {
				return
			}
			log.Println("DNS alma hatası:", err)
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		go d.handle(pkt, addr)
	}
}

func (d *dnsProxy) handle(pkt []byte, addr wdAddress) {
	q, ok := parseUDP(pkt)
	if !ok || len(q.payload()) < 12 {
		d.send(pkt, &addr) // tanımadığımız şeyi olduğu gibi geçir
		return
	}
	resp, err := d.resolve(q.payload())
	if err != nil {
		d.bad.Add(1)
		// DoH yakın zamanda çalıştıysa bu geçici bir aksaklık: sorguyu düşür, Windows tekrar
		// sorar. Normal DNS'e bırakmak zehirli cevabı uygulamaların önbelleğine sokuyor
		// (Roblox bunu oyun boyunca tutuyor, modeller/sesler yüklenmiyor).
		if time.Since(time.Unix(0, d.lastOK.Load())) < 2*time.Minute {
			if d.verbose {
				log.Println("DoH hatası, sorgu düşürüldü (tekrar denenecek):", err)
			}
			return
		}
		// DoH uzun süredir hiç çalışmıyorsa internet tamamen kesilmesin: normal DNS'e bırak.
		if d.verbose {
			log.Println("DoH hatası, normal DNS'e bırakıldı:", err)
		}
		d.send(pkt, &addr)
		return
	}
	d.ok.Add(1)
	d.lastOK.Store(time.Now().UnixNano())
	reply := buildReply(q, resp)
	addr[10] &^= 0x02 // Outbound bitini kapat: paket içeri geliyormuş gibi enjekte edilir
	d.send(reply, &addr)
}

func (d *dnsProxy) send(pkt []byte, addr *wdAddress) {
	wdChecksums(pkt, addr)
	d.sendMu.Lock()
	defer d.sendMu.Unlock()
	if err := wdSend(d.h, pkt, addr); err != nil && d.verbose {
		log.Println("DNS gönderme hatası:", err)
	}
}

// flushDNS, Windows'un önbelleğindeki (zehirli olabilecek) kayıtları siler.
func flushDNS() {
	cmd := exec.Command("ipconfig", "/flushdns")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}
