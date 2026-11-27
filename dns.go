//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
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
	h       syscall.Handle
	url     string
	client  *http.Client
	sendMu  sync.Mutex
	verbose bool
	ok, bad atomic.Uint64
}

func newDNSProxy(h syscall.Handle, url string, verbose bool) *dnsProxy {
	return &dnsProxy{
		h:       h,
		url:     url,
		verbose: verbose,
		// URL'de IP olduğu için bu istemci kendisi DNS sorgusu yapmaz.
		client: &http.Client{Timeout: 5 * time.Second},
	}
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
		// DoH ulaşılamazsa internet tamamen kesilmesin: sorguyu normal DNS'e bırak.
		d.bad.Add(1)
		if d.verbose {
			log.Println("DoH hatası, normal DNS'e bırakıldı:", err)
		}
		d.send(pkt, &addr)
		return
	}
	d.ok.Add(1)
	reply := buildReply(q, resp)
	addr[10] &^= 0x02 // Outbound bitini kapat: paket içeri geliyormuş gibi enjekte edilir
	d.send(reply, &addr)
}

func (d *dnsProxy) resolve(query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	res, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH durum kodu %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 0xFFFF-80))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 {
		return nil, errors.New("DoH cevabı çok kısa")
	}
	copy(body[:2], query[:2]) // cevap kimliği sorguyla aynı olmalı
	return body, nil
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
