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

// Ana DoH sunucusu takılırsa sırayla bunlar denenir. Hemen normal DNS'e düşmek
// operatörün zehirli cevabını Windows önbelleğine sokuyor (ör. apis.roblox.com).
var dohBackups = []string{"https://1.0.0.1/dns-query", "https://8.8.8.8/dns-query"}

type dnsProxy struct {
	h       syscall.Handle
	urls    []string
	client  *http.Client
	tr      *http.Transport
	sendMu  sync.Mutex
	verbose bool
	ok, bad atomic.Uint64
	lastOK  atomic.Int64 // son başarılı DoH cevabının zamanı (UnixNano)
}

func newDNSProxy(h syscall.Handle, url string, verbose bool) *dnsProxy {
	urls := []string{url}
	for _, b := range dohBackups {
		if b != url {
			urls = append(urls, b)
		}
	}
	// Saatlerce boşta kalan DoH bağlantısını modem/NAT sessizce koparıyor; Go bunu fark
	// etmeden ölü bağlantıyı kullanmaya devam edince bütün sorgular zaman aşımına düşüp
	// normal DNS'e (zehirli cevaba) kaçıyordu. Boştaki bağlantıyı erken kapat, HTTP/2 ping
	// ile ölü bağlantıyı tespit et.
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	tr.IdleConnTimeout = 20 * time.Second
	tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: 10 * time.Second, PingTimeout: 3 * time.Second}
	return &dnsProxy{
		h:       h,
		urls:    urls,
		verbose: verbose,
		tr:      tr,
		// URL'de IP olduğu için bu istemci kendisi DNS sorgusu yapmaz.
		client: &http.Client{Timeout: 5 * time.Second, Transport: tr},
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

// resolve sorguyu sırayla her DoH sunucusuna sorar; ilk başarılı cevabı döndürür.
func (d *dnsProxy) resolve(query []byte) ([]byte, error) {
	var last error
	for _, u := range d.urls {
		body, err := d.resolveAt(u, query)
		if err == nil {
			return body, nil
		}
		if d.verbose {
			log.Printf("DoH %s hatası: %v", u, err)
		}
		last = err
	}
	// Hepsi düştüyse elimizdeki bağlantılar ölü olabilir: kapat, yeni bağlantıyla bir kez daha dene.
	d.tr.CloseIdleConnections()
	if body, err := d.resolveAt(d.urls[0], query); err == nil {
		return body, nil
	}
	return nil, last
}

func (d *dnsProxy) resolveAt(url string, query []byte) ([]byte, error) {
	// Windows sorguyu ~1 sn sonra tekrarlıyor; kısa süre yedeğe hızlı geçmeyi sağlar.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(query))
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
