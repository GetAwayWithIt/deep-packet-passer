//go:build windows

package main

import (
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"syscall"
)

// Sadece giden TLS ClientHello paketlerini yakalar; diğer trafik programa hiç uğramaz.
const helloFilter = "outbound and !loopback and !impostor and tcp.DstPort == 443" +
	" and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01"

// QUIC'te SNI farklı taşındığı için şimdilik engelliyoruz; tarayıcı TCP'ye (TLS) düşer.
const quicFilter = "outbound and !loopback and udp.DstPort == 443"

// Config, motorun ayarları. Komut satırı da arayüz de bunu doldurur.
type Config struct {
	Bol     string // ör. "1,sni"
	Ters    bool
	Quic    bool // QUIC'i engelle
	DoH     string
	Sahte   string // ör. "chksum"
	TTL     int
	Ayrinti bool
}

func defaultConfig() Config {
	return Config{Bol: "1,sni", Quic: true, DoH: "https://1.1.1.1/dns-query", Sahte: "chksum", TTL: 4}
}

// Engine, açık WinDivert tutamaçlarını ve sayaçları tutar.
type Engine struct {
	cfg     Config
	spec    splitSpec
	fakes   fakeSpec
	h       syscall.Handle
	handles []syscall.Handle
	dns     *dnsProxy
	closing atomic.Bool
	once    sync.Once
	done    chan struct{}
	count   atomic.Uint64
	out     func(string) // bilgi satırları buraya yazılır
}

// startEngine filtreleri açar ve paket döngüsünü arka planda başlatır.
func startEngine(cfg Config, out func(string)) (*Engine, error) {
	spec, err := parseSplitSpec(cfg.Bol)
	if err != nil {
		return nil, err
	}
	fakes, err := parseFakeSpec(cfg.Sahte, cfg.TTL)
	if err != nil {
		return nil, err
	}
	if err := loadWinDivert(); err != nil {
		return nil, fmt.Errorf("WinDivert yüklenemedi: %w", err)
	}
	e := &Engine{cfg: cfg, spec: spec, fakes: fakes, out: out, done: make(chan struct{})}

	h, err := wdOpen(helloFilter, 0)
	if err != nil {
		return nil, err
	}
	e.h = h
	e.handles = []syscall.Handle{h}
	if cfg.Quic {
		qh, err := wdOpen(quicFilter, wdFlagDrop)
		if err != nil {
			e.closeHandles()
			return nil, fmt.Errorf("QUIC engeli: %w", err)
		}
		e.handles = append(e.handles, qh)
	}
	if cfg.DoH != "" {
		dh, err := wdOpen(dnsFilter, 0)
		if err != nil {
			e.closeHandles()
			return nil, fmt.Errorf("DNS yönlendirme: %w", err)
		}
		e.handles = append(e.handles, dh)
		e.dns = newDNSProxy(dh, cfg.DoH, cfg.Ayrinti)
		flushDNS()
		go e.dns.run(&e.closing)
	}
	go e.loop()
	return e, nil
}

func (e *Engine) closeHandles() {
	for _, x := range e.handles {
		wdClose(x)
	}
}

// Stop tutamaçları kapatır ve döngünün bitmesini bekler.
func (e *Engine) Stop() {
	e.once.Do(func() {
		e.closing.Store(true)
		e.closeHandles()
	})
	<-e.done
}

// Done, motor durduğunda kapanır.
func (e *Engine) Done() <-chan struct{} { return e.done }

// Summary, kapanış özetini döndürür.
func (e *Engine) Summary() string {
	s := fmt.Sprintf("Kapatıldı. %d bağlantı bölündü.", e.count.Load())
	if e.dns != nil {
		s += fmt.Sprintf("\nDNS: %d sorgu DoH ile çözüldü, %d sorgu normal DNS'e bırakıldı.", e.dns.ok.Load(), e.dns.bad.Load())
	}
	return s
}

func (e *Engine) loop() {
	defer close(e.done)
	defer func() {
		if e.dns != nil {
			flushDNS()
		}
	}()
	buf := make([]byte, 0xFFFF)
	var addr wdAddress
	for {
		n, err := wdRecv(e.h, buf, &addr)
		if err != nil {
			if e.closing.Load() {
				return
			}
			log.Println("alma hatası:", err)
			continue
		}
		pkt := buf[:n]

		p, ok := parseTCP(pkt)
		var points []int
		var host string
		if ok {
			points, host = e.spec.splitPoints(p.payload())
			if len(points) > 0 && skipHost(host) {
				points = nil
				if e.cfg.Ayrinti {
					e.out(fmt.Sprintf("%-40s dokunulmadı (liste)", host))
				}
			}
		}
		if len(points) == 0 {
			if err := wdSend(e.h, pkt, &addr); err != nil {
				log.Println("gönderme hatası:", err)
			}
			continue
		}

		for _, f := range e.fakes.packets(p) {
			a := addr
			wdChecksums(f.data, &a)
			if f.badSumOff > 0 {
				f.data[f.badSumOff+1]-- // TCP checksum'ı boz: sunucu atar, DPI görür
			}
			if err := wdSend(e.h, f.data, &a); err != nil {
				log.Println("sahte paket gönderme hatası:", err)
			}
		}
		for _, s := range buildSegments(p, points, e.cfg.Ters) {
			wdChecksums(s, &addr)
			if err := wdSend(e.h, s, &addr); err != nil {
				log.Println("gönderme hatası:", err)
			}
		}
		e.count.Add(1)
		if e.cfg.Ayrinti {
			if host == "" {
				host = "(SNI bulunamadı)"
			}
			e.out(fmt.Sprintf("%-40s bölündü %v", host, points))
		}
	}
}
