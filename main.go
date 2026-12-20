//go:build windows

package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// buildMode, derlerken -ldflags "-X main.buildMode=gui" ile pencereli sürüme çevrilir.
var buildMode = "cli"

func main() {
	if buildMode == "gui" {
		runGUI()
		return
	}
	d := defaultConfig()
	var c Config
	flag.StringVar(&c.Bol, "bol", d.Bol, "bölme konumları, virgülle: sayı (bayt) ya da 'sni' (sunucu adının ortası). Ör: 1,sni")
	flag.BoolVar(&c.Ters, "ters", d.Ters, "parçaları ters sırayla gönder")
	flag.BoolVar(&c.Quic, "quic-engelle", d.Quic, "QUIC'i (UDP 443) engelle ki tarayıcı TLS'e düşsün")
	flag.StringVar(&c.DoH, "doh", d.DoH, "DNS sorgularını bu DoH adresine yönlendir (boş bırakılırsa kapalı). URL'de IP olmalı")
	flag.BoolVar(&c.Ayrinti, "v", d.Ayrinti, "her bağlantıyı yazdır")
	flag.StringVar(&c.Sahte, "sahte", d.Sahte, "gerçek paketten önce sahte ClientHello gönder, virgülle: ttl, seq, chksum")
	flag.IntVar(&c.TTL, "ttl", d.TTL, "sahte 'ttl' paketinin TTL değeri (DPI'a ulaşıp sunucuya ulaşmamalı)")
	sure := flag.Duration("sure", 0, "bu kadar süre sonra kendiliğinden kapan (ör. 60s); test için")
	oto := flag.Bool("oto", false, "hazır yöntemleri deneyip bu operatörde çalışanı bul, sonra onunla başla")
	hepsi := flag.Bool("hepsi", false, "bütün hazır yöntemleri deneyip rapor ver, en uygunuyla başla (DoH açılır)")
	flag.Parse()

	if *hepsi {
		i, err := autoDetectAll(c, func(s string) { fmt.Println(s) })
		if err != nil {
			log.Fatal(err)
		}
		if c.DoH == "" {
			c.DoH = defaultConfig().DoH
		}
		fmt.Println("Seçilen:", presets[i].Name)
		c = presets[i].apply(c)
	} else if *oto {
		i, needDoH, err := autoDetect(c, func(s string) { fmt.Println(s) })
		if err != nil {
			log.Fatal(err)
		}
		if needDoH && c.DoH == "" {
			c.DoH = defaultConfig().DoH
			fmt.Println("DNS engeli var, DoH açıldı.")
		}
		p := presets[i]
		fmt.Printf("Bulundu: %s  (bayraklar: -bol %s -sahte %q -ttl %d -ters=%v)\n", p.Name, p.Bol, p.Sahte, p.TTL, p.Ters)
		c = p.apply(c)
	}

	e, err := startEngine(c, func(s string) { fmt.Println(s) })
	if err != nil {
		log.Fatal(err)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; e.Stop() }()
	if *sure > 0 {
		time.AfterFunc(*sure, e.Stop)
	}

	dohText := c.DoH
	if dohText == "" {
		dohText = "kapalı"
	}
	fmt.Printf("DeepPacketPasser çalışıyor (bol=%s ters=%v sahte=%q ttl=%d quic-engelle=%v doh=%s). Çıkmak için Ctrl+C.\n",
		c.Bol, c.Ters, c.Sahte, c.TTL, c.Quic, dohText)
	fmt.Println("Not: tarayıcı açıksa kapatıp yeniden aç (kendi DNS önbelleği eski kayıtları tutuyor).")
	<-e.Done()
	fmt.Println(e.Summary())
}
