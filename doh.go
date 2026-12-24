package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

// Ana DoH sunucusu takılırsa sırayla bunlar denenir. Hemen normal DNS'e düşmek
// operatörün zehirli cevabını Windows önbelleğine sokuyor (ör. apis.roblox.com).
var dohBackups = []string{"https://1.0.0.1/dns-query", "https://8.8.8.8/dns-query"}

// dohClient, ham DNS sorgularını DoH ile çözer. Windows ve Android ortak kullanır.
type dohClient struct {
	urls    []string
	client  *http.Client
	tr      *http.Transport
	verbose bool
}

func newDoHClient(url string, verbose bool) *dohClient {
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
	return &dohClient{
		urls:    urls,
		verbose: verbose,
		tr:      tr,
		// URL'de IP olduğu için bu istemci kendisi DNS sorgusu yapmaz.
		client: &http.Client{Timeout: 5 * time.Second, Transport: tr},
	}
}

// resolve sorguyu sırayla her DoH sunucusuna sorar; ilk başarılı cevabı döndürür.
func (d *dohClient) resolve(query []byte) ([]byte, error) {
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

func (d *dohClient) resolveAt(url string, query []byte) ([]byte, error) {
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
