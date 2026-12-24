package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// mobilHosts, Android'deki otomatik denemede kullanılan siteler.
var mobilHosts = []string{"discord.com", "www.roblox.com", "store.steampowered.com", "wattpad.com", "imgur.com"}

const mobilDoH = "https://1.1.1.1/dns-query"

// helloConn, tls.Client'ın ilk yazdığı veriyi (ClientHello) seçilen yöntemle gönderir.
type helloConn struct {
	*net.TCPConn
	y    mobilYontem
	once bool
}

func (h *helloConn) Write(b []byte) (int, error) {
	if h.once {
		return h.TCPConn.Write(b)
	}
	h.once = true
	if _, err := sendHello(h.TCPConn, b, h.y); err != nil {
		return 0, err
	}
	return len(b), nil
}

// mobilProbe, siteye gerçek bir TLS el sıkışması yapar (sertifika doğrulanır).
func mobilProbe(ctx context.Context, ip, host string, y mobilYontem) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(ip, "443"))
	if err != nil {
		return err
	}
	defer c.Close()
	return tls.Client(&helloConn{TCPConn: c.(*net.TCPConn), y: y}, &tls.Config{ServerName: host}).HandshakeContext(ctx)
}

// lookupA, adı DoH ile çözüp ilk IPv4 adresini döndürür.
func lookupA(d *dohClient, host string) (string, error) {
	r, err := d.resolve(buildQuery(host))
	if err != nil {
		return "", err
	}
	if ip := firstA(r); ip != "" {
		return ip, nil
	}
	return "", errors.New("adres bulunamadı")
}

// mobilOto, engelli siteleri bulup yöntemleri dener; en çok siteyi açanlardan
// listede ilk gelenin numarasını döndürür. -1: hiçbiri çalışmadı ya da engel bulunamadı.
func mobilOto(ctx context.Context, out func(string)) int {
	d := newDoHClient(mobilDoH, false)
	defer d.tr.CloseIdleConnections()
	sadeceDNS := len(mobilYontemler) - 1

	type hedef struct{ host, ip string }
	var engelli []hedef
	var mu sync.Mutex
	acik, cozulmedi := 0, 0
	out("Siteler yöntem olmadan deneniyor...")
	each(mobilHosts, func(h string) {
		ip, err := lookupA(d, h)
		if err == nil {
			if err = mobilProbe(ctx, ip, h, mobilYontem{}); err != nil {
				err = mobilProbe(ctx, ip, h, mobilYontem{})
			}
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				acik++
				out("  " + h + ": SNI engeli yok")
			} else {
				engelli = append(engelli, hedef{h, ip})
				out("  " + h + ": engelli")
			}
			return
		}
		mu.Lock()
		defer mu.Unlock()
		cozulmedi++
		out("  " + h + ": adresi bulunamadı")
	})
	if ctx.Err() != nil {
		return -1
	}
	if len(engelli) == 0 {
		if acik == 0 {
			out("Hiçbir siteye ulaşılamadı. İnternet bağlantına bak.")
			return -1
		}
		out("Bu ağda SNI engeli yok, DNS'i DoH ile çözmek yetiyor.")
		return sadeceDNS
	}

	type sonuc struct {
		n     int
		sure  time.Duration // açılan sitelerin ortalama el sıkışma süresi
		kalan []string
	}
	out("Yöntemler deneniyor...")
	sonuclar := make([]sonuc, len(mobilYontemler))
	sem := make(chan struct{}, 3) // aynı anda en fazla 3 yöntem
	var wg sync.WaitGroup
	for i, y := range mobilYontemler {
		if i == sadeceDNS {
			continue
		}
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			var s sonuc
			var m sync.Mutex
			each(engelli, func(t hedef) {
				var err error
				var sure time.Duration
				for range 2 { // tek bir şanssız bağlantı yüzünden eleme
					b := time.Now()
					err = mobilProbe(ctx, t.ip, t.host, y)
					sure = time.Since(b)
					if err == nil {
						break
					}
				}
				m.Lock()
				defer m.Unlock()
				if err == nil {
					s.n++
					s.sure += sure
				} else {
					s.kalan = append(s.kalan, t.host)
				}
			})
			if ctx.Err() != nil {
				return
			}
			line := fmt.Sprintf("  %d/%d  %s", s.n, len(engelli), y.Ad)
			if s.n > 0 {
				s.sure /= time.Duration(s.n)
				line += fmt.Sprintf(" (%d ms)", s.sure.Milliseconds())
				if len(s.kalan) > 0 {
					line += ", açılmayan: " + strings.Join(s.kalan, ", ")
				}
			}
			sonuclar[i] = s
			out(line)
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return -1
	}
	best := -1
	for i, s := range sonuclar {
		if s.n > 0 && (best < 0 || s.n > sonuclar[best].n) { // eşitlikte listede önce gelen
			best = i
		}
	}
	if best < 0 {
		out("Hiçbir yöntem çalışmadı. IP engeli olabilir; o durumda gerçek VPN gerekir.")
	}
	return best
}

// each, f'yi her öğe için aynı anda çalıştırıp hepsini bekler.
func each[T any](items []T, f func(T)) {
	var wg sync.WaitGroup
	for _, it := range items {
		wg.Go(func() { f(it) })
	}
	wg.Wait()
}

// buildQuery, host için bir A sorgusu üretir.
func buildQuery(host string) []byte {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(host, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

// firstA, DNS cevabındaki ilk A kaydını okur.
func firstA(r []byte) string {
	if len(r) < 12 {
		return ""
	}
	skip := func(i int) int { // bir adın sonrasına geçer
		for i < len(r) {
			switch b := r[i]; {
			case b == 0:
				return i + 1
			case b >= 0xC0:
				return i + 2
			default:
				i += 1 + int(b)
			}
		}
		return len(r)
	}
	i := 12
	for n := be16(r[4:]); n > 0; n-- {
		i = skip(i) + 4
	}
	for n := be16(r[6:]); n > 0; n-- {
		i = skip(i)
		if i+10 > len(r) {
			return ""
		}
		typ, l := be16(r[i:]), be16(r[i+8:])
		i += 10
		if i+l > len(r) {
			return ""
		}
		if typ == 1 && l == 4 {
			return net.IP(r[i : i+4]).String()
		}
		i += l
	}
	return ""
}
