package main

import (
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// Android'de root olmadan ham paket gönderilemiyor. Bu yüzden aynı işler normal bir
// TCP soketinin ayarlarıyla yapılıyor.

// mobilYontem, Android'de root'suz kullanılabilen bir yöntem.
type mobilYontem struct {
	Ad    string
	Bol   bool // SNI ortasından ayrı TCP paketlerine böl
	Sahte int  // >0: ilk parça önce bu TTL ile sahte içerikle gider
	Ters  bool // ilk parça TTL 1 ile gider (yolda ölür), sunucuya ikinciden sonra ulaşır
	Acil  bool // ilk parçanın sonuna "acil" (OOB) bir bayt ekle: sunucu atar, DPI ada karıştırır
	Kayit bool // ClientHello'yu iki TLS kaydına böl
}

// Sıra Java tarafındaki kayıtlı ayarla aynı: yeni yöntemleri sona ekle.
var mobilYontemler = []mobilYontem{
	{Ad: "TLS kaydı bölme", Kayit: true},
	{Ad: "Sahte paket, TTL 5", Bol: true, Sahte: 5},
	{Ad: "Sahte paket, TTL 8", Bol: true, Sahte: 8},
	{Ad: "Sahte paket, TTL 4", Bol: true, Sahte: 4},
	{Ad: "Sahte paket, TTL 11", Bol: true, Sahte: 11},
	{Ad: "Acil bayt", Bol: true, Acil: true},
	{Ad: "Acil bayt + ters sıra", Bol: true, Acil: true, Ters: true},
	{Ad: "TLS kaydı bölme + ters sıra", Bol: true, Ters: true, Kayit: true},
	{Ad: "Ters sıra", Bol: true, Ters: true},
	{Ad: "Sadece bölme", Bol: true},
	{Ad: "Sadece DNS (DoH), bölme yok"},
}

// sahteBekleme: sahte parçanın telefondan çıkması için tanınan süre. Bellek bundan önce
// gerçek içerikle değiştirilirse DPI sahte yerine gerçeği görür.
const sahteBekleme = 10 * time.Millisecond

// sendHello, bir ClientHello'yu seçilen yöntemle gönderir. host, bulunan SNI.
func sendHello(c *net.TCPConn, hello []byte, y mobilYontem) (host string, err error) {
	off, n, ok := findSNI(hello)
	if ok {
		host = string(hello[off : off+n])
	}
	if !ok || skipHost(host) || (!y.Bol && !y.Kayit) {
		_, err = c.Write(hello)
		return host, err
	}
	cut := off + n/2
	if y.Kayit {
		if b, ok := splitRecord(hello, cut); ok {
			hello = b
			cut += 5 // araya ikinci kaydın başlığı girdi: kesim artık onun hemen arkası
		}
	}
	switch {
	case !y.Bol:
		_, err = c.Write(hello)
		return host, err
	case y.Sahte > 0:
		err = sendFake(c, hello[:cut], fakePayload(hello)[:cut], y.Sahte)
	case y.Ters:
		err = withTTL(c, 1, func() error {
			if err := sendFirst(c, hello[:cut], y.Acil); err != nil {
				return err
			}
			time.Sleep(sahteBekleme)
			return nil
		})
	default:
		err = sendFirst(c, hello[:cut], y.Acil)
	}
	if err != nil {
		return host, err
	}
	_, err = c.Write(hello[cut:])
	return host, err
}

// sendFirst, ilk parçayı gönderir; acil ise sonuna sunucunun akıştan attığı bir bayt ekler.
func sendFirst(c *net.TCPConn, b []byte, acil bool) error {
	if !acil {
		_, err := c.Write(b)
		return err
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	msg := append(append([]byte(nil), b...), 'a')
	var n int
	var serr error
	if err := raw.Write(func(fd uintptr) bool {
		n, serr = unix.SendmsgN(int(fd), msg, nil, nil, unix.MSG_OOB|unix.MSG_NOSIGNAL)
		return serr != unix.EAGAIN
	}); err != nil {
		return err
	}
	if serr == nil && n != len(msg) {
		serr = fmt.Errorf("acil bayt: %d/%d gönderildi", n, len(msg))
	}
	return serr
}

// splitRecord, tek kayıtlık bir ClientHello'yu cut konumundan iki TLS kaydına böler.
func splitRecord(hello []byte, cut int) ([]byte, bool) {
	if len(hello) < 5 || cut <= 5 || cut >= len(hello) || be16(hello[3:]) != len(hello)-5 {
		return nil, false
	}
	hdr := func(l int) []byte { return []byte{hello[0], hello[1], hello[2], byte(l >> 8), byte(l)} }
	out := append(hdr(cut-5), hello[5:cut]...)
	out = append(out, hdr(len(hello)-cut)...)
	return append(out, hello[cut:]...), true
}

// withTTL, f çalışırken soketten çıkan paketlerin TTL'ini düşürür, sonra eski değere döner.
func withTTL(c *net.TCPConn, ttl int, f func() error) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var old int
	var serr error
	if err := raw.Control(func(fd uintptr) {
		if old, serr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL); serr == nil {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
		}
	}); err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("TTL ayarı: %w", serr)
	}
	ferr := f()
	if err := raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, old)
	}); err != nil {
		return err
	}
	if ferr != nil {
		return ferr
	}
	return serr
}

// sendFake, real yerine önce aynı boyda fake'i düşük TTL ile gönderir: DPI görür, sunucuya
// ulaşmadan yolda ölür. Veri çekirdeğe kopyalanmadan (vmsplice) verildiği için belleği
// sonradan real ile değiştirince, çekirdeğin kayıp sanıp tekrar yolladığı paket gerçek olur.
// (ByeDPI'ın kullandığı numara.)
func sendFake(c *net.TCPConn, real, fake []byte, ttl int) error {
	// Boru 16 sayfa (64 KB) alır; ClientHello parçası bunun çok altında olmalı.
	if len(real) == 0 || len(real) != len(fake) || len(real) > 32<<10 {
		return fmt.Errorf("sahte parça boyu uygun değil: %d", len(real))
	}
	mem, err := unix.Mmap(-1, 0, len(real), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return fmt.Errorf("mmap: %w", err)
	}
	defer unix.Munmap(mem) // sayfalar, soket kuyruğu bırakana kadar çekirdekte yaşar
	copy(mem, fake)

	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])
	iov := unix.Iovec{Base: &mem[0]}
	iov.SetLen(len(mem))
	if n, err := unix.Vmsplice(p[1], []unix.Iovec{iov}, unix.SPLICE_F_GIFT); err != nil || n != len(mem) {
		return fmt.Errorf("vmsplice %d/%d: %v", n, len(mem), err)
	}

	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	return withTTL(c, ttl, func() error {
		left := len(mem)
		var serr error
		werr := raw.Write(func(fd uintptr) bool {
			for left > 0 {
				n, err := unix.Splice(p[0], nil, int(fd), nil, left, unix.SPLICE_F_NONBLOCK)
				if err == unix.EINTR {
					continue
				}
				if err == unix.EAGAIN {
					return false
				}
				if err != nil || n == 0 {
					serr = fmt.Errorf("splice: %v (kalan %d)", err, left)
					return true
				}
				left -= int(n)
			}
			return true
		})
		// Hata olsa da gerçek içeriği koy: kuyruktaki sahte veri sunucuya gitmesin.
		time.Sleep(sahteBekleme)
		copy(mem, real)
		if serr != nil {
			return serr
		}
		return werr
	})
}
