package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	tunMTU     = 1500 // DppVpnService.java ile aynı olmalı
	tunNIC     = 1
	udpBosta   = 2 * time.Minute
	dnsBosta   = 15 * time.Second
	helloBekle = 500 * time.Millisecond
)

// Tunel, Android VpnService'in verdiği TUN'dan gelen bağlantıları telefonun içinde karşılar
// ve normal soketlerle dışarı taşır. Uygulamamız VPN'in dışında tutulduğu için dışarı
// açılan soketler tünele geri dönmez.
type Tunel struct {
	y       mobilYontem
	sahte   sahteKontrol
	doh     *dohClient
	st      *stack.Stack
	ep      *channel.Endpoint
	tun     *os.File
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	out     func(string) // nil değilse her bağlantı yazılır
	bolunen atomic.Uint64
	dnsOK   atomic.Uint64
	dnsHata atomic.Uint64
}

// startTunel fd'nin sahibi olur; hata dönse bile fd'yi kapatır.
func startTunel(fd int, y mobilYontem, out func(string)) (*Tunel, error) {
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	t := &Tunel{y: y, doh: newDoHClient(mobilDoH, false), tun: os.NewFile(uintptr(fd), "tun"), out: out}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	t.ep = channel.New(1024, tunMTU, "")
	t.st = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	fail := func(what string, err tcpip.Error) (*Tunel, error) {
		t.cancel()
		t.st.Destroy()
		t.tun.Close()
		return nil, fmt.Errorf("%s: %s", what, err)
	}
	sack := tcpip.TCPSACKEnabled(true)
	if err := t.st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fail("SACK", err)
	}
	if err := t.st.CreateNIC(tunNIC, t.ep); err != nil {
		return fail("NIC", err)
	}
	// Tünele gelen her hedef adresi bizimmiş gibi kabul et, cevabı o adresten yolla.
	if err := t.st.SetPromiscuousMode(tunNIC, true); err != nil {
		return fail("promiscuous", err)
	}
	if err := t.st.SetSpoofing(tunNIC, true); err != nil {
		return fail("spoofing", err)
	}
	t.st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: tunNIC}})
	t.st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(t.st, 0, 1024, t.onTCP).HandlePacket)
	t.st.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(t.st, t.onUDP).HandlePacket)

	t.wg.Go(t.readTun)
	t.wg.Go(t.writeTun)
	return t, nil
}

func (t *Tunel) Stop() {
	t.cancel()
	t.tun.Close()
	t.wg.Wait()
	t.ep.Close()
	t.st.Destroy()
	t.doh.tr.CloseIdleConnections()
}

func (t *Tunel) readTun() {
	buf := make([]byte, 0xFFFF)
	for {
		n, err := t.tun.Read(buf)
		if err != nil {
			return
		}
		if n < 20 || buf[0]>>4 != 4 { // sadece IPv4 yönlendiriliyor
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf[:n])})
		t.ep.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}
}

func (t *Tunel) writeTun() {
	for {
		pkt := t.ep.ReadContext(t.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		_, err := t.tun.Write(v.AsSlice())
		v.Release()
		pkt.DecRef()
		if errors.Is(err, os.ErrClosed) {
			return
		}
	}
}

func (t *Tunel) onTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	accept := func() *gonet.TCPConn {
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return nil
		}
		r.Complete(false)
		return gonet.NewTCPConn(&wq, ep)
	}
	if id.Local.Port() == 53 {
		if c := accept(); c != nil {
			t.dnsTCP(c)
		}
		return
	}
	// Önce dışarı bağlan: hedef kapalıysa uygulama da "bağlantı reddedildi" görsün.
	d := net.Dialer{Timeout: 10 * time.Second, KeepAliveConfig: net.KeepAliveConfig{
		Enable: true, Idle: 5 * time.Minute, Interval: 30 * time.Second, Count: 4, // sık keepalive pil yer
	}}
	oc, err := d.DialContext(t.ctx, "tcp4", id.Local.String())
	if err != nil {
		r.Complete(true)
		return
	}
	out := oc.(*net.TCPConn)
	in := accept()
	if in == nil {
		out.Close()
		return
	}
	t.relay(in, out, id.Local.Port() == 443)
}

func (t *Tunel) relay(in *gonet.TCPConn, out *net.TCPConn, tlsPort bool) {
	defer in.Close()
	defer out.Close()
	stop := context.AfterFunc(t.ctx, func() { in.Close(); out.Close() })
	defer stop()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(in, out)
		if err != nil {
			in.Close() // karşı taraf koptu: diğer yönü de bırak
			return
		}
		in.CloseWrite()
	}()
	err := error(nil)
	if tlsPort {
		err = t.firstData(in, out)
	}
	if err == nil {
		_, err = io.Copy(out, in)
	}
	if err != nil {
		out.Close()
	} else {
		out.CloseWrite()
	}
	<-done
}

// firstData, bağlantının ilk verisini okur; ClientHello ise yöntemi uygulayarak gönderir.
func (t *Tunel) firstData(in net.Conn, out *net.TCPConn) error {
	buf := make([]byte, 5+16<<10)
	n, err := in.Read(buf)
	if n == 0 {
		return err
	}
	if buf[0] == 0x16 { // TLS el sıkışması: kaydın tamamı gelene kadar kısa süre bekle
		in.SetReadDeadline(time.Now().Add(helloBekle))
		for n < len(buf) && (n < 5 || n < 5+be16(buf[3:])) {
			m, err := in.Read(buf[n:])
			n += m
			if err != nil {
				break
			}
		}
		in.SetReadDeadline(time.Time{})
	}
	y := t.y
	if y.Sahte > 0 && !t.sahte.uygun(t.ctx, out.LocalAddr().(*net.TCPAddr).IP.String(), y) {
		y = mobilYontemler[0] // bu ağda sahte paket bağlantıyı bozuyor: TLS kaydı bölme
	}
	host, err := sendHello(out, buf[:n], y)
	if host != "" && err == nil {
		t.bolunen.Add(1)
	}
	if t.out != nil && host != "" {
		if err != nil {
			t.out(fmt.Sprintf("%s: %v", host, err))
		} else {
			t.out(host + " (" + y.Ad + ")")
		}
	}
	return err
}

// onUDP false dönerse yığın uygulamaya "port kapalı" (ICMP) yollar.
func (t *Tunel) onUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	if id.Local.Port() == 443 {
		return false // QUIC: uygulama hemen TCP'ye (TLS) düşsün
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		return true
	}
	in := gonet.NewUDPConn(&wq, ep)
	if id.Local.Port() == 53 {
		go t.dnsUDP(in)
		return true
	}
	go func() {
		defer in.Close()
		oc, err := (&net.Dialer{}).DialContext(t.ctx, "udp4", id.Local.String())
		if err != nil {
			return
		}
		defer oc.Close()
		stop := context.AfterFunc(t.ctx, func() { in.Close(); oc.Close() })
		defer stop()
		// İki yönden birinde trafik olduğu sürece oturum açık kalır (oyunlarda tek yön susabilir).
		var son atomic.Int64
		son.Store(time.Now().UnixNano())
		tasi := func(dst, src net.Conn) {
			buf := make([]byte, 0xFFFF)
			for {
				src.SetReadDeadline(time.Now().Add(udpBosta))
				n, err := src.Read(buf)
				if err != nil {
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, son.Load())) < udpBosta {
						continue
					}
					break
				}
				son.Store(time.Now().UnixNano())
				dst.Write(buf[:n])
			}
			in.Close()
			oc.Close()
		}
		go tasi(in, oc)
		tasi(oc, in)
	}()
	return true
}

func (t *Tunel) dnsUDP(c *gonet.UDPConn) {
	defer c.Close()
	stop := context.AfterFunc(t.ctx, func() { c.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	buf := make([]byte, 4096)
	for {
		c.SetReadDeadline(time.Now().Add(dnsBosta))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		wg.Go(func() {
			if r := t.cevap(q); r != nil {
				c.Write(r)
			}
		})
	}
}

// dnsTCP: TCP üzerinden DNS'te her mesajın başında 2 baytlık uzunluk var.
func (t *Tunel) dnsTCP(c *gonet.TCPConn) {
	defer c.Close()
	stop := context.AfterFunc(t.ctx, func() { c.Close() })
	defer stop()
	for {
		c.SetReadDeadline(time.Now().Add(dnsBosta))
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		q := make([]byte, be16(l[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		r := t.cevap(q)
		if r == nil {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...)); err != nil {
			return
		}
	}
}

// cevap, sorguyu DoH ile çözer. Tünelde IPv6 olmadığı için AAAA sorgularına boş cevap döner.
// DoH'a ulaşılamazsa sorgu cevapsız kalır; operatörün zehirli DNS'ine hiç düşülmez.
func (t *Tunel) cevap(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	if sorguTuru(q) == 28 {
		r := append([]byte(nil), q...)
		r[2] |= 0x80 // cevap
		r[3] = 0x80  // özyineleme var, hata yok
		return r
	}
	r, err := t.doh.resolve(q)
	if err != nil {
		t.dnsHata.Add(1)
		if t.out != nil {
			t.out(fmt.Sprintf("DNS hatası: %v", err))
		}
		return nil
	}
	t.dnsOK.Add(1)
	return r
}

func sorguTuru(q []byte) int {
	i := 12
	for i < len(q) && q[i] != 0 {
		i += 1 + int(q[i])
	}
	if be16(q[4:]) != 1 || i+3 > len(q) {
		return 0
	}
	return be16(q[i+1:])
}
