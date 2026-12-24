package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"syscall"
	"testing"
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
)

func live(t *testing.T) {
	if os.Getenv("DPP_LIVE") == "" {
		t.Skip("DPP_LIVE ayarlı değil")
	}
}

func TestSplitRecord(t *testing.T) {
	h := buildClientHello("discord.com")
	off, n, _ := findSNI(h)
	cut := off + n/2
	b, ok := splitRecord(h, cut)
	if !ok {
		t.Fatal("bölünmedi")
	}
	l1 := be16(b[3:])
	r2 := b[5+l1:]
	if got := append(append([]byte(nil), b[5:5+l1]...), r2[5:]...); !bytes.Equal(got, h[5:]) || be16(r2[3:]) != len(r2)-5 {
		t.Fatal("kayıtlar birleşince asıl ClientHello çıkmıyor")
	}
	if !bytes.Equal(r2[5:], h[cut:]) {
		t.Fatal("kesim yeri yanlış")
	}
}

// Yerel sunucuya her yöntemle giden veri, sahte parçaya rağmen eksiksiz ve gerçek olmalı.
// (Yerelde TTL paketi öldürmediği için sahte yöntem burada ancak "ters" ve "bölme" ile sınanır.)
func TestSendHelloYerel(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	h := buildClientHello("discord.com")
	for _, y := range mobilYontemler {
		if y.Sahte > 0 || y.Kayit {
			continue
		}
		c, err := net.Dial("tcp4", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, _ := l.Accept()
		if host, err := sendHello(c.(*net.TCPConn), h, y); err != nil || host != "discord.com" {
			t.Fatal(y.Ad, host, err)
		}
		c.Close()
		got, _ := io.ReadAll(s)
		s.Close()
		if !bytes.Equal(got, h) {
			t.Errorf("%s: veri bozuldu", y.Ad)
		}
	}
}

func TestOtoLive(t *testing.T) {
	live(t)
	t.Log("seçilen:", mobilOto(context.Background(), func(s string) { t.Log(s) }))
}

// Sahte yöntemin gecikmesi ve engelsiz bir sitede sağlamlığı.
func TestSahteLive(t *testing.T) {
	live(t)
	ip, err := lookupA(newDoHClient(mobilDoH, false), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, y := range mobilYontemler {
		ok := 0
		var top time.Duration
		for range 4 {
			b := time.Now()
			if err := mobilProbe(context.Background(), ip, "example.com", y); err == nil {
				ok++
				top += time.Since(b)
			} else {
				t.Log(y.Ad, err)
			}
		}
		if ok > 0 {
			t.Logf("%-32s %d/4, ortalama %v", y.Ad, ok, (top / time.Duration(ok)).Round(time.Millisecond))
		}
	}
}

// Tünelin tamamı: bir soket çifti TUN yerine geçer, karşı ucunda "uygulama" rolünde ikinci
// bir ağ yığını var. DNS + TLS + HTTP uçtan uca geçer.
func TestTunelLive(t *testing.T) {
	live(t)
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatal(err)
	}
	tun, err := startTunel(fds[0], mobilYontemler[1], func(s string) { t.Log("tünel:", s) })
	if err != nil {
		t.Fatal(err)
	}
	syscall.SetNonblock(fds[1], true)
	f := os.NewFile(uintptr(fds[1]), "app")
	ep := channel.New(1024, tunMTU, "")
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	st.CreateNIC(1, ep)
	addr := netip.MustParsePrefix("10.111.0.1/32")
	st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr}, stack.AddressProperties{})
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	go func() {
		buf := make([]byte, 0xFFFF)
		for {
			n, err := f.Read(buf)
			if err != nil || n == 0 {
				return
			}
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf[:n])})
			ep.InjectInbound(ipv4.ProtocolNumber, p)
			p.DecRef()
		}
	}()
	go func() {
		for p := ep.ReadContext(context.Background()); p != nil; p = ep.ReadContext(context.Background()) {
			v := p.ToView()
			f.Write(v.AsSlice())
			p.DecRef()
		}
	}()
	full := func(ip string, port uint16) tcpip.FullAddress {
		return tcpip.FullAddress{NIC: 1, Addr: netip.MustParseAddr(ip), Port: port}
	}
	dns := func(host string) string {
		a := full("10.111.0.2", 53)
		c, err := gonet.DialUDP(st, nil, &a, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write(buildQuery(host))
		c.SetReadDeadline(time.Now().Add(8 * time.Second))
		b := make([]byte, 2048)
		n, err := c.Read(b)
		if err != nil {
			t.Fatal("dns:", err)
		}
		return firstA(b[:n])
	}
	cl := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{},
		DialContext: func(ctx context.Context, _, a string) (net.Conn, error) {
			h, _, _ := net.SplitHostPort(a)
			return gonet.DialContextTCP(ctx, st, full(dns(h), 443), ipv4.ProtocolNumber)
		},
	}}
	for _, u := range []string{"https://example.com/", "https://store.steampowered.com/", "https://discord.com/", "https://speed.cloudflare.com/__down?bytes=5000000"} {
		b := time.Now()
		r, err := cl.Get(u)
		if err != nil {
			t.Errorf("%s: %v", u, err)
			continue
		}
		n, err := io.Copy(io.Discard, r.Body)
		r.Body.Close()
		t.Logf("%s: %d, %d bayt, %v (%v)", u, r.StatusCode, n, time.Since(b).Round(time.Millisecond), err)
	}
	// QUIC hemen reddedilmeli, bekletmemeli.
	a := full("1.1.1.1", 443)
	if c, err := gonet.DialUDP(st, nil, &a, ipv4.ProtocolNumber); err == nil {
		b := time.Now()
		c.Write([]byte("x"))
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, err := c.Read(make([]byte, 10))
		t.Logf("QUIC: %v (%v)", err, time.Since(b).Round(time.Millisecond))
		c.Close()
	}
	b := time.Now()
	tun.Stop()
	t.Logf("durdu: %v, bölünen %d, dns %d/%d", time.Since(b).Round(time.Millisecond), tun.bolunen.Load(), tun.dnsOK.Load(), tun.dnsHata.Load())
	f.Close()
}
