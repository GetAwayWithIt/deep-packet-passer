package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync"
	"time"
)

// sendFake, çekirdeğin veriyi kopyalamadan bizim bellekten göndermesine dayanıyor. Bazı
// Wi-Fi bağlantılarında (aynı cihazda bile değişebiliyor) çekirdek kopyalıyor; o zaman
// tekrar gönderilen paket de sahte olur ve bütün siteler bozulur. TTL sunucuya yetecek
// kadar büyükse de aynısı olur. Çekirdeğe sormak (MSG_ZEROCOPY bildirimi) yanlış sonuç
// verdiği için her ağda engelsiz bir adrese gerçek bir el sıkışma yapılıp bakılıyor.
type sahteKontrol struct {
	sync.Mutex
	m map[string]sahteSonuc // yerel IP -> sonuç
}

type sahteSonuc struct {
	ok    bool
	zaman time.Time
}

const (
	sahteGecerli = 10 * time.Minute // aynı yerel IP başka bir ağa ait olabilir
	sahteHedef   = "1.1.1.1"
	sahteAd      = "one.one.one.one"
)

// uygun, local adresli ağda y yönteminin bağlantıları bozmadığını söyler. Aynı anda açılan
// bağlantılar tek denemeyi bekler.
func (k *sahteKontrol) uygun(ctx context.Context, local string, y mobilYontem) bool {
	k.Lock()
	defer k.Unlock()
	if s, ok := k.m[local]; ok && time.Since(s.zaman) < sahteGecerli {
		return s.ok
	}
	var err error
	for range 2 {
		if err = mobilProbe(ctx, sahteHedef, sahteAd, y); err == nil || !bozuldu(err) {
			break
		}
	}
	if err == nil || bozuldu(err) {
		if k.m == nil {
			k.m = map[string]sahteSonuc{}
		}
		k.m[local] = sahteSonuc{err == nil, time.Now()}
	}
	return err == nil // zaman aşımı gibi belirsiz sonuçlar saklanmaz, güvenli yol seçilir
}

// bozuldu, hatanın ağdan değil, sunucuya sahte veri gitmesinden kaynaklandığını söyler.
func bozuldu(err error) bool {
	var ne net.Error
	var alert tls.AlertError
	var cert x509.HostnameError
	if errors.As(err, &alert) || errors.As(err, &cert) {
		return true
	}
	return !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) &&
		!(errors.As(err, &ne) && ne.Timeout()) && isTLSErr(err)
}

func isTLSErr(err error) bool {
	var op *net.OpError // crypto/tls uyarıları OpError{Op: "remote error" / "local error"} içinde gelir
	return errors.As(err, &op) && (op.Op == "remote error" || op.Op == "local error")
}
