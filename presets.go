//go:build windows

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Preset, arayüzde seçilebilen hazır bir yöntem. Otomatik ayar bunları sırayla dener.
type Preset struct {
	Name  string
	Bol   string
	Ters  bool
	Sahte string
	TTL   int
}

// Sıra önemli: önce en az müdahaleci ve en çok çalışanlar.
var presets = []Preset{
	{"Bölme + bozuk checksum (TT'de çalışıyor)", "1,sni", false, "chksum", 4},
	{"Bölme + düşük TTL (5)", "1,sni", false, "ttl", 5},
	{"Bölme + düşük TTL (8)", "1,sni", false, "ttl", 8},
	{"Bölme + checksum + TTL (5)", "1,sni", false, "chksum,ttl", 5},
	{"Ters bölme + bozuk checksum", "1,sni", true, "chksum", 4},
	{"2. bayttan bölme + bozuk checksum", "2,sni", false, "chksum", 4},
	{"Bölme + yanlış sıra numarası", "1,sni", false, "seq", 4},
	{"Sadece bölme (sahte paket yok)", "1,sni", false, "", 4},
	// Sona eklendi ki ayar.json'daki eski numaralar kaymasın.
	{"Sadece DNS (DoH), bölme yok", "", false, "", 4},
}

// dnsOnlyPreset: engel sadece DNS'teyse (SNI'ye bakılmıyorsa) seçilen yöntem.
var dnsOnlyPreset = len(presets) - 1

func (p Preset) apply(c Config) Config {
	c.Bol, c.Ters, c.Sahte, c.TTL = p.Bol, p.Ters, p.Sahte, p.TTL
	return c
}

// Engelli olabilecek test siteleri. Otomatik ayar önce bunları bypass olmadan dener;
// açılmayanlar asıl testte kullanılır.
var probeHosts = []string{"discord.com", "www.roblox.com", "wattpad.com", "imgur.com"}

// resolveDoH, sistem DNS'ine hiç uğramadan (zehirlenme olmasın) DoH JSON API ile IPv4 adresi bulur.
func resolveDoH(ctx context.Context, dohURL, host string) (string, error) {
	u, err := url.Parse(dohURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("name", host)
	q.Set("type", "A")
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/dns-json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var body struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		}
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		return "", err
	}
	for _, a := range body.Answer {
		if a.Type == 1 && net.ParseIP(a.Data) != nil {
			return a.Data, nil
		}
	}
	return "", fmt.Errorf("%s için adres bulunamadı", host)
}

// probe, verilen IP'ye gerçek bir HTTPS isteği yapar. Sertifika da doğrulanır,
// yani operatörün araya girdiği sahte bir cevap "başarılı" sayılmaz.
// Windows'un curl.exe'si (Schannel) tarayıcılarla aynı sonucu veriyor; Go'nun kendi
// TLS'i bazı yöntemlerde farklı davrandığı için önce curl denenir.
func probe(ip, host string, timeout time.Duration) error {
	if curl, err := exec.LookPath("curl.exe"); err == nil {
		cmd := exec.Command(curl, "-s", "-o", "NUL", "--max-time", strconv.Itoa(int(timeout.Seconds())),
			"--resolve", host+":443:"+ip, "https://"+host+"/")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // konsol penceresi açılmasın
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("curl: %w", err)
		}
		return nil
	}
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(ip, "443"), &tls.Config{ServerName: host})
	if err != nil {
		return err
	}
	return conn.Close()
}

type probeTarget struct{ host, ip string }

// probeAll, hedeflerin hepsi açılırsa nil döner.
func probeAll(targets []probeTarget) error {
	errs := make(chan error, len(targets))
	for _, t := range targets {
		go func() {
			if err := probe(t.ip, t.host, 4*time.Second); err != nil {
				errs <- fmt.Errorf("%s: %w", t.host, err)
				return
			}
			errs <- nil
		}()
	}
	var first error
	for range targets {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	return first
}

// probeHost, adresi sistem DNS'iyle (yani çalışıyorsa DPP'nin DoH'u üzerinden) çözüp
// gerçek bir HTTPS isteği yapar: tarayıcının yaşadığının aynısı.
func probeHost(host string, timeout time.Duration) error {
	if curl, err := exec.LookPath("curl.exe"); err == nil {
		cmd := exec.Command(curl, "-s", "-o", "NUL", "--max-time", strconv.Itoa(int(timeout.Seconds())), "https://"+host+"/")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("curl: %w", err)
		}
		return nil
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", net.JoinHostPort(host, "443"), &tls.Config{ServerName: host})
	if err != nil {
		return err
	}
	return conn.Close()
}

// autoDetectAll, her hazır yöntemi DoH açıkken tek tek dener ve hangi sitelerin açıldığını
// raporlar. Bütün siteleri açanlar içinden en az müdahale edeni seçer ("Sadece DNS"
// yetiyorsa o, yoksa listedeki ilk tam başarılı). Motor kapalıyken çağrılmalı.
func autoDetectAll(base Config, out func(string)) (int, error) {
	if base.DoH == "" {
		base.DoH = defaultConfig().DoH
		out("Not: testler DoH açıkken yapılıyor.")
	}
	out("Bypass olmadan deneniyor...")
	flushDNS()
	var targets []string
	for _, h := range probeHosts {
		if probeHost(h, 4*time.Second) == nil {
			out(fmt.Sprintf("  %s zaten açılıyor", h))
		} else {
			out(fmt.Sprintf("  %s açılmıyor", h))
			targets = append(targets, h)
		}
	}
	if len(targets) == 0 {
		return 0, errors.New("test sitelerinin hiçbiri engelli değil; denenecek bir şey yok")
	}

	out(fmt.Sprintf("%d yöntem deneniyor (her biri birkaç saniye)...", len(presets)))
	okCount := make([]int, len(presets))
	for i, p := range presets {
		cfg := p.apply(base)
		cfg.Ayrinti = false
		e, err := startEngine(cfg, func(string) {})
		if err != nil {
			return -1, err
		}
		time.Sleep(500 * time.Millisecond) // filtreler otursun (motor açılışta DNS önbelleğini temizler)
		var failed []string
		for _, h := range targets {
			err := probeHost(h, 5*time.Second)
			if err != nil { // tek bir şanssız bağlantı yüzünden eleme
				err = probeHost(h, 5*time.Second)
			}
			if err == nil {
				okCount[i]++
			} else {
				failed = append(failed, h)
			}
		}
		e.Stop()
		line := fmt.Sprintf("  %d/%d  %s", okCount[i], len(targets), p.Name)
		if len(failed) > 0 && okCount[i] > 0 {
			line += fmt.Sprintf("  (açılmayan: %s)", strings.Join(failed, ", "))
		}
		if okCount[i] == len(targets) {
			line += "  ✓"
		}
		out(line)
	}
	flushDNS()

	best := -1
	if okCount[dnsOnlyPreset] == len(targets) {
		best = dnsOnlyPreset
	} else {
		for i, n := range okCount {
			if n == len(targets) {
				best = i
				break
			}
		}
	}
	if best < 0 {
		return -1, errors.New("hiçbir yöntem bütün siteleri açamadı (yukarıdaki listeye bak). IP engeli olabilir; o durumda VPN gerekir")
	}
	return best, nil
}

// autoDetect, çalışan ilk hazır yöntemi bulur. Motor kapalıyken çağrılmalı.
// Dönen index presets içindeki sıradır; engel yoksa ilk yöntem önerilir.
//
// needDoH true dönerse engelin bir kısmı DNS'tedir; seçilen yöntem DoH açıkken çalışır.
func autoDetect(base Config, out func(string)) (idx int, needDoH bool, err error) {
	dohURL := base.DoH
	if dohURL == "" {
		dohURL = defaultConfig().DoH
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	out("Test siteleri önce sistem DNS'i, sonra DoH ile deneniyor...")
	var blocked []probeTarget
	dnsBlocked := 0
	for _, h := range probeHosts {
		// 1) Sistem DNS'i + doğrudan bağlantı: açılıyorsa bu site engelli değil.
		sysCtx, sysCancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, sysErr := net.DefaultResolver.LookupIP(sysCtx, "ip4", h)
		sysCancel()
		if sysErr == nil && len(addrs) > 0 && probe(addrs[0].String(), h, 4*time.Second) == nil {
			out(fmt.Sprintf("  %s zaten açılıyor", h))
			continue
		}
		// 2) DoH ile doğru adres: açılıyorsa engel sadece DNS'te.
		ip, err := resolveDoH(ctx, dohURL, h)
		if err != nil {
			out(fmt.Sprintf("  %s DoH ile çözülemedi: %v", h, err))
			continue
		}
		if err := probe(ip, h, 4*time.Second); err == nil {
			out(fmt.Sprintf("  %s: engel sadece DNS'te (doğru adresle açılıyor)", h))
			dnsBlocked++
			continue
		}
		// 3) Doğru adresle de açılmıyor: SNI/DPI engeli.
		out(fmt.Sprintf("  %s: SNI engeli var", h))
		blocked = append(blocked, probeTarget{h, ip})
		if sysErr != nil || len(addrs) == 0 {
			dnsBlocked++
		}
	}
	needDoH = dnsBlocked > 0
	if len(blocked) == 0 {
		if needDoH {
			out("  SNI engeli yok, DoH tek başına yetiyor.")
			return dnsOnlyPreset, true, nil
		}
		return 0, false, errors.New("test sitelerinin hiçbiri engelli değil ya da DoH'a ulaşılamadı; varsayılan yöntem bırakıldı")
	}
	needDoH = true // SNI testleri DoH adresleriyle yapıldı; güvenli taraf: DoH açık kalsın

	for i, p := range presets {
		if i == dnsOnlyPreset {
			continue // SNI engelinde işe yaramaz
		}
		out(fmt.Sprintf("Deneniyor (%d/%d): %s", i+1, len(presets)-1, p.Name))
		cfg := p.apply(base)
		cfg.Ayrinti = false
		e, err := startEngine(cfg, func(string) {})
		if err != nil {
			return -1, false, err
		}
		time.Sleep(500 * time.Millisecond) // filtreler otursun
		err = probeAll(blocked)
		if err != nil { // tek bir şanssız bağlantı yüzünden iyi yöntemi eleme
			time.Sleep(500 * time.Millisecond)
			err = probeAll(blocked)
		}
		e.Stop()
		if err == nil {
			out("  ÇALIŞIYOR ✓")
			return i, needDoH, nil
		}
		out(fmt.Sprintf("  olmadı (%v)", err))
	}
	return -1, false, errors.New("hiçbir yöntem çalışmadı. Operatörün başka bir engelleme kullanıyor olabilir (IP engeli gibi); bu durumda VPN gerekir")
}

// Ayarlar %APPDATA%\DeepPacketPasser\ayar.json içinde saklanır.
type savedSettings struct {
	Preset  int  `json:"preset"`
	DoH     bool `json:"doh"`
	Quic    bool `json:"quic"`
	Ayrinti bool `json:"ayrinti"`
}

func settingsPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "DeepPacketPasser", "ayar.json")
}

func loadSettings() savedSettings {
	s := savedSettings{DoH: true, Quic: true}
	if b, err := os.ReadFile(settingsPath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	if s.Preset < 0 || s.Preset >= len(presets) {
		s.Preset = 0
	}
	return s
}

func saveSettings(s savedSettings) {
	p := settingsPath()
	if p == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	b, _ := json.MarshalIndent(s, "", "  ")
	_ = os.WriteFile(p, b, 0o644)
}
