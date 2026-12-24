//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"unsafe"
)

// DPP_ONIZLEME=<klasör> go test -run Onizleme: pencereyi ekran dışında kurup her durumun
// görüntüsünü PNG olarak yazar. Yönetici gerekmez, motor açılmaz, ayarlar değişmez.
func TestOnizleme(t *testing.T) {
	dir := os.Getenv("DPP_ONIZLEME")
	if dir == "" {
		t.Skip("DPP_ONIZLEME ayarlı değil")
	}
	runtime.LockOSThread()
	enableVisualStyles()
	pSetProcessDPIAware.Call()
	log.SetFlags(log.Ltime)
	log.SetOutput(logWriter{})
	defer log.SetOutput(os.Stderr)

	for _, dpi := range []int32{96, 144} {
		a := app
		a.dpi, a.engine, a.busy = dpi, nil, false
		clear(a.dugmeler)
		a.create()
		pSetWindowPos := user32.NewProc("SetWindowPos")
		pSetWindowPos.Call(a.hwnd, 0, ^uintptr(9999), 0, 0, 0, 0x1|0x4|0x10|0x40) // ekran dışı, odak almadan göster
		cek := func(ad string) {
			pompa(200 * time.Millisecond)
			if err := pencereyiYaz(a.hwnd, filepath.Join(dir, ad+map[int32]string{96: "", 144: "-150"}[dpi]+".png")); err != nil {
				t.Error(err)
			}
		}
		cek("kapali")
		log.Println("Yöntem aranıyor...")
		log.Println("  discord.com: SNI engeli var")
		a.beginBusy("Yöntem aranıyor", "Bir dakika sürebilir")
		cek("mesgul")
		a.engine, a.basladi = &Engine{dns: &dnsProxy{}}, time.Now().Add(-83*time.Minute)
		a.engine.count.Store(128)
		a.engine.dns.ok.Store(1542)
		a.bosta()
		a.verbose.acik, a.toggle.uzerinde = true, true
		tazele(a.verbose.h)
		log.Println("Başlatıldı:", presets[0].Name)
		cek("acik")
		a.engine = nil
		a.trayDelete()
		pDestroyWindow.Call(a.hwnd)
		pompa(50 * time.Millisecond)
	}
}

// DPP_ONIZLEME ile: düğmelere gerçekten basıp durumu ve kaydedilen ayarı kontrol eder.
func TestDugmeler(t *testing.T) {
	if os.Getenv("DPP_ONIZLEME") == "" {
		t.Skip("DPP_ONIZLEME ayarlı değil")
	}
	t.Setenv("AppData", t.TempDir()) // gerçek ayar.json'a dokunma
	runtime.LockOSThread()
	a := app
	a.dpi, a.engine, a.busy = 96, nil, false
	clear(a.dugmeler)
	a.create()
	defer func() { a.trayDelete(); pDestroyWindow.Call(a.hwnd) }()
	bas := func(d *dugme) { send(d.h, 0xF5, 0, 0) } // BM_CLICK

	if !a.quic.acik || a.verbose.acik {
		t.Fatal("ilk ayarlar beklenen gibi değil")
	}
	bas(a.quic)
	bas(a.verbose)
	if s := loadSettings(); s.Quic || !s.Ayrinti || !s.DoH {
		t.Errorf("anahtarlar kaydedilmedi: %+v", s)
	}
	send(a.hwnd, wmCommand, idDoH|5<<16, a.doh.h) // hızlı ikinci tık
	if a.doh.acik {
		t.Error("çift tık sayılmadı")
	}
	send(a.hwnd, wmCommand, 2, 0) // Esc hiçbir ayarı değiştirmemeli
	if a.doh.acik || a.quic.acik || !a.verbose.acik {
		t.Error("Esc bir ayarı değiştirdi")
	}

	son := make(chan struct{})
	close(son)
	a.engine, a.basladi = &Engine{done: son}, time.Now()
	a.bosta()
	if a.toggle.ad != "Durdur" || a.durum.ad != "Açık" {
		t.Error("açık durumu görünmüyor")
	}
	bas(a.toggle)
	if !a.busy {
		t.Error("durdururken meşgul olmalı")
	}
	bas(a.quic) // meşgulken ayar değişmemeli
	if a.quic.acik {
		t.Error("meşgulken ayar değişti")
	}
	pompa(100 * time.Millisecond)
	a.onTimer()
	if a.engine != nil || a.busy || a.toggle.ad != "Başlat" {
		t.Error("durmadı")
	}
}

// DPP_SIMGE=1: exe simgesini (simge.ico) yeniden üretir; sonra build.ps1'deki gibi .syso yapılır.
func TestSimgeYaz(t *testing.T) {
	if os.Getenv("DPP_SIMGE") == "" {
		t.Skip("DPP_SIMGE ayarlı değil")
	}
	boylar := []int32{16, 24, 32, 48, 64, 256}
	var govde bytes.Buffer
	bas := []byte{0, 0, 1, 0, byte(len(boylar)), 0}
	for _, n := range boylar {
		c := yeniTuval(n, n, 0)
		b := float64(n)
		c.kutu(0, 0, b, b, b*0.2, rBeyaz) // önce kapsama, sonra renk
		alfa := make([]byte, n*n)
		for i := range alfa {
			alfa[i] = c.px[i*4]
		}
		c.kutu(-b, -b, 2*b, 2*b, 0, rZemin)
		c.logo(b*0.16, b*0.16, b*0.68, rYesil, rYazi)
		img := image.NewNRGBA(image.Rect(0, 0, int(n), int(n)))
		for i := range alfa {
			img.Set(i%int(n), i/int(n), color.NRGBA{c.px[i*4+2], c.px[i*4+1], c.px[i*4], alfa[i]})
		}
		once := govde.Len()
		if err := png.Encode(&govde, img); err != nil {
			t.Fatal(err)
		}
		bas = append(bas, byte(n), byte(n), 0, 0, 1, 0, 32, 0)
		bas = binary.LittleEndian.AppendUint32(bas, uint32(govde.Len()-once))
		bas = binary.LittleEndian.AppendUint32(bas, uint32(6+16*len(boylar)+once))
	}
	if err := os.WriteFile("simge.ico", append(bas, govde.Bytes()...), 0o644); err != nil {
		t.Fatal(err)
	}
}

func pompa(d time.Duration) {
	pPeek := user32.NewProc("PeekMessageW")
	for son := time.Now().Add(d); time.Now().Before(son); {
		var m winMsg
		if r, _, _ := pPeek.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0, 1); r == 0 {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if m.message == 0x12 { // WM_QUIT: sonraki pencereyi etkilemesin
			continue
		}
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func pencereyiYaz(hwnd uintptr, path string) error {
	var rc rect
	pGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	w, h := rc.right-rc.left, rc.bottom-rc.top
	t := yeniTuval(w, h, 0)
	user32.NewProc("PrintWindow").Call(hwnd, t.dc, 2)
	img := image.NewRGBA(image.Rect(0, 0, int(w), int(h)))
	for i := 0; i < len(t.px); i += 4 {
		img.Set(i/4%int(w), i/4/int(w), color.RGBA{t.px[i+2], t.px[i+1], t.px[i], 255})
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, img)
}
