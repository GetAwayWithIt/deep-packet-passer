//go:build windows

package main

import (
	"math"
	"unsafe"
)

// Pencerenin koyu görünümü: her düğme bellekte çizilip ekrana tek seferde basılır.
// Yuvarlak köşeler yazılımla yumuşatılıyor (GDI'nin RoundRect'i tırtıklı çiziyor).

type renk uint32 // 0xRRGGBB

func (c renk) bgr() uintptr { return uintptr(c>>16&0xFF | c&0xFF00 | c&0xFF<<16) }

// karis, c'yi d'ye doğru t (0-1) kadar kaydırır.
func (c renk) karis(d renk, t float64) renk {
	k := func(s uint) renk {
		a, b := float64(c>>s&0xFF), float64(d>>s&0xFF)
		return renk(a+(b-a)*t+0.5) << s
	}
	return k(16) | k(8) | k(0)
}

// Android uygulamasıyla aynı renkler (android/res/values/degerler.xml).
const (
	rZemin   renk = 0x10151C
	rKart    renk = 0x1A222D
	rYazi    renk = 0xE8EDF3
	rSoluk   renk = 0x93A1B3
	rYesil   renk = 0x2FBF71
	rTuruncu renk = 0xF0A03C
	rGri     renk = 0x3A4656
	rBeyaz   renk = 0xFFFFFF
)

const (
	dtOrta    = 0x1
	dtSag     = 0x2
	dtDikOrta = 0x4
	dtTek     = 0x20 | 0x800 | 0x8000 // tek satır, & işareti özel değil, sığmazsa "..."
)

type tuval struct {
	w, h         int32
	px           []byte // BGRA
	dc, bmp, old uintptr
}

func yeniTuval(w, h int32, zemin renk) *tuval {
	bi := bitmapInfoHeader{width: w, height: -h, planes: 1, bitCount: 32}
	bi.size = uint32(unsafe.Sizeof(bi))
	var bits unsafe.Pointer
	t := &tuval{w: w, h: h}
	t.dc, _, _ = pCreateCompatibleDC.Call(0)
	t.bmp, _, _ = pCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if t.bmp == 0 {
		pDeleteDC.Call(t.dc)
		return nil
	}
	t.old, _, _ = pSelectObject.Call(t.dc, t.bmp)
	pSetBkMode.Call(t.dc, 1) // yazının arkası saydam
	t.px = unsafe.Slice((*byte)(bits), int(w*h*4))
	for i := 0; i < len(t.px); i += 4 {
		t.px[i], t.px[i+1], t.px[i+2] = byte(zemin), byte(zemin>>8), byte(zemin>>16)
	}
	return t
}

// bas, tuvali hdc'ye kopyalayıp bırakır.
func (t *tuval) bas(hdc uintptr, x, y int32) {
	pBitBlt.Call(hdc, uintptr(x), uintptr(y), uintptr(t.w), uintptr(t.h), t.dc, 0, 0, 0x00CC0020)
	pSelectObject.Call(t.dc, t.old)
	pDeleteObject.Call(t.bmp)
	pDeleteDC.Call(t.dc)
}

func (t *tuval) nokta(x, y int32, c renk, alfa float64) {
	i := (y*t.w + x) * 4
	for k, s := range [3]uint{0, 8, 16} {
		a, b := float64(t.px[i+int32(k)]), float64(c>>s&0xFF)
		t.px[i+int32(k)] = byte(a + (b-a)*alfa + 0.5)
	}
}

// kutu, köşeleri r yarıçaplı dolu bir dikdörtgen çizer. Tuvalin dışına taşan kısım kesilir.
func (t *tuval) kutu(x0, y0, x1, y1, r float64, c renk) {
	cx, cy, hw, hh := (x0+x1)/2, (y0+y1)/2, (x1-x0)/2, (y1-y0)/2
	for y := max(0, int32(y0)); y < min(t.h, int32(math.Ceil(y1))); y++ {
		for x := max(0, int32(x0)); x < min(t.w, int32(math.Ceil(x1))); x++ {
			qx := math.Abs(float64(x)+0.5-cx) - hw + r
			qy := math.Abs(float64(y)+0.5-cy) - hh + r
			d := math.Hypot(max(qx, 0), max(qy, 0)) + min(max(qx, qy), 0) - r
			if a := min(1, 0.5-d); a > 0 {
				t.nokta(x, y, c, a)
			}
		}
	}
}

// logo: ikiye bölünmüş paket (Android simgesiyle aynı). x, y sol üst köşe, boy genişlik.
func (t *tuval) logo(x, y, boy float64, sol, sag renk) {
	const n = 4 // piksel başına n*n örnek
	for py := max(0, int32(y)); py < min(t.h, int32(math.Ceil(y+boy))); py++ {
		for px := max(0, int32(x)); px < min(t.w, int32(math.Ceil(x+boy))); px++ {
			var a, b float64
			for i := range n * n {
				u := (float64(px) + (float64(i%n)+0.5)/n - x) / boy
				v := math.Abs((float64(py)+(float64(i/n)+0.5)/n-y)/boy - 0.5)
				switch {
				case v > 0.31:
				case u >= 0 && u < 0.36:
					a++
				case u >= 0.46 && u < 0.70, u >= 0.70 && u < 1 && v < (1-u)/0.30*0.31:
					b++
				}
			}
			t.nokta(px, py, sol, a/(n*n))
			t.nokta(px, py, sag, b/(n*n))
		}
	}
}

func (t *tuval) yazi(s string, font uintptr, c renk, x0, y0, x1, y1 int32, bicim uintptr) {
	eski, _, _ := pSelectObject.Call(t.dc, font)
	pSetTextColor.Call(t.dc, c.bgr())
	r := rect{x0, y0, x1, y1}
	pDrawText.Call(t.dc, up(s), ^uintptr(0), uintptr(unsafe.Pointer(&r)), bicim|dtTek|dtDikOrta)
	pSelectObject.Call(t.dc, eski)
}

// makeIcon, pencere ve tepsi simgesini çizer (ayrı .ico dosyası gerekmesin).
func makeIcon(size int32, sol, sag renk) uintptr {
	t := yeniTuval(size, size, 0)
	if t == nil {
		return 0
	}
	// Saydamlık için önce beyazla kapsama ölçülür, sonra renkler yazılır.
	b := float64(size)
	t.logo(0, 0, b, 0x0000FF, 0x00FF00)
	for i := 0; i < len(t.px); i += 4 {
		l, r := int(t.px[i]), int(t.px[i+1])
		c := sol
		if r > l {
			c = sag
		}
		t.px[i], t.px[i+1], t.px[i+2], t.px[i+3] = byte(c), byte(c>>8), byte(c>>16), byte(min(255, l+r))
	}
	maskBits := make([]byte, int(((size+15)/16)*2*size)) // hepsi 0: alfa kanalı kullanılır
	mask, _, _ := pCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, uintptr(unsafe.Pointer(&maskBits[0])))
	pSelectObject.Call(t.dc, t.old)
	ii := iconInfo{fIcon: 1, hbmMask: mask, hbmColor: t.bmp}
	icon, _, _ := pCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	pDeleteObject.Call(mask)
	pDeleteObject.Call(t.bmp)
	pDeleteDC.Call(t.dc)
	return icon
}

// Düğme türleri.
const (
	tDurum   = iota // üstteki durum kartı (tıklanmaz)
	tAna            // Başlat / Durdur
	tSecim          // yöntem: küçük başlık + değer + ok
	tDugme          // sıradan düğme
	tAnahtar        // aç/kapa
	tKucuk          // kart içindeki küçük düğme
)

type dugme struct {
	h, id     uintptr
	tur       int
	ad, alt   string
	acik      bool // anahtar açık / motor çalışıyor
	uzerinde  bool // fare üstünde
	ust, altK bool // anahtar grubunun ilk / son satırı (köşeler yuvarlak)
}

type drawItem struct {
	ctlType, ctlID, itemID, action, state uint32
	hwnd, hdc                             uintptr
	rc                                    rect
	data                                  uintptr
}

func (a *ui) ciz(d *dugme, di *drawItem) {
	w, h := di.rc.right-di.rc.left, di.rc.bottom-di.rc.top
	basili, kapali := di.state&0x1 != 0, di.state&0x4 != 0
	odak := di.state&0x10 != 0 && di.state&0x200 == 0
	zemin := rZemin
	if d.tur == tKucuk {
		zemin = rKart
	}
	t := yeniTuval(w, h, zemin)
	if t == nil {
		return
	}
	p := func(v int32) int32 { return v * a.dpi / 96 }
	fw, fh, r := float64(w), float64(h), float64(p(10))
	yaz, soluk := rYazi, rSoluk
	if kapali {
		yaz, soluk = rYazi.karis(rKart, 0.6), rSoluk.karis(rKart, 0.5)
	}
	isik := func(c renk) renk { // fare üstündeyken aç, basılınca koyulaştır
		switch {
		case kapali:
			return c
		case basili:
			return c.karis(0, 0.2)
		case d.uzerinde:
			return c.karis(rBeyaz, 0.08)
		}
		return c
	}

	switch d.tur {
	case tDurum:
		t.kutu(0, 0, fw, fh, r, rKart)
		sol, sag := rGri.karis(rBeyaz, 0.2), rSoluk
		if d.acik || a.busy {
			sol, sag = a.durumRenk, rYazi
		}
		boy := float64(p(40))
		t.logo(float64(p(18)), (fh-boy)/2, boy, sol, sag)
		x := p(74)
		t.yazi(d.ad, a.fBuyuk, a.durumRenk, x, p(12), w-p(12), p(42), 0)
		t.yazi(d.alt, a.font, rSoluk, x, p(42), w-p(12), p(62), 0)
	case tAna:
		c, y := rYesil, renk(0x07130C)
		if d.acik {
			c, y = rGri, rYazi
		}
		if kapali {
			c, y = rKart, yaz
		}
		t.kutu(0, 0, fw, fh, r, isik(c))
		t.yazi(d.ad, a.fAna, y, 0, 0, w, h, dtOrta)
	case tSecim:
		t.kutu(0, 0, fw, fh, r, isik(rKart))
		t.yazi(d.alt, a.fKucuk, soluk, p(16), p(7), w-p(40), p(23), 0)
		t.yazi(d.ad, a.fYari, yaz, p(16), p(23), w-p(40), p(45), 0)
		t.yazi("\uE70D", a.fSimge, soluk, w-p(36), 0, w-p(14), h, dtOrta)
	case tDugme:
		t.kutu(0, 0, fw, fh, r, isik(rKart))
		t.yazi(d.ad, a.font, yaz, p(6), 0, w-p(6), h, dtOrta)
	case tKucuk:
		if d.uzerinde || basili {
			t.kutu(0, 0, fw, fh, float64(p(6)), isik(rGri))
		}
		t.yazi(d.ad, a.fKucuk, soluk, 0, 0, w, h, dtOrta)
	case tAnahtar:
		y0, y1 := -2*r, fh+2*r // ortadaki satırların köşesi tuvalin dışında kalır
		if d.ust {
			y0 = 0
		}
		if d.altK {
			y1 = fh
		}
		t.kutu(0, y0, fw, y1, r, isik(rKart))
		if !d.ust {
			t.kutu(float64(p(16)), 0, fw-float64(p(16)), 1, 0, rGri.karis(rKart, 0.4))
		}
		t.yazi(d.ad, a.fYari, yaz, p(16), p(5), w-p(70), p(24), 0)
		t.yazi(d.alt, a.fKucuk, soluk, p(16), p(23), w-p(70), p(40), 0)
		// anahtar: yuva + yuvarlak
		gw, gh := float64(p(38)), float64(p(20))
		gx, gy := fw-gw-float64(p(16)), (fh-gh)/2
		yuva, top, tx := rGri, rSoluk, gx
		if d.acik {
			yuva, top, tx = rYesil, rBeyaz, gx+gw-gh
		}
		if kapali {
			yuva, top = yuva.karis(rKart, 0.5), top.karis(rKart, 0.5)
		}
		t.kutu(gx, gy, gx+gw, gy+gh, gh/2, yuva)
		b := float64(p(3))
		t.kutu(tx+b, gy+b, tx+gh-b, gy+gh-b, gh/2-b, top)
	}
	if odak && d.tur != tDurum { // klavyeyle gezinirken: alt kenarda ince çizgi
		t.kutu(fw/2-float64(p(24)), fh-float64(p(4)), fw/2+float64(p(24)), fh-float64(p(2)), float64(p(1)), rYazi)
	}
	t.bas(di.hdc, di.rc.left, di.rc.top)
}
