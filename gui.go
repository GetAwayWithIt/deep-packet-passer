//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Win32 penceresi + tepsi simgesi (cgo yok, sadece syscall). Görünüm gui_cizim.go içinde.
// Derleme: build.ps1 → bin\DeepPacketPasser.exe

func init() { runtime.LockOSThread() } // pencere mesajları hep aynı iş parçacığında işlenmeli

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	comctl32 = syscall.NewLazyDLL("comctl32.dll")
	uxtheme  = syscall.NewLazyDLL("uxtheme.dll")
	dwmapi   = syscall.NewLazyDLL("dwmapi.dll")

	pRegisterClassEx     = user32.NewProc("RegisterClassExW")
	pCreateWindowEx      = user32.NewProc("CreateWindowExW")
	pDefWindowProc       = user32.NewProc("DefWindowProcW")
	pGetMessage          = user32.NewProc("GetMessageW")
	pIsDialogMessage     = user32.NewProc("IsDialogMessageW")
	pTranslateMessage    = user32.NewProc("TranslateMessage")
	pDispatchMessage     = user32.NewProc("DispatchMessageW")
	pPostQuitMessage     = user32.NewProc("PostQuitMessage")
	pPostMessage         = user32.NewProc("PostMessageW")
	pDestroyWindow       = user32.NewProc("DestroyWindow")
	pSendMessage         = user32.NewProc("SendMessageW")
	pSetWindowText       = user32.NewProc("SetWindowTextW")
	pEnableWindow        = user32.NewProc("EnableWindow")
	pShowWindow          = user32.NewProc("ShowWindow")
	pSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	pFindWindow          = user32.NewProc("FindWindowW")
	pInvalidateRect      = user32.NewProc("InvalidateRect")
	pSetTimer            = user32.NewProc("SetTimer")
	pLoadCursor          = user32.NewProc("LoadCursorW")
	pMessageBox          = user32.NewProc("MessageBoxW")
	pAdjustWindowRect    = user32.NewProc("AdjustWindowRect")
	pGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	pSetProcessDPIAware  = user32.NewProc("SetProcessDPIAware")
	pGetDpiForSystem     = user32.NewProc("GetDpiForSystem")
	pGetFocus            = user32.NewProc("GetFocus")
	pBeginPaint          = user32.NewProc("BeginPaint")
	pEndPaint            = user32.NewProc("EndPaint")
	pGetClientRect       = user32.NewProc("GetClientRect")
	pGetWindowRect       = user32.NewProc("GetWindowRect")
	pDrawText            = user32.NewProc("DrawTextW")
	pTrackMouseEvent     = user32.NewProc("TrackMouseEvent")
	pSetWindowLongPtr    = user32.NewProc("SetWindowLongPtrW")
	pCallWindowProc      = user32.NewProc("CallWindowProcW")
	pCheckMenuRadioItem  = user32.NewProc("CheckMenuRadioItem")
	pShowScrollBar       = user32.NewProc("ShowScrollBar")
	pCreateIconIndirect  = user32.NewProc("CreateIconIndirect")
	pCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	pAppendMenu          = user32.NewProc("AppendMenuW")
	pTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	pDestroyMenu         = user32.NewProc("DestroyMenu")
	pSetMenuDefaultItem  = user32.NewProc("SetMenuDefaultItem")
	pGetCursorPos        = user32.NewProc("GetCursorPos")
	pRegisterWindowMsg   = user32.NewProc("RegisterWindowMessageW")
	pCreateSolidBrush    = gdi32.NewProc("CreateSolidBrush")
	pCreateCompatibleDC  = gdi32.NewProc("CreateCompatibleDC")
	pDeleteDC            = gdi32.NewProc("DeleteDC")
	pSelectObject        = gdi32.NewProc("SelectObject")
	pSetBkMode           = gdi32.NewProc("SetBkMode")
	pBitBlt              = gdi32.NewProc("BitBlt")
	pCreateFont          = gdi32.NewProc("CreateFontW")
	pSetTextColor        = gdi32.NewProc("SetTextColor")
	pSetBkColor          = gdi32.NewProc("SetBkColor")
	pCreateDIBSection    = gdi32.NewProc("CreateDIBSection")
	pCreateBitmap        = gdi32.NewProc("CreateBitmap")
	pDeleteObject        = gdi32.NewProc("DeleteObject")
	pGetModuleHandle     = kernel32.NewProc("GetModuleHandleW")
	pCreateActCtx        = kernel32.NewProc("CreateActCtxW")
	pActivateActCtx      = kernel32.NewProc("ActivateActCtx")
	pCreateMutex         = kernel32.NewProc("CreateMutexW")
	pIsUserAnAdmin       = shell32.NewProc("IsUserAnAdmin")
	pShellExecute        = shell32.NewProc("ShellExecuteW")
	pShellNotifyIcon     = shell32.NewProc("Shell_NotifyIconW")
	pInitCommonControls  = comctl32.NewProc("InitCommonControls")
	pSetWindowTheme      = uxtheme.NewProc("SetWindowTheme")
	pDwmSetAttribute     = dwmapi.NewProc("DwmSetWindowAttribute")
)

const (
	wmDestroy        = 0x0002
	wmPaint          = 0x000F
	wmClose          = 0x0010
	wmEraseBkgnd     = 0x0014
	wmEndSession     = 0x0016
	wmSetIcon        = 0x0080
	wmDrawItem       = 0x002B
	wmSetFont        = 0x0030
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmCtlColorStatic = 0x0138
	wmGetTextLength  = 0x000E
	wmMouseMove      = 0x0200
	wmLButtonDblClk  = 0x0203
	wmRButtonUp      = 0x0205
	wmMouseLeave     = 0x02A3
	wmCopy           = 0x0301
	wmTray           = 0x8001 // WM_APP+1: tepsi simgesi olayları

	wsChild   = 0x40000000
	wsVisible = 0x10000000
	wsTabStop = 0x00010000
	wsVScroll = 0x00200000
	wsMainWin = 0x00C00000 | 0x00080000 | 0x00020000 | 0x02000000 // başlık + sistem menüsü + küçült + CLIPCHILDREN

	bsOwnerDraw   = 0xB
	ssOwnerDraw   = 0xD
	esMultiline   = 0x4
	esAutoVScroll = 0x40
	esReadOnly    = 0x800
	emSetSel      = 0xB1
	emReplaceSel  = 0xC2
	emSetLimit    = 0xC5
	emLineCount   = 0xBA

	nimAdd    = 0
	nimModify = 1
	nimDelete = 2
	nifMsg    = 0x1
	nifIcon   = 0x2
	nifTip    = 0x4
	nifInfo   = 0x10

	// 1 (Enter) ve 2 (Esc) Windows'un kendi iletişim kutusu numaraları, kullanılmıyor.
	idEnter   = 1
	idToggle  = 101
	idDoH     = 102
	idQuic    = 103
	idVerbose = 104
	idPreset  = 105
	idLog     = 106
	idStatus  = 107
	idAuto    = 108
	idAutoAll = 109
	idCopy    = 110
	idTimer   = 1

	menuShow   = 201
	menuToggle = 202
	menuQuit   = 203
	menuPreset = 300 // + yöntem numarası

	windowClass = "DeepPacketPasserWnd"
)

type wndClassEx struct {
	cbSize, style          uint32
	wndProc                uintptr
	clsExtra, wndExtra     int32
	instance, icon, cursor uintptr
	background             uintptr
	menuName, className    *uint16
	iconSm                 uintptr
}

type winMsg struct {
	hwnd     uintptr
	message  uint32
	wParam   uintptr
	lParam   uintptr
	time     uint32
	ptX, ptY int32
	lPrivate uint32
}

type rect struct{ left, top, right, bottom int32 }
type point struct{ x, y int32 }

type paintStruct struct {
	hdc       uintptr
	erase     int32
	rc        rect
	restore   int32
	incUpdate int32
	reserved  [32]byte
}

type trackMouse struct {
	cbSize, flags uint32
	hwnd          uintptr
	hoverTime     uint32
}

type actCtx struct {
	cbSize, flags uint32
	source        *uint16
	arch, lang    uint16
	assemblyDir   *uint16
	resourceName  *uint16
	appName       *uint16
	module        uintptr
}

type notifyIconData struct {
	cbSize           uint32
	hwnd             uintptr
	id               uint32
	flags            uint32
	callbackMessage  uint32
	icon             uintptr
	tip              [128]uint16
	state, stateMask uint32
	info             [256]uint16
	version          uint32
	infoTitle        [64]uint16
	infoFlags        uint32
	guid             [16]byte
	balloonIcon      uintptr
}

type bitmapInfoHeader struct {
	size                   uint32
	width, height          int32
	planes, bitCount       uint16
	compression, sizeImage uint32
	xPelsPerM, yPelsPerM   int32
	clrUsed, clrImportant  uint32
}

type iconInfo struct {
	fIcon              int32
	xHotspot, yHotspot uint32
	hbmMask, hbmColor  uintptr
}

func u16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }
func up(s string) uintptr  { return uintptr(unsafe.Pointer(u16(s))) }

func send(h uintptr, msg uint32, w, l uintptr) uintptr {
	r, _, _ := pSendMessage.Call(h, uintptr(msg), w, l)
	return r
}

func msgBox(text string, flags uintptr) {
	pMessageBox.Call(app.hwnd, up(text), up("DeepPacketPasser"), flags)
}

func copyUTF16(dst []uint16, s string) {
	u, _ := syscall.UTF16FromString(s)
	if len(u) > len(dst) {
		u = u[:len(dst)]
		u[len(u)-1] = 0
	}
	copy(dst, u)
}

type ui struct {
	hwnd, logBox                              uintptr
	durum, toggle, preset, auto, autoAll      *dugme
	doh, quic, verbose, kopyala               *dugme
	dugmeler                                  map[uintptr]*dugme
	font, fBuyuk, fAna, fYari, fKucuk, fSimge uintptr
	kartFirca                                 uintptr
	iconOn, iconOff, bigIconOn, bigIconOff    uintptr
	dpi                                       int32
	yontem                                    int // presets içindeki sıra
	engine                                    *Engine
	basladi                                   time.Time
	busy                                      bool
	durumRenk                                 renk
	trayHintShown                             bool
	tip                                       string
	taskbarCreated                            uintptr
	btnProc, eskiBtnProc                      uintptr
	events                                    chan func() // arka plandan UI iş parçacığına
	logs                                      chan string
}

var app = &ui{dugmeler: map[uintptr]*dugme{}, events: make(chan func(), 16), logs: make(chan string, 2000)}

type logWriter struct{}

func (logWriter) Write(b []byte) (int, error) {
	app.addLog(strings.TrimRight(string(b), "\r\n"))
	return len(b), nil
}

// addLog her iş parçacığından çağrılabilir; satırı zamanlayıcı pencereye yazar.
func (a *ui) addLog(s string) {
	select {
	case a.logs <- s:
	default: // kuyruk doluysa satırı at, motoru bekletme
	}
}

func runGUI() {
	if r, _, _ := pIsUserAnAdmin.Call(); r == 0 {
		// Yönetici değiliz: UAC ile kendimizi yeniden başlat.
		exe, _ := os.Executable()
		r, _, _ := pShellExecute.Call(0, up("runas"), up(exe), 0, up(filepath.Dir(exe)), 1)
		if r <= 32 {
			msgBox("DeepPacketPasser yönetici izni olmadan çalışamaz.", 0x10)
		}
		return
	}
	// Tek kopya: zaten açıksa onun penceresini öne getir.
	if _, _, err := pCreateMutex.Call(0, 0, up("Local\\DeepPacketPasser")); err == syscall.ERROR_ALREADY_EXISTS {
		if h, _, _ := pFindWindow.Call(up(windowClass), 0); h != 0 {
			pShowWindow.Call(h, 9)
			pSetForegroundWindow.Call(h)
		}
		return
	}

	enableVisualStyles()
	pSetProcessDPIAware.Call()
	app.dpi = 96
	if pGetDpiForSystem.Find() == nil {
		d, _, _ := pGetDpiForSystem.Call()
		app.dpi = int32(d)
	}
	log.SetFlags(log.Ltime)
	log.SetOutput(logWriter{})
	app.create()
	app.showWindow()

	var m winMsg
	for {
		r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if d, _, _ := pIsDialogMessage.Call(app.hwnd, uintptr(unsafe.Pointer(&m))); d != 0 {
			continue
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
}

// enableVisualStyles, exe'de manifest olmadığı için comctl32 v6'yı çalışma anında etkinleştirir.
func enableVisualStyles() {
	const manifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls"
 version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>
</assembly>`
	path := filepath.Join(os.TempDir(), "deeppacketpasser.manifest")
	if err := os.WriteFile(path, []byte(manifest), 0o644); err == nil {
		ctx := actCtx{source: u16(path)}
		ctx.cbSize = uint32(unsafe.Sizeof(ctx))
		h, _, _ := pCreateActCtx.Call(uintptr(unsafe.Pointer(&ctx)))
		if h != ^uintptr(0) {
			var cookie uintptr
			pActivateActCtx.Call(h, uintptr(unsafe.Pointer(&cookie)))
		}
	}
	pInitCommonControls.Call()
}

func (a *ui) px(v int32) uintptr { return uintptr(v * a.dpi / 96) }

func (a *ui) newFont(yuz string, pt10 int32, weight uintptr) uintptr {
	f, _, _ := pCreateFont.Call(uintptr(-(pt10 * a.dpi / 720)), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, up(yuz))
	return f
}

func (a *ui) control(class, text string, style uintptr, x, y, w, h int32, id uintptr) uintptr {
	c, _, _ := pCreateWindowEx.Call(0, up(class), up(text), wsChild|wsVisible|style,
		a.px(x), a.px(y), a.px(w), a.px(h), a.hwnd, id, 0, 0)
	send(c, wmSetFont, a.font, 1)
	return c
}

// dugme, görünümü ciz ile çizilen bir düğme ekler. Pencere yazısı ekran okuyucular için.
func (a *ui) dugme(tur int, ad, alt string, x, y, w, h int32, id uintptr) *dugme {
	class, style := "BUTTON", uintptr(bsOwnerDraw|wsTabStop)
	if tur == tDurum {
		class, style = "STATIC", ssOwnerDraw
	}
	d := &dugme{id: id, tur: tur, ad: ad, alt: alt}
	d.h = a.control(class, ad, style, x, y, w, h, id)
	a.dugmeler[d.h] = d
	if tur != tDurum {
		a.eskiBtnProc, _, _ = pSetWindowLongPtr.Call(d.h, ^uintptr(3), a.btnProc) // GWLP_WNDPROC (-4)
	}
	return d
}

// yaz, düğmenin yazılarını değiştirir; değişmediyse yeniden çizmez.
func (a *ui) yaz(d *dugme, ad, alt string) {
	if d.ad == ad && d.alt == alt {
		return
	}
	if d.ad != ad {
		pSetWindowText.Call(d.h, up(ad))
	}
	d.ad, d.alt = ad, alt
	tazele(d.h)
}

func tazele(h uintptr) { pInvalidateRect.Call(h, 0, 0) }

// btnWndProc, düğmelerde farenin üstünde olup olmadığını izler.
func btnWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	a := app
	if d := a.dugmeler[hwnd]; d != nil {
		switch uint32(msg) {
		case wmMouseMove:
			if !d.uzerinde {
				d.uzerinde = true
				tm := trackMouse{flags: 2, hwnd: hwnd} // TME_LEAVE
				tm.cbSize = uint32(unsafe.Sizeof(tm))
				pTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tm)))
				tazele(hwnd)
			}
		case wmMouseLeave:
			d.uzerinde = false
			tazele(hwnd)
		case wmEraseBkgnd:
			return 1 // titremesin; tamamını biz çiziyoruz
		}
	}
	r, _, _ := pCallWindowProc.Call(a.eskiBtnProc, hwnd, msg, wParam, lParam)
	return r
}

// koyuTema, başlık çubuğunu, menüleri ve kaydırma çubuğunu koyu yapar.
func (a *ui) koyuTema() {
	// SetPreferredAppMode belgesiz (uxtheme #135) ve Windows 10 1903'ten beri var.
	if windows.RtlGetVersion().BuildNumber >= 18362 && uxtheme.Load() == nil {
		if f, err := windows.GetProcAddressByOrdinal(windows.Handle(uxtheme.Handle()), 135); err == nil {
			syscall.SyscallN(f, 2) // ForceDark
		}
	}
	bir, zemin := uint32(1), uint32(rZemin.bgr())
	pDwmSetAttribute.Call(a.hwnd, 20, uintptr(unsafe.Pointer(&bir)), 4)   // koyu başlık
	pDwmSetAttribute.Call(a.hwnd, 35, uintptr(unsafe.Pointer(&zemin)), 4) // başlık rengi (Windows 11)
}

const (
	pencereW, pencereH = 460, 622 // 96 DPI'da iç alan
	logY, logH         = 420, 170
)

// create, pencereyi gizli olarak kurar.
func (a *ui) create() {
	inst, _, _ := pGetModuleHandle.Call(0)
	small, _, _ := pGetSystemMetrics.Call(49) // SM_CXSMICON
	big, _, _ := pGetSystemMetrics.Call(11)   // SM_CXICON
	gri := renk(0x8A94A0)
	a.iconOn = makeIcon(int32(small), rYesil, rYesil)
	a.iconOff = makeIcon(int32(small), gri, gri)
	a.bigIconOn = makeIcon(int32(big), rYesil, rYesil)
	a.bigIconOff = makeIcon(int32(big), gri, gri)
	a.durumRenk = rYazi

	cursor, _, _ := pLoadCursor.Call(0, 32512)
	wc := wndClassEx{
		wndProc: syscall.NewCallback(wndProc), instance: inst, icon: a.bigIconOff, iconSm: a.iconOff,
		cursor: cursor, className: u16(windowClass),
	}
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
	a.taskbarCreated, _, _ = pRegisterWindowMsg.Call(up("TaskbarCreated"))
	a.btnProc = syscall.NewCallback(btnWndProc)
	a.kartFirca, _, _ = pCreateSolidBrush.Call(rKart.bgr())

	a.font = a.newFont("Segoe UI", 90, 400)
	a.fKucuk = a.newFont("Segoe UI", 85, 400)
	a.fYari = a.newFont("Segoe UI", 95, 600)
	a.fAna = a.newFont("Segoe UI", 125, 600)
	a.fBuyuk = a.newFont("Segoe UI", 160, 600)
	a.fSimge = a.newFont("Segoe MDL2 Assets", 80, 400)

	r := rect{0, 0, int32(a.px(pencereW)), int32(a.px(pencereH))}
	pAdjustWindowRect.Call(uintptr(unsafe.Pointer(&r)), wsMainWin, 0)
	w, h := r.right-r.left, r.bottom-r.top
	sw, _, _ := pGetSystemMetrics.Call(0)
	sh, _, _ := pGetSystemMetrics.Call(1)
	a.hwnd, _, _ = pCreateWindowEx.Call(0, up(windowClass), up("DeepPacketPasser"), wsMainWin,
		uintptr((int32(sw)-w)/2), uintptr(max(0, (int32(sh)-h)/2)), uintptr(w), uintptr(h), 0, 0, inst, 0)
	a.koyuTema()

	s := loadSettings()
	a.yontem = s.Preset
	a.durum = a.dugme(tDurum, "Kapalı", kapaliYazi, 20, 16, 420, 76, idStatus)
	a.toggle = a.dugme(tAna, "Başlat", "", 20, 102, 420, 48, idToggle)
	a.preset = a.dugme(tSecim, presets[a.yontem].Name, "Yöntem", 20, 162, 420, 52, idPreset)
	a.auto = a.dugme(tDugme, "Otomatik bul", "", 20, 222, 206, 38, idAuto)
	a.autoAll = a.dugme(tDugme, "Hepsini dene (rapor)", "", 234, 222, 206, 38, idAutoAll)
	a.doh = a.dugme(tAnahtar, "Şifreli DNS", "Adresleri Cloudflare DoH ile çözer, sahte DNS cevabı gelmez", 20, 272, 420, 45, idDoH)
	a.quic = a.dugme(tAnahtar, "QUIC'i engelle", "Tarayıcı TLS'e geçer, yöntemler orada çalışıyor", 20, 317, 420, 45, idQuic)
	a.verbose = a.dugme(tAnahtar, "Ayrıntılı kayıt", "Bağlanılan her siteyi aşağıya yazar", 20, 362, 420, 45, idVerbose)
	a.doh.ust, a.verbose.altK = true, true
	a.doh.acik, a.quic.acik, a.verbose.acik = s.DoH, s.Quic, s.Ayrinti

	a.kopyala = a.dugme(tKucuk, "Kopyala", "", 370, logY+8, 60, 24, idCopy)
	a.logBox = a.control("EDIT", "", wsVScroll|esMultiline|esAutoVScroll|esReadOnly, 34, logY+38, 398, logH-48, idLog)
	send(a.logBox, emSetLimit, 0, 0)
	pSetWindowTheme.Call(a.logBox, up("DarkMode_Explorer"), 0)
	pShowScrollBar.Call(a.logBox, 1, 0) // kayıt uzayınca onTimer gösterir

	a.trayAdd()
	pSetTimer.Call(a.hwnd, idTimer, 150, 0)
}

// zeminCiz, düğmelerin dışında kalan yerleri çizer: arka plan, kayıt kartı, alt yazı.
func (a *ui) zeminCiz() {
	var ps paintStruct
	hdc, _, _ := pBeginPaint.Call(a.hwnd, uintptr(unsafe.Pointer(&ps)))
	defer pEndPaint.Call(a.hwnd, uintptr(unsafe.Pointer(&ps)))
	var rc rect
	pGetClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&rc)))
	t := yeniTuval(max(1, rc.right), max(1, rc.bottom), rZemin)
	if t == nil {
		return
	}
	p := func(v int32) int32 { return int32(a.px(v)) }
	t.kutu(float64(p(20)), float64(p(logY)), float64(p(440)), float64(p(logY+logH)), float64(p(10)), rKart)
	t.yazi("Kayıt", a.fYari, rYazi, p(36), p(logY+8), p(200), p(logY+32), 0)
	t.yazi("İlk açtığında tarayıcını tamamen kapatıp yeniden aç.", a.fKucuk, rSoluk,
		p(20), p(logY+logH+4), p(440), p(logY+logH+26), dtOrta)
	t.bas(hdc, 0, 0)
}

func boolPtr(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

func (a *ui) config() Config {
	c := presets[a.yontem].apply(defaultConfig())
	if !a.doh.acik {
		c.DoH = ""
	}
	c.Quic = a.quic.acik
	c.Ayrinti = a.verbose.acik
	return c
}

func (a *ui) save() {
	saveSettings(savedSettings{Preset: a.yontem, DoH: a.doh.acik, Quic: a.quic.acik, Ayrinti: a.verbose.acik})
}

func (a *ui) setYontem(i int) {
	a.yontem = i
	a.yaz(a.preset, presets[i].Name, "Yöntem")
}

const kapaliYazi = "Engelli siteleri açmak için Başlat'a bas"

// setState durum kartını, ana düğmeyi, pencere ve tepsi simgesini günceller.
func (a *ui) setState(text, alt string, c renk) {
	a.durumRenk = c
	acik := a.engine != nil
	a.durum.acik, a.toggle.acik = acik, acik
	a.yaz(a.durum, text, alt)
	if acik {
		a.yaz(a.toggle, "Durdur", "")
	} else {
		a.yaz(a.toggle, "Başlat", "")
	}
	for _, d := range []*dugme{a.toggle, a.preset, a.auto, a.autoAll, a.doh, a.quic, a.verbose} {
		pEnableWindow.Call(d.h, boolPtr(!a.busy))
		tazele(d.h)
	}
	tazele(a.durum.h)
	small, big := a.iconOff, a.bigIconOff
	if acik {
		small, big = a.iconOn, a.bigIconOn
	}
	send(a.hwnd, wmSetIcon, 0, small)
	send(a.hwnd, wmSetIcon, 1, big)
	a.tip = "DeepPacketPasser: " + text
	a.trayUpdate(a.tip, "", "")
}

// bosta, meşgul durumunu bitirip motorun şu anki hâlini gösterir.
func (a *ui) bosta() {
	a.busy = false
	if a.engine != nil {
		a.setState("Açık", a.sayac(), rYesil)
	} else {
		a.setState("Kapalı", kapaliYazi, rYazi)
	}
}

// sayac, açıkken durum kartının altında görünen satır.
func (a *ui) sayac() string {
	e := a.engine
	s := fmt.Sprintf("%d bağlantı", e.count.Load())
	if e.dns != nil {
		s += fmt.Sprintf("  ·  %d DNS sorgusu", e.dns.ok.Load())
		if n := e.dns.bad.Load(); n > 0 {
			s += fmt.Sprintf(" (%d hatalı)", n)
		}
	}
	return s + "  ·  " + sureYaz(time.Since(a.basladi))
}

func sureYaz(d time.Duration) string {
	m := int(d.Minutes())
	switch {
	case m < 1:
		return "az önce açıldı"
	case m < 60:
		return fmt.Sprintf("%d dk", m)
	}
	return fmt.Sprintf("%d sa %d dk", m/60, m%60)
}

// --- tepsi simgesi ---

func (a *ui) trayData() notifyIconData {
	var n notifyIconData
	n.cbSize = uint32(unsafe.Sizeof(n))
	n.hwnd = a.hwnd
	n.id = 1
	return n
}

func (a *ui) trayAdd() {
	n := a.trayData()
	n.flags = nifMsg | nifIcon | nifTip
	n.callbackMessage = wmTray
	n.icon = a.iconOff
	if a.engine != nil {
		n.icon = a.iconOn
	}
	if a.tip == "" {
		a.tip = "DeepPacketPasser: Kapalı"
	}
	copyUTF16(n.tip[:], a.tip)
	pShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&n)))
}

func (a *ui) trayUpdate(tip, infoTitle, info string) {
	n := a.trayData()
	n.flags = nifIcon | nifTip
	n.icon = a.iconOff
	if a.engine != nil {
		n.icon = a.iconOn
	}
	copyUTF16(n.tip[:], tip)
	if info != "" {
		n.flags |= nifInfo
		copyUTF16(n.infoTitle[:], infoTitle)
		copyUTF16(n.info[:], info)
		n.infoFlags = 1 // NIIF_INFO
	}
	pShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&n)))
}

func (a *ui) trayDelete() {
	n := a.trayData()
	pShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&n)))
}

func (a *ui) showWindow() {
	pShowWindow.Call(a.hwnd, 9) // SW_RESTORE
	pSetForegroundWindow.Call(a.hwnd)
}

func (a *ui) trayMenu() {
	m, _, _ := pCreatePopupMenu.Call()
	toggle := "Başlat"
	if a.engine != nil {
		toggle = "Durdur"
	}
	pAppendMenu.Call(m, 0, menuShow, up("Pencereyi aç"))
	flags := uintptr(0)
	if a.busy {
		flags = 0x1 // MF_GRAYED
	}
	pAppendMenu.Call(m, flags, menuToggle, up(toggle))
	pAppendMenu.Call(m, 0x800, 0, 0) // ayraç
	pAppendMenu.Call(m, 0, menuQuit, up("Çıkış"))
	pSetMenuDefaultItem.Call(m, menuShow, 0)

	var pt point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWindow.Call(a.hwnd) // yoksa menü dışına tıklayınca kapanmaz
	cmd, _, _ := pTrackPopupMenu.Call(m, 0x0100|0x0002, uintptr(pt.x), uintptr(pt.y), 0, a.hwnd, 0)
	pPostMessage.Call(a.hwnd, 0, 0, 0)
	pDestroyMenu.Call(m)

	switch cmd {
	case menuShow:
		a.showWindow()
	case menuToggle:
		a.onToggle()
	case menuQuit:
		a.quit()
	}
}

func (a *ui) quit() {
	if a.engine != nil {
		a.engine.Stop()
		a.engine = nil
	}
	a.trayDelete()
	pDestroyWindow.Call(a.hwnd)
}

// --- işler ---

func (a *ui) beginBusy(status, alt string) {
	a.busy = true
	a.setState(status, alt, rTuruncu)
}

func (a *ui) onToggle() {
	switch {
	case a.busy:
	case a.engine == nil:
		a.start()
	default:
		a.stop(nil)
	}
}

// stop, motoru durdurur; sonra varsa then'i çalıştırır.
func (a *ui) stop(then func()) {
	e := a.engine
	a.beginBusy("Durduruluyor", "Bir saniye...")
	go func() {
		e.Stop()
		a.events <- func() {
			a.engine = nil
			for _, l := range strings.Split(e.Summary(), "\n") {
				log.Println(l)
			}
			a.bosta()
			if then != nil {
				then()
			}
		}
	}()
}

// ayarDegisti, ayarı kaydeder; motor açıksa yeni ayarla yeniden başlatır.
func (a *ui) ayarDegisti() {
	a.save()
	if a.engine != nil && !a.busy {
		log.Println("Ayar değişti, yeniden başlatılıyor.")
		a.stop(a.start)
	}
}

func (a *ui) start() {
	cfg := a.config()
	a.save()
	a.beginBusy("Başlatılıyor", "Bir saniye...")
	go func() {
		e, err := startEngine(cfg, func(s string) { a.addLog(time.Now().Format("15:04:05 ") + s) })
		a.events <- func() {
			if err != nil {
				a.bosta()
				log.Println("Başlatılamadı:", err)
				msgBox("Başlatılamadı:\n"+err.Error(), 0x10)
				return
			}
			a.engine, a.basladi = e, time.Now()
			a.bosta()
			log.Println("Başlatıldı:", presets[a.yontem].Name)
		}
	}()
}

// ara, motoru gerekiyorsa durdurup yöntem aramasını arka planda çalıştırır, bulunanı
// seçip başlatır. Hiçbiri çalışmazsa ve motor önceden açıktıysa eski ayarla geri açar.
func (a *ui) ara(baslik, alt string, bul func(Config, func(string)) (int, bool, error)) {
	if a.busy {
		return
	}
	if a.engine != nil {
		a.stop(func() { a.araBaslat(baslik, alt, bul, true) })
		return
	}
	a.araBaslat(baslik, alt, bul, false)
}

func (a *ui) araBaslat(baslik, alt string, bul func(Config, func(string)) (int, bool, error), acikti bool) {
	base := a.config()
	a.beginBusy(baslik, alt)
	log.Println(baslik + "...")
	go func() {
		idx, doh, err := bul(base, func(s string) { log.Println(s) })
		a.events <- func() {
			a.bosta()
			if err != nil {
				log.Println(err)
				if acikti {
					a.start()
				}
				msgBox(err.Error(), 0x30)
				return
			}
			a.setYontem(idx)
			if doh && !a.doh.acik {
				a.doh.acik = true
				tazele(a.doh.h)
				log.Println("Şifreli DNS açıldı, bu yöntem onunla denendi.")
			}
			log.Println("Seçilen:", presets[idx].Name)
			a.start()
		}
	}()
}

func (a *ui) onAuto() {
	a.ara("Yöntem aranıyor", "Bir dakika sürebilir", autoDetect)
}

// onAutoAll, bütün yöntemleri deneyip raporlar, en uygununu seçip başlatır.
func (a *ui) onAutoAll() {
	a.ara("Hepsi deneniyor", "1-2 dakika sürebilir, sonuçlar aşağıda", func(c Config, out func(string)) (int, bool, error) {
		i, err := autoDetectAll(c, out)
		return i, true, err
	})
}

// yontemMenu, yöntem listesini düğmenin hemen altında açar.
func (a *ui) yontemMenu() {
	m, _, _ := pCreatePopupMenu.Call()
	for i, p := range presets {
		pAppendMenu.Call(m, 0, uintptr(menuPreset+i), up(p.Name))
	}
	pCheckMenuRadioItem.Call(m, menuPreset, uintptr(menuPreset+len(presets)-1), uintptr(menuPreset+a.yontem), 0)
	var rc rect
	pGetWindowRect.Call(a.preset.h, uintptr(unsafe.Pointer(&rc)))
	cmd, _, _ := pTrackPopupMenu.Call(m, 0x0100, uintptr(rc.left), uintptr(rc.bottom+4), 0, a.hwnd, 0)
	pDestroyMenu.Call(m)
	if i := int(cmd) - menuPreset; cmd != 0 && i != a.yontem {
		a.setYontem(i)
		a.ayarDegisti()
	}
}

func (a *ui) logKopyala() {
	send(a.logBox, emSetSel, 0, ^uintptr(0))
	send(a.logBox, wmCopy, 0, 0)
	n := send(a.logBox, wmGetTextLength, 0, 0)
	send(a.logBox, emSetSel, n, n)
	a.yaz(a.kopyala, "Kopyalandı", "")
	time.AfterFunc(1500*time.Millisecond, func() {
		a.events <- func() { a.yaz(a.kopyala, "Kopyala", "") }
	})
}

func (a *ui) tiklandi(id uintptr) {
	switch id {
	case idEnter: // Enter: odaktaki düğmeye bas
		h, _, _ := pGetFocus.Call()
		if d := a.dugmeler[h]; d != nil && d.id != idEnter {
			a.tiklandi(d.id)
		}
	case idToggle:
		a.onToggle()
	case idAuto:
		a.onAuto()
	case idAutoAll:
		a.onAutoAll()
	case idPreset:
		if !a.busy {
			a.yontemMenu()
		}
	case idCopy:
		a.logKopyala()
	case idDoH, idQuic, idVerbose:
		if a.busy {
			return
		}
		for _, d := range []*dugme{a.doh, a.quic, a.verbose} {
			if d.id == id {
				d.acik = !d.acik
				tazele(d.h)
			}
		}
		a.ayarDegisti()
	}
}

func (a *ui) onTimer() {
	for {
		select {
		case f := <-a.events:
			f()
			continue
		default:
		}
		break
	}
	if a.engine != nil && !a.busy {
		a.yaz(a.durum, "Açık", a.sayac())
	}
	var b strings.Builder
	for len(a.logs) > 0 && b.Len() < 32<<10 {
		b.WriteString(<-a.logs)
		b.WriteString("\r\n")
	}
	if b.Len() == 0 {
		return
	}
	n := send(a.logBox, wmGetTextLength, 0, 0)
	if n > 200<<10 { // çok uzadıysa baştan başla
		pSetWindowText.Call(a.logBox, up(""))
		n = 0
	}
	send(a.logBox, emSetSel, n, n)
	send(a.logBox, emReplaceSel, 0, up(b.String()))
	pShowScrollBar.Call(a.logBox, 1, boolPtr(send(a.logBox, emLineCount, 0, 0) > 8))
}

func wndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	a := app
	switch uint32(msg) {
	case wmCommand:
		if c := wParam >> 16; c == 0 || c == 5 { // BN_CLICKED, hızlı ikinci tık BN_DBLCLK gelir
			a.tiklandi(wParam & 0xFFFF)
			return 0
		}
	case wmDrawItem:
		di := *(**drawItem)(unsafe.Pointer(&lParam))
		if d := a.dugmeler[di.hwnd]; d != nil {
			a.ciz(d, di)
			return 1
		}
	case wmPaint:
		a.zeminCiz()
		return 0
	case wmEraseBkgnd:
		return 1
	case wmTimer:
		a.onTimer()
		return 0
	case wmTray:
		switch uint32(lParam & 0xFFFF) {
		case wmLButtonDblClk:
			a.showWindow()
		case wmRButtonUp:
			a.trayMenu()
		}
		return 0
	case wmCtlColorStatic:
		pSetBkColor.Call(wParam, rKart.bgr())
		pSetTextColor.Call(wParam, rSoluk.bgr())
		return a.kartFirca
	case wmClose:
		// X: kapatma, tepsiye gizle. Çıkış tepsi menüsünden.
		pShowWindow.Call(hwnd, 0)
		if !a.trayHintShown {
			a.trayHintShown = true
			a.trayUpdate(a.tip, "Arka planda çalışıyor",
				"Pencereyi açmak için simgeye çift tıkla, kapatmak için sağ tıkla → Çıkış.")
		}
		return 0
	case wmEndSession:
		if wParam != 0 { // Windows kapanıyor
			if a.engine != nil {
				a.engine.Stop()
			}
			a.trayDelete()
		}
		return 0
	case wmDestroy:
		pPostQuitMessage.Call(0)
		return 0
	default:
		if a.taskbarCreated != 0 && msg == a.taskbarCreated {
			a.trayAdd() // Explorer yeniden başladı, simgeyi geri koy
			return 0
		}
	}
	r, _, _ := pDefWindowProc.Call(hwnd, msg, wParam, lParam)
	return r
}
