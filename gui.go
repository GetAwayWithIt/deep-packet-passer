//go:build windows

package main

import (
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Basit Win32 penceresi + tepsi simgesi (cgo yok, sadece syscall).
// Derleme: build.ps1 → bin\DeepPacketPasser.exe

func init() { runtime.LockOSThread() } // pencere mesajları hep aynı iş parçacığında işlenmeli

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	comctl32 = syscall.NewLazyDLL("comctl32.dll")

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
	pGetSysColorBrush    = user32.NewProc("GetSysColorBrush")
	pGetSysColor         = user32.NewProc("GetSysColor")
	pCreateIconIndirect  = user32.NewProc("CreateIconIndirect")
	pCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	pAppendMenu          = user32.NewProc("AppendMenuW")
	pTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	pDestroyMenu         = user32.NewProc("DestroyMenu")
	pSetMenuDefaultItem  = user32.NewProc("SetMenuDefaultItem")
	pGetCursorPos        = user32.NewProc("GetCursorPos")
	pRegisterWindowMsg   = user32.NewProc("RegisterWindowMessageW")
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
)

const (
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmEndSession     = 0x0016
	wmSetIcon        = 0x0080
	wmSetFont        = 0x0030
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmCtlColorStatic = 0x0138
	wmGetTextLength  = 0x000E
	wmLButtonDblClk  = 0x0203
	wmRButtonUp      = 0x0205
	wmTray           = 0x8001 // WM_APP+1: tepsi simgesi olayları

	wsChild    = 0x40000000
	wsVisible  = 0x10000000
	wsTabStop  = 0x00010000
	wsVScroll  = 0x00200000
	wsMainWin  = 0x00C00000 | 0x00080000 | 0x00020000 // başlık + sistem menüsü + küçült
	wsExClient = 0x00000200

	bsDefPush     = 0x1
	bsAutoCheck   = 0x3
	bmGetCheck    = 0xF0
	bmSetCheck    = 0xF1
	esMultiline   = 0x4
	esAutoVScroll = 0x40
	esReadOnly    = 0x800
	emSetSel      = 0xB1
	emReplaceSel  = 0xC2
	emSetLimit    = 0xC5
	cbsDropList   = 0x3
	cbAddString   = 0x143
	cbGetCurSel   = 0x147
	cbSetCurSel   = 0x14E

	nimAdd    = 0
	nimModify = 1
	nimDelete = 2
	nifMsg    = 0x1
	nifIcon   = 0x2
	nifTip    = 0x4
	nifInfo   = 0x10

	idToggle  = 1
	idDoH     = 2
	idQuic    = 3
	idVerbose = 4
	idPreset  = 5
	idLog     = 6
	idStatus  = 7
	idAuto    = 8
	idAutoAll = 9
	idTimer   = 1

	menuShow   = 101
	menuToggle = 102
	menuQuit   = 103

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
	hwnd, toggle, auto, autoAll, doh, quic, verbose, preset, logBox, status uintptr
	font, bigFont                                                           uintptr
	iconOn, iconOff, bigIconOn, bigIconOff                                  uintptr
	dpi                                                                     int32
	engine                                                                  *Engine
	busy                                                                    bool
	statusColor                                                             uintptr
	trayHintShown                                                           bool
	tip                                                                     string
	taskbarCreated                                                          uintptr
	events                                                                  chan func() // arka plandan UI iş parçacığına
	logs                                                                    chan string
}

var app = &ui{events: make(chan func(), 16), logs: make(chan string, 2000)}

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

// makeIcon, verilen renkte yumuşak kenarlı bir daire simgesi çizer (ayrı .ico dosyası gerekmesin).
func makeIcon(size int32, r, g, b byte) uintptr {
	bi := bitmapInfoHeader{width: size, height: -size, planes: 1, bitCount: 32}
	bi.size = uint32(unsafe.Sizeof(bi))
	var bits unsafe.Pointer
	color, _, _ := pCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if color == 0 {
		return 0
	}
	px := unsafe.Slice((*byte)(bits), int(size*size*4))
	c := float64(size) / 2
	outer := c - 0.5
	for y := int32(0); y < size; y++ {
		for x := int32(0); x < size; x++ {
			d := math.Hypot(float64(x)+0.5-c, float64(y)+0.5-c)
			alpha := math.Max(0, math.Min(1, outer-d+0.5))
			// Kenarda ince koyu halka, ortada açık bir parlama.
			shade := 1.0
			if d > outer-float64(size)/10 {
				shade = 0.7
			} else if d < c/3 {
				shade = 1.15
			}
			i := (y*size + x) * 4
			px[i+0] = byte(math.Min(255, float64(b)*shade))
			px[i+1] = byte(math.Min(255, float64(g)*shade))
			px[i+2] = byte(math.Min(255, float64(r)*shade))
			px[i+3] = byte(alpha * 255)
		}
	}
	maskBits := make([]byte, int(((size+15)/16)*2*size)) // hepsi 0: alfa kanalı kullanılır
	mask, _, _ := pCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, uintptr(unsafe.Pointer(&maskBits[0])))
	ii := iconInfo{fIcon: 1, hbmMask: mask, hbmColor: color}
	icon, _, _ := pCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	pDeleteObject.Call(mask)
	pDeleteObject.Call(color)
	return icon
}

func (a *ui) px(v int32) uintptr { return uintptr(v * a.dpi / 96) }

func (a *ui) newFont(pt int32, weight uintptr) uintptr {
	f, _, _ := pCreateFont.Call(uintptr(-(pt * a.dpi / 72)), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, up("Segoe UI"))
	return f
}

func (a *ui) control(class, text string, style uintptr, exStyle uintptr, x, y, w, h int32, id uintptr) uintptr {
	c, _, _ := pCreateWindowEx.Call(exStyle, up(class), up(text), wsChild|wsVisible|style,
		a.px(x), a.px(y), a.px(w), a.px(h), a.hwnd, id, 0, 0)
	send(c, wmSetFont, a.font, 1)
	return c
}

func (a *ui) create() {
	inst, _, _ := pGetModuleHandle.Call(0)
	small, _, _ := pGetSystemMetrics.Call(49) // SM_CXSMICON
	big, _, _ := pGetSystemMetrics.Call(11)   // SM_CXICON
	a.iconOn = makeIcon(int32(small), 0x22, 0xA0, 0x4A)
	a.iconOff = makeIcon(int32(small), 0x90, 0x90, 0x90)
	a.bigIconOn = makeIcon(int32(big), 0x22, 0xA0, 0x4A)
	a.bigIconOff = makeIcon(int32(big), 0x90, 0x90, 0x90)
	a.statusColor = 0x808080

	cursor, _, _ := pLoadCursor.Call(0, 32512)
	bg, _, _ := pGetSysColorBrush.Call(5)
	wc := wndClassEx{
		wndProc: syscall.NewCallback(wndProc), instance: inst, icon: a.bigIconOff, iconSm: a.iconOff,
		cursor: cursor, background: bg, className: u16(windowClass),
	}
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
	a.taskbarCreated, _, _ = pRegisterWindowMsg.Call(up("TaskbarCreated"))

	const cw, ch = 440, 476
	r := rect{0, 0, int32(a.px(cw)), int32(a.px(ch))}
	pAdjustWindowRect.Call(uintptr(unsafe.Pointer(&r)), wsMainWin, 0)
	w, h := r.right-r.left, r.bottom-r.top
	sw, _, _ := pGetSystemMetrics.Call(0)
	sh, _, _ := pGetSystemMetrics.Call(1)
	a.hwnd, _, _ = pCreateWindowEx.Call(0, up(windowClass), up("DeepPacketPasser"), wsMainWin|wsVisible,
		uintptr((int32(sw)-w)/2), uintptr((int32(sh)-h)/2), uintptr(w), uintptr(h), 0, 0, inst, 0)

	a.font = a.newFont(9, 400)
	a.bigFont = a.newFont(16, 600)

	title := a.control("STATIC", "DeepPacketPasser", 0, 0, 20, 14, 300, 32, 0)
	send(title, wmSetFont, a.bigFont, 1)
	a.status = a.control("STATIC", "● Kapalı", 0, 0, 20, 50, 400, 20, idStatus)

	a.toggle = a.control("BUTTON", "Başlat", wsTabStop|bsDefPush, 0, 20, 80, 400, 40, idToggle)
	send(a.toggle, wmSetFont, a.newFont(11, 600), 1)

	s := loadSettings()
	a.control("STATIC", "Yöntem:", 0, 0, 20, 136, 60, 20, 0)
	a.preset = a.control("COMBOBOX", "", wsTabStop|wsVScroll|cbsDropList, 0, 80, 132, 340, 260, idPreset)
	for _, p := range presets {
		send(a.preset, cbAddString, 0, up(p.Name))
	}
	send(a.preset, cbSetCurSel, uintptr(s.Preset), 0)
	a.auto = a.control("BUTTON", "Otomatik ayar bul", wsTabStop, 0, 20, 164, 196, 30, idAuto)
	a.autoAll = a.control("BUTTON", "Hepsini dene (rapor)", wsTabStop, 0, 224, 164, 196, 30, idAutoAll)

	a.doh = a.control("BUTTON", "DNS'i şifreli çöz (Cloudflare DoH)", wsTabStop|bsAutoCheck, 0, 20, 204, 400, 22, idDoH)
	a.quic = a.control("BUTTON", "QUIC'i engelle (tarayıcı TLS'e düşer)", wsTabStop|bsAutoCheck, 0, 20, 228, 400, 22, idQuic)
	a.verbose = a.control("BUTTON", "Ayrıntılı kayıt (her siteyi yaz)", wsTabStop|bsAutoCheck, 0, 20, 252, 400, 22, idVerbose)
	send(a.doh, bmSetCheck, boolPtr(s.DoH), 0)
	send(a.quic, bmSetCheck, boolPtr(s.Quic), 0)
	send(a.verbose, bmSetCheck, boolPtr(s.Ayrinti), 0)

	a.control("STATIC", "Açtıktan sonra tarayıcını tamamen kapatıp yeniden aç.", 0, 0, 20, 282, 400, 20, 0)
	a.logBox = a.control("EDIT", "", wsVScroll|esMultiline|esAutoVScroll|esReadOnly, wsExClient, 20, 306, 400, 154, idLog)
	send(a.logBox, emSetLimit, 0, 0)

	a.trayAdd()
	pSetTimer.Call(a.hwnd, idTimer, 150, 0)
}

func boolPtr(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

func (a *ui) checked(h uintptr) bool { return send(h, bmGetCheck, 0, 0) == 1 }

func (a *ui) presetIndex() int {
	i := int(send(a.preset, cbGetCurSel, 0, 0))
	if i < 0 || i >= len(presets) {
		return 0
	}
	return i
}

func (a *ui) config() Config {
	c := presets[a.presetIndex()].apply(defaultConfig())
	if !a.checked(a.doh) {
		c.DoH = ""
	}
	c.Quic = a.checked(a.quic)
	c.Ayrinti = a.checked(a.verbose)
	return c
}

func (a *ui) save() {
	saveSettings(savedSettings{Preset: a.presetIndex(), DoH: a.checked(a.doh), Quic: a.checked(a.quic), Ayrinti: a.checked(a.verbose)})
}

func (a *ui) setOptionsEnabled(on bool) {
	for _, h := range []uintptr{a.doh, a.quic, a.verbose, a.preset, a.auto, a.autoAll} {
		pEnableWindow.Call(h, boolPtr(on))
	}
}

// setState durum yazısını, rengini, pencere ve tepsi simgesini günceller.
func (a *ui) setState(text string, color uintptr) {
	a.statusColor = color
	pSetWindowText.Call(a.status, up("● "+text))
	pInvalidateRect.Call(a.status, 0, 1)
	small, big := a.iconOff, a.bigIconOff
	if a.engine != nil {
		small, big = a.iconOn, a.bigIconOn
	}
	send(a.hwnd, wmSetIcon, 0, small)
	send(a.hwnd, wmSetIcon, 1, big)
	a.tip = "DeepPacketPasser: " + text
	a.trayUpdate(a.tip, "", "")
}

const (
	colorOff  = 0x808080
	colorOn   = 0x2E8B22 // BGR: yeşil
	colorBusy = 0x0080D0 // BGR: turuncu
)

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

func (a *ui) beginBusy(status string) {
	a.busy = true
	pEnableWindow.Call(a.toggle, 0)
	a.setOptionsEnabled(false)
	a.setState(status, colorBusy)
}

func (a *ui) onToggle() {
	if a.busy {
		return
	}
	if a.engine == nil {
		a.start()
		return
	}
	e := a.engine
	a.beginBusy("Durduruluyor...")
	go func() {
		e.Stop()
		a.events <- func() {
			a.busy = false
			a.engine = nil
			pEnableWindow.Call(a.toggle, 1)
			pSetWindowText.Call(a.toggle, up("Başlat"))
			a.setOptionsEnabled(true)
			a.setState("Kapalı", colorOff)
			for _, l := range strings.Split(e.Summary(), "\n") {
				log.Println(l)
			}
		}
	}()
}

func (a *ui) start() {
	cfg := a.config()
	a.save()
	a.beginBusy("Başlatılıyor...")
	go func() {
		e, err := startEngine(cfg, func(s string) { a.addLog(time.Now().Format("15:04:05 ") + s) })
		a.events <- func() {
			a.busy = false
			pEnableWindow.Call(a.toggle, 1)
			if err != nil {
				a.setOptionsEnabled(true)
				a.setState("Kapalı", colorOff)
				log.Println("Başlatılamadı:", err)
				msgBox("Başlatılamadı:\n"+err.Error(), 0x10)
				return
			}
			a.engine = e
			pSetWindowText.Call(a.toggle, up("Durdur"))
			a.setState("Açık: engeller aşılıyor", colorOn)
			log.Println("Başlatıldı:", presets[a.presetIndex()].Name)
			log.Println("Tarayıcını yeniden açmayı unutma.")
		}
	}()
}

func (a *ui) onAuto() {
	if a.busy || a.engine != nil {
		return
	}
	base := a.config()
	a.beginBusy("Ayar aranıyor (bir dakika sürebilir)...")
	log.Println("Otomatik ayar başladı.")
	go func() {
		idx, needDoH, err := autoDetect(base, func(s string) { log.Println(s) })
		a.events <- func() {
			a.busy = false
			pEnableWindow.Call(a.toggle, 1)
			a.setOptionsEnabled(true)
			a.setState("Kapalı", colorOff)
			if err != nil {
				log.Println(err)
				msgBox(err.Error(), 0x30)
				return
			}
			send(a.preset, cbSetCurSel, uintptr(idx), 0)
			if needDoH && !a.checked(a.doh) {
				send(a.doh, bmSetCheck, 1, 0)
				log.Println("DNS engeli var, DoH açıldı.")
			}
			log.Println("Bulundu:", presets[idx].Name)
			a.start()
		}
	}()
}

// onAutoAll, bütün yöntemleri deneyip raporlar, en uygununu seçip başlatır.
func (a *ui) onAutoAll() {
	if a.busy || a.engine != nil {
		return
	}
	base := a.config()
	a.beginBusy("Bütün yöntemler deneniyor (1-2 dakika)...")
	log.Println("Hepsini dene başladı.")
	go func() {
		idx, err := autoDetectAll(base, func(s string) { log.Println(s) })
		a.events <- func() {
			a.busy = false
			pEnableWindow.Call(a.toggle, 1)
			a.setOptionsEnabled(true)
			a.setState("Kapalı", colorOff)
			if err != nil {
				log.Println(err)
				msgBox(err.Error(), 0x30)
				return
			}
			send(a.preset, cbSetCurSel, uintptr(idx), 0)
			if !a.checked(a.doh) {
				send(a.doh, bmSetCheck, 1, 0)
				log.Println("Testler DoH açıkken yapıldı, DoH açıldı.")
			}
			log.Println("Seçilen:", presets[idx].Name)
			a.start()
		}
	}()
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
}

func wndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	a := app
	switch uint32(msg) {
	case wmCommand:
		if wParam>>16 == 0 { // BN_CLICKED
			switch wParam & 0xFFFF {
			case idToggle:
				a.onToggle()
				return 0
			case idAuto:
				a.onAuto()
				return 0
			case idAutoAll:
				a.onAutoAll()
				return 0
			}
		}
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
		bg, _, _ := pGetSysColor.Call(5)
		pSetBkColor.Call(wParam, bg)
		if lParam == a.status {
			pSetTextColor.Call(wParam, a.statusColor)
		}
		br, _, _ := pGetSysColorBrush.Call(5)
		return br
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
