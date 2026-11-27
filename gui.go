//go:build windows

package main

import (
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Basit Win32 penceresi (cgo yok, sadece syscall). Derleme: build.ps1 → bin\DeepPacketPasser.exe

func init() { runtime.LockOSThread() } // pencere mesajları hep aynı iş parçacığında işlenmeli

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	comctl32 = syscall.NewLazyDLL("comctl32.dll")

	pRegisterClassEx    = user32.NewProc("RegisterClassExW")
	pCreateWindowEx     = user32.NewProc("CreateWindowExW")
	pDefWindowProc      = user32.NewProc("DefWindowProcW")
	pGetMessage         = user32.NewProc("GetMessageW")
	pIsDialogMessage    = user32.NewProc("IsDialogMessageW")
	pTranslateMessage   = user32.NewProc("TranslateMessage")
	pDispatchMessage    = user32.NewProc("DispatchMessageW")
	pPostQuitMessage    = user32.NewProc("PostQuitMessage")
	pDestroyWindow      = user32.NewProc("DestroyWindow")
	pSendMessage        = user32.NewProc("SendMessageW")
	pSetWindowText      = user32.NewProc("SetWindowTextW")
	pEnableWindow       = user32.NewProc("EnableWindow")
	pSetTimer           = user32.NewProc("SetTimer")
	pLoadIcon           = user32.NewProc("LoadIconW")
	pLoadCursor         = user32.NewProc("LoadCursorW")
	pMessageBox         = user32.NewProc("MessageBoxW")
	pAdjustWindowRect   = user32.NewProc("AdjustWindowRect")
	pGetSystemMetrics   = user32.NewProc("GetSystemMetrics")
	pSetProcessDPIAware = user32.NewProc("SetProcessDPIAware")
	pGetDpiForSystem    = user32.NewProc("GetDpiForSystem")
	pGetSysColorBrush   = user32.NewProc("GetSysColorBrush")
	pGetSysColor        = user32.NewProc("GetSysColor")
	pCreateFont         = gdi32.NewProc("CreateFontW")
	pSetTextColor       = gdi32.NewProc("SetTextColor")
	pSetBkColor         = gdi32.NewProc("SetBkColor")
	pGetModuleHandle    = kernel32.NewProc("GetModuleHandleW")
	pCreateActCtx       = kernel32.NewProc("CreateActCtxW")
	pActivateActCtx     = kernel32.NewProc("ActivateActCtx")
	pIsUserAnAdmin      = shell32.NewProc("IsUserAnAdmin")
	pShellExecute       = shell32.NewProc("ShellExecuteW")
	pInitCommonControls = comctl32.NewProc("InitCommonControls")
)

const (
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmSetFont        = 0x0030
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmCtlColorStatic = 0x0138
	wmGetTextLength  = 0x000E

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

	idToggle  = 1
	idDoH     = 2
	idQuic    = 3
	idVerbose = 4
	idFake    = 5
	idLog     = 6
	idStatus  = 7
	idTimer   = 1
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

type actCtx struct {
	cbSize, flags uint32
	source        *uint16
	arch, lang    uint16
	assemblyDir   *uint16
	resourceName  *uint16
	appName       *uint16
	module        uintptr
}

func u16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }
func up(s string) uintptr  { return uintptr(unsafe.Pointer(u16(s))) }

func send(h uintptr, msg uint32, w, l uintptr) uintptr {
	r, _, _ := pSendMessage.Call(h, uintptr(msg), w, l)
	return r
}

func msgBox(text string, flags uintptr) {
	pMessageBox.Call(0, up(text), up("DeepPacketPasser"), flags)
}

// Açılır listedeki sahte paket seçenekleri: görünen ad → -sahte değeri.
var fakeModes = []struct{ label, value string }{
	{"Bozuk checksum (önerilen)", "chksum"},
	{"Düşük TTL", "ttl"},
	{"Kapalı (sadece böl)", ""},
}

type ui struct {
	hwnd, toggle, doh, quic, verbose, fake, logBox, status uintptr
	font, bigFont                                          uintptr
	dpi                                                    int32
	engine                                                 *Engine
	busy                                                   bool
	events                                                 chan func() // arka plandan UI iş parçacığına
	logs                                                   chan string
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
	icon, _, _ := pLoadIcon.Call(0, 32512)
	cursor, _, _ := pLoadCursor.Call(0, 32512)
	bg, _, _ := pGetSysColorBrush.Call(5)
	wc := wndClassEx{
		wndProc: syscall.NewCallback(wndProc), instance: inst, icon: icon, iconSm: icon,
		cursor: cursor, background: bg, className: u16("DeepPacketPasserWnd"),
	}
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))

	const cw, ch = 440, 430
	r := rect{0, 0, int32(a.px(cw)), int32(a.px(ch))}
	pAdjustWindowRect.Call(uintptr(unsafe.Pointer(&r)), wsMainWin, 0)
	w, h := r.right-r.left, r.bottom-r.top
	sw, _, _ := pGetSystemMetrics.Call(0)
	sh, _, _ := pGetSystemMetrics.Call(1)
	a.hwnd, _, _ = pCreateWindowEx.Call(0, up("DeepPacketPasserWnd"), up("DeepPacketPasser"), wsMainWin|wsVisible,
		uintptr((int32(sw)-w)/2), uintptr((int32(sh)-h)/2), uintptr(w), uintptr(h), 0, 0, inst, 0)

	a.font = a.newFont(9, 400)
	a.bigFont = a.newFont(16, 600)

	title := a.control("STATIC", "DeepPacketPasser", 0, 0, 20, 14, 300, 32, 0)
	send(title, wmSetFont, a.bigFont, 1)
	a.status = a.control("STATIC", "● Kapalı", 0, 0, 20, 50, 400, 20, idStatus)

	a.toggle = a.control("BUTTON", "Başlat", wsTabStop|bsDefPush, 0, 20, 80, 400, 40, idToggle)
	send(a.toggle, wmSetFont, a.newFont(11, 600), 1)

	d := defaultConfig()
	a.doh = a.control("BUTTON", "DNS'i şifreli çöz (Cloudflare DoH)", wsTabStop|bsAutoCheck, 0, 20, 134, 400, 22, idDoH)
	a.quic = a.control("BUTTON", "QUIC'i engelle (tarayıcı TLS'e düşer)", wsTabStop|bsAutoCheck, 0, 20, 158, 400, 22, idQuic)
	a.verbose = a.control("BUTTON", "Ayrıntılı kayıt (her siteyi yaz)", wsTabStop|bsAutoCheck, 0, 20, 182, 400, 22, idVerbose)
	send(a.doh, bmSetCheck, boolPtr(d.DoH != ""), 0)
	send(a.quic, bmSetCheck, boolPtr(d.Quic), 0)

	a.control("STATIC", "Sahte paket:", 0, 0, 20, 214, 90, 20, 0)
	a.fake = a.control("COMBOBOX", "", wsTabStop|wsVScroll|cbsDropList, 0, 110, 210, 310, 200, idFake)
	for _, m := range fakeModes {
		send(a.fake, cbAddString, 0, up(m.label))
	}
	send(a.fake, cbSetCurSel, 0, 0)

	a.control("STATIC", "Açtıktan sonra tarayıcını tamamen kapatıp yeniden aç.", 0, 0, 20, 244, 400, 20, 0)
	a.logBox = a.control("EDIT", "", wsVScroll|esMultiline|esAutoVScroll|esReadOnly, wsExClient, 20, 270, 400, 144, idLog)
	send(a.logBox, emSetLimit, 0, 0)

	pSetTimer.Call(a.hwnd, idTimer, 150, 0)
}

func boolPtr(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

func (a *ui) checked(h uintptr) bool { return send(h, bmGetCheck, 0, 0) == 1 }

func (a *ui) config() Config {
	c := defaultConfig()
	if !a.checked(a.doh) {
		c.DoH = ""
	}
	c.Quic = a.checked(a.quic)
	c.Ayrinti = a.checked(a.verbose)
	if i := int(send(a.fake, cbGetCurSel, 0, 0)); i >= 0 && i < len(fakeModes) {
		c.Sahte = fakeModes[i].value
		if c.Sahte == "ttl" {
			c.TTL = 5 // TT'de 5 ve 8 çalıştı
		}
	}
	return c
}

func (a *ui) setOptionsEnabled(on bool) {
	for _, h := range []uintptr{a.doh, a.quic, a.verbose, a.fake} {
		pEnableWindow.Call(h, boolPtr(on))
	}
}

func (a *ui) setStatus(s string) { pSetWindowText.Call(a.status, up(s)) }

func (a *ui) onToggle() {
	if a.busy {
		return
	}
	a.busy = true
	pEnableWindow.Call(a.toggle, 0)
	if a.engine == nil {
		cfg := a.config()
		a.setOptionsEnabled(false)
		a.setStatus("● Başlatılıyor...")
		go func() {
			e, err := startEngine(cfg, func(s string) { a.addLog(time.Now().Format("15:04:05 ") + s) })
			a.events <- func() {
				a.busy = false
				pEnableWindow.Call(a.toggle, 1)
				if err != nil {
					a.setStatus("● Kapalı")
					a.setOptionsEnabled(true)
					log.Println("Başlatılamadı:", err)
					msgBox("Başlatılamadı:\n"+err.Error(), 0x10)
					return
				}
				a.engine = e
				a.setStatus("● Açık: engeller aşılıyor")
				pSetWindowText.Call(a.toggle, up("Durdur"))
				log.Println("Başlatıldı. Tarayıcını yeniden açmayı unutma.")
			}
		}()
		return
	}
	e := a.engine
	a.setStatus("● Durduruluyor...")
	go func() {
		e.Stop()
		a.events <- func() {
			a.busy = false
			a.engine = nil
			pEnableWindow.Call(a.toggle, 1)
			pSetWindowText.Call(a.toggle, up("Başlat"))
			a.setStatus("● Kapalı")
			a.setOptionsEnabled(true)
			for _, l := range strings.Split(e.Summary(), "\n") {
				log.Println(l)
			}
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
		if wParam&0xFFFF == idToggle && wParam>>16 == 0 {
			a.onToggle()
			return 0
		}
	case wmTimer:
		a.onTimer()
		return 0
	case wmCtlColorStatic:
		bg, _, _ := pGetSysColor.Call(5)
		pSetBkColor.Call(wParam, bg)
		if lParam == a.status {
			color := uintptr(0x808080) // gri
			if a.engine != nil {
				color = 0x2E8B22 // yeşil (BGR)
			}
			pSetTextColor.Call(wParam, color)
		}
		br, _, _ := pGetSysColorBrush.Call(5)
		return br
	case wmClose:
		if a.engine != nil {
			a.engine.Stop()
			a.engine = nil
		}
		pDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, msg, wParam, lParam)
	return r
}
