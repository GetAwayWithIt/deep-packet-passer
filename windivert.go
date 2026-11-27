//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// WinDivert 2.x bağlaması. DLL cgo olmadan, exe'nin yanındaki dosyadan yüklenir.

const (
	wdLayerNetwork = 0
	wdFlagDrop     = 0x0002 // eşleşen paketleri sessizce düşür
)

// wdAddress, WINDIVERT_ADDRESS yapısı (80 bayt). İçine dokunmuyoruz, olduğu gibi geri veriyoruz.
type wdAddress [80]byte

var procOpen, procRecv, procSend, procClose, procChecksums *syscall.LazyProc

func loadWinDivert() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	for _, f := range []string{"WinDivert.dll", "WinDivert64.sys"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			return fmt.Errorf("%s bulunamadı, exe ile aynı klasörde olmalı (%s)", f, dir)
		}
	}
	dll := syscall.NewLazyDLL(filepath.Join(dir, "WinDivert.dll"))
	procOpen = dll.NewProc("WinDivertOpen")
	procRecv = dll.NewProc("WinDivertRecv")
	procSend = dll.NewProc("WinDivertSend")
	procClose = dll.NewProc("WinDivertClose")
	procChecksums = dll.NewProc("WinDivertHelperCalcChecksums")
	return dll.Load()
}

func wdOpen(filter string, flags uint64) (syscall.Handle, error) {
	f, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return 0, err
	}
	r, _, e := procOpen.Call(uintptr(unsafe.Pointer(f)), wdLayerNetwork, 0, uintptr(flags))
	h := syscall.Handle(r)
	if h == syscall.InvalidHandle {
		return 0, explainOpenError(e)
	}
	return h, nil
}

func explainOpenError(e error) error {
	var errno syscall.Errno
	if !errors.As(e, &errno) {
		return e
	}
	switch errno {
	case 5:
		return fmt.Errorf("erişim reddedildi: programı yönetici olarak çalıştır (%w)", e)
	case 2:
		return fmt.Errorf("WinDivert64.sys yüklenemedi (%w)", e)
	case 577, 1275:
		return fmt.Errorf("sürücü yüklenemedi: imza veya güvenlik yazılımı engelliyor (%w)", e)
	case 87:
		return fmt.Errorf("geçersiz filtre (%w)", e)
	}
	return e
}

func wdRecv(h syscall.Handle, buf []byte, addr *wdAddress) (int, error) {
	var n uint32
	r, _, e := procRecv.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(addr)))
	if r == 0 {
		return 0, e
	}
	return int(n), nil
}

func wdSend(h syscall.Handle, pkt []byte, addr *wdAddress) error {
	var n uint32
	r, _, e := procSend.Call(uintptr(h), uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(addr)))
	if r == 0 {
		return e
	}
	return nil
}

func wdChecksums(pkt []byte, addr *wdAddress) {
	procChecksums.Call(uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)), uintptr(unsafe.Pointer(addr)), 0)
}

func wdClose(h syscall.Handle) {
	procClose.Call(uintptr(h))
}
