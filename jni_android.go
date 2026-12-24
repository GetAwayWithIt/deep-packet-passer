package main

/*
#include <jni.h>
#include <stdlib.h>
#include <time.h>

static inline jstring yeniString(JNIEnv *env, const char *s) {
	return (*env)->NewStringUTF(env, s);
}

// Go, Android'in saat dilimini bilmiyor (UTC sanıyor); sistem kitaplığı biliyor.
static inline void yerelSaat(char *b, size_t n) {
	time_t t = time(NULL);
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(b, n, "%H:%M:%S ", &tm);
}
*/
import "C"

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"
)

// Java tarafı: android/java/com/deeppacketpasser/app/Native.java

func main() {} // c-shared kitaplık için gerekli

func init() {
	// Android 14+ kök sertifikaları buraya da koyuyor; eski yol yoksa bu kullanılsın.
	os.Setenv("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts")
}

var mobil struct {
	sync.Mutex
	tunel  *Tunel
	kayit  []string // Java'nın henüz okumadığı satırlar
	oto    context.CancelFunc
	otoSon int // -2: sürüyor ya da hiç çalışmadı, diğerleri mobilOto sonucu
}

func yaz(s string) {
	var b [16]C.char
	C.yerelSaat(&b[0], C.size_t(len(b)))
	mobil.Lock()
	defer mobil.Unlock()
	if len(mobil.kayit) > 500 {
		mobil.kayit = mobil.kayit[100:]
	}
	mobil.kayit = append(mobil.kayit, C.GoString(&b[0])+s)
}

func jstr(env *C.JNIEnv, s string) C.jstring {
	c := C.CString(s)
	defer C.free(unsafe.Pointer(c))
	return C.yeniString(env, c)
}

//export Java_com_deeppacketpasser_app_Native_yontemler
func Java_com_deeppacketpasser_app_Native_yontemler(env *C.JNIEnv, _ C.jclass) C.jstring {
	var ad []string
	for _, y := range mobilYontemler {
		ad = append(ad, y.Ad)
	}
	return jstr(env, strings.Join(ad, "\n"))
}

// basla fd'nin sahibi olur; boş metin başarı demek.
//
//export Java_com_deeppacketpasser_app_Native_basla
func Java_com_deeppacketpasser_app_Native_basla(env *C.JNIEnv, _ C.jclass, fd, yontem C.jint, ayrinti C.jboolean) C.jstring {
	durdur()
	i := int(yontem)
	if i < 0 || i >= len(mobilYontemler) {
		i = 0
	}
	var out func(string)
	if ayrinti != 0 {
		out = yaz
	}
	t, err := startTunel(int(fd), mobilYontemler[i], out)
	if err != nil {
		return jstr(env, err.Error())
	}
	mobil.Lock()
	mobil.tunel = t
	mobil.Unlock()
	yaz("Başladı: " + mobilYontemler[i].Ad)
	return jstr(env, "")
}

func durdur() {
	mobil.Lock()
	t := mobil.tunel
	mobil.tunel = nil
	mobil.Unlock()
	if t != nil {
		t.Stop()
		yaz("Durdu.")
	}
}

//export Java_com_deeppacketpasser_app_Native_durdur
func Java_com_deeppacketpasser_app_Native_durdur(env *C.JNIEnv, _ C.jclass) { durdur() }

//export Java_com_deeppacketpasser_app_Native_sayac
func Java_com_deeppacketpasser_app_Native_sayac(env *C.JNIEnv, _ C.jclass) C.jstring {
	mobil.Lock()
	t := mobil.tunel
	mobil.Unlock()
	if t == nil {
		return jstr(env, "")
	}
	s := fmt.Sprintf("%d bağlantı, %d DNS sorgusu", t.bolunen.Load(), t.dnsOK.Load())
	if n := t.dnsHata.Load(); n > 0 {
		s += fmt.Sprintf(" (%d hatalı)", n)
	}
	return jstr(env, s)
}

//export Java_com_deeppacketpasser_app_Native_kayit
func Java_com_deeppacketpasser_app_Native_kayit(env *C.JNIEnv, _ C.jclass) C.jstring {
	mobil.Lock()
	s := strings.Join(mobil.kayit, "\n")
	mobil.kayit = nil
	mobil.Unlock()
	return jstr(env, s)
}

//export Java_com_deeppacketpasser_app_Native_otoBasla
func Java_com_deeppacketpasser_app_Native_otoBasla(env *C.JNIEnv, _ C.jclass) {
	mobil.Lock()
	defer mobil.Unlock()
	if mobil.oto != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	mobil.oto, mobil.otoSon = cancel, -2
	go func() {
		i := mobilOto(ctx, yaz)
		cancel()
		if i >= 0 {
			yaz("Seçilen yöntem: " + mobilYontemler[i].Ad)
		}
		mobil.Lock()
		mobil.oto, mobil.otoSon = nil, i
		mobil.Unlock()
	}()
}

//export Java_com_deeppacketpasser_app_Native_otoSonuc
func Java_com_deeppacketpasser_app_Native_otoSonuc(env *C.JNIEnv, _ C.jclass) C.jint {
	mobil.Lock()
	defer mobil.Unlock()
	return C.jint(mobil.otoSon)
}
