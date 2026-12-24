package com.deeppacketpasser.app;

/** Go motoru (jni_android.go). */
final class Native {
    static { System.loadLibrary("dpp"); }

    private Native() {}

    /** Yöntem adları, satır satır. */
    static native String yontemler();

    /** fd'nin sahibi olur. Boş metin başarı, dolu metin hata. */
    static native String basla(int fd, int yontem, boolean ayrinti);

    static native void durdur();

    static native String sayac();

    /** Son çağrıdan beri biriken kayıt satırları. */
    static native String kayit();

    static native void otoBasla();

    /** -2: sürüyor, -1: yöntem bulunamadı, diğerleri: seçilen yöntem. */
    static native int otoSonuc();
}
