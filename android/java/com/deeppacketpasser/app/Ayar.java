package com.deeppacketpasser.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import java.util.HashSet;
import java.util.Set;

/** Kayıtlı ayarlar. */
final class Ayar {
    /** İlk açılışta, kuruluysa seçili gelen uygulamalar. */
    private static final String[] ILK_SECIM = {
        "com.discord", "com.roblox.client", "com.android.chrome", "com.valvesoftware.android.steam.community",
        "com.huawei.browser", "com.sec.android.app.sbrowser", "com.brave.browser", "com.brave.browser_nightly",
        "org.mozilla.firefox", "com.opera.browser", "com.microsoft.emmx",
    };

    private Ayar() {}

    static SharedPreferences ac(Context c) {
        return c.getSharedPreferences("ayar", Context.MODE_PRIVATE);
    }

    /** -1: henüz seçilmedi. */
    static int yontem(Context c) {
        return ac(c).getInt("yontem", -1);
    }

    static boolean ayrinti(Context c) {
        return ac(c).getBoolean("ayrinti", false);
    }

    /** DPP'den geçecek uygulamalar. Boşsa hepsi geçer. */
    static Set<String> uygulamalar(Context c) {
        Set<String> s = ac(c).getStringSet("uygulamalar", null);
        if (s != null) {
            return new HashSet<>(s); // dönen küme değiştirilmemeli, kopyası veriliyor
        }
        Set<String> ilk = new HashSet<>();
        for (String p : ILK_SECIM) {
            if (kurulu(c, p)) {
                ilk.add(p);
            }
        }
        return ilk;
    }

    static boolean kurulu(Context c, String paket) {
        try {
            c.getPackageManager().getPackageInfo(paket, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }
}
