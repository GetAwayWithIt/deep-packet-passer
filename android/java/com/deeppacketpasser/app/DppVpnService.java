package com.deeppacketpasser.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

/** Seçili uygulamaların trafiğini telefonun içindeki Go motoruna verir. Uzak sunucu yok. */
public class DppVpnService extends VpnService {
    static final String DUR = "com.deeppacketpasser.app.DUR";
    private static final String KANAL = "durum";
    private static final int MTU = 1500; // tunel_linux.go ile aynı olmalı

    static volatile boolean calisiyor;
    static volatile String hata = "";

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && DUR.equals(intent.getAction())) {
            kapat();
            return START_NOT_STICKY;
        }
        // startForegroundService çağrısından sonra bildirim hemen gösterilmek zorunda.
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, bildirim(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(1, bildirim());
        }
        hata = baslat();
        if (!hata.isEmpty()) {
            kapat();
            return START_NOT_STICKY;
        }
        calisiyor = true;
        return START_STICKY;
    }

    private String baslat() {
        Builder b = new Builder()
            .setSession("DeepPacketPasser")
            .setMtu(MTU)
            .addAddress("10.111.0.1", 32)
            // IPv6 adresi ve rotası verilmiyor: Android seçili uygulamalarda IPv6'yı kapatır,
            // hepsi IPv4 ile bu tünelden geçer.
            .addRoute("0.0.0.0", 0)
            .addDnsServer("10.111.0.2"); // gerçekte yok; DNS'i motor karşılıyor
        if (Build.VERSION.SDK_INT >= 29) {
            b.setMetered(false);
        }
        // Uygulamamız her iki durumda da tünelin dışında kalmalı, yoksa trafik döngüye girer.
        int eklenen = 0;
        try {
            for (String p : Ayar.uygulamalar(this)) {
                if (!p.equals(getPackageName()) && Ayar.kurulu(this, p)) {
                    b.addAllowedApplication(p);
                    eklenen++;
                }
            }
            if (eklenen == 0) {
                b.addDisallowedApplication(getPackageName());
            }
        } catch (PackageManager.NameNotFoundException e) {
            return "Uygulama bulunamadı: " + e.getMessage();
        }
        ParcelFileDescriptor fd;
        try {
            fd = b.establish();
        } catch (RuntimeException e) {
            return "VPN açılamadı: " + e.getMessage();
        }
        if (fd == null) {
            return "VPN izni yok.";
        }
        return Native.basla(fd.detachFd(), Math.max(0, Ayar.yontem(this)), Ayar.ayrinti(this));
    }

    private void kapat() {
        calisiyor = false;
        Native.durdur(); // TUN'u kapatır, Android da VPN'i kaldırır
        stopForeground(true);
        stopSelf();
    }

    /** Başka bir VPN açıldı ya da izin geri alındı. */
    @Override
    public void onRevoke() {
        kapat();
    }

    @Override
    public void onDestroy() {
        calisiyor = false;
        Native.durdur();
        super.onDestroy();
    }

    private Notification bildirim() {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        nm.createNotificationChannel(new NotificationChannel(KANAL, "Çalışma durumu", NotificationManager.IMPORTANCE_LOW));
        PendingIntent ac = PendingIntent.getActivity(this, 0,
            new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent dur = PendingIntent.getService(this, 1,
            new Intent(this, DppVpnService.class).setAction(DUR), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, KANAL)
            .setSmallIcon(R.drawable.ic_bildirim)
            .setContentTitle("DeepPacketPasser açık")
            .setContentIntent(ac)
            .setOngoing(true)
            .addAction(new Notification.Action.Builder(null, "Durdur", dur).build())
            .build();
    }
}
