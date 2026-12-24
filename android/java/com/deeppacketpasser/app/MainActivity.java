package com.deeppacketpasser.app;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.text.Collator;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class MainActivity extends Activity {
    private static final int IZIN_VPN = 1;
    private static final int EN_FAZLA_KAYIT = 20000;

    private final Handler saat = new Handler(Looper.getMainLooper());
    private final Runnable tik = new Runnable() {
        @Override
        public void run() {
            yenile();
            saat.postDelayed(this, 500);
        }
    };

    private TextView durum, sayac, kayit;
    private Button ac, yontem, oto, uygulamalar;
    private ScrollView kaydir;
    private String[] yontemler;
    /** Süreç boyunca yaşar: ekran dönünce ya da uygulamadan çıkınca deneme kaybolmasın. */
    private static boolean otoSuruyor;
    private static final StringBuilder gecmis = new StringBuilder();

    private static final class Uyg {
        String ad, paket;
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.ana);
        durum = findViewById(R.id.durum);
        sayac = findViewById(R.id.sayac);
        kayit = findViewById(R.id.kayit);
        kaydir = findViewById(R.id.kaydir);
        ac = findViewById(R.id.ac);
        yontem = findViewById(R.id.yontem);
        oto = findViewById(R.id.oto);
        uygulamalar = findViewById(R.id.uygulamalar);
        yontemler = Native.yontemler().split("\n");
        if (gecmis.length() == 0) {
            gecmis.append("İlk kullanımda \"Yöntemi otomatik bul\" düğmesine bas.\n");
        }
        kayit.setText(gecmis);

        ac.setOnClickListener(v -> acKapat());
        yontem.setOnClickListener(v -> yontemSec());
        oto.setOnClickListener(v -> {
            Native.otoBasla();
            otoSuruyor = true;
            yenile();
        });
        uygulamalar.setOnClickListener(v -> uygulamaSec());
        CheckBox ayr = findViewById(R.id.ayrinti);
        ayr.setChecked(Ayar.ayrinti(this));
        ayr.setOnCheckedChangeListener((v, c) -> {
            Ayar.ac(this).edit().putBoolean("ayrinti", c).apply();
            yenidenBaslat();
        });
        if (Build.VERSION.SDK_INT >= 33
            && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 2);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        tik.run();
    }

    @Override
    protected void onPause() {
        saat.removeCallbacks(tik);
        super.onPause();
    }

    private void yenile() {
        if (otoSuruyor) {
            int s = Native.otoSonuc();
            if (s != -2) {
                otoSuruyor = false;
                if (s >= 0) {
                    Ayar.ac(this).edit().putInt("yontem", s).apply();
                    yenidenBaslat();
                }
            }
        }
        boolean acik = DppVpnService.calisiyor;
        durum.setText(acik ? "Açık" : "Kapalı");
        durum.setTextColor(getColor(acik ? R.color.acik : R.color.yazi));
        String s = Native.sayac();
        if (!acik && !DppVpnService.hata.isEmpty()) {
            s = DppVpnService.hata;
        }
        sayac.setText(s);
        sayac.setVisibility(s.isEmpty() ? View.GONE : View.VISIBLE);
        ac.setText(acik ? "Durdur" : "Başlat");
        ac.setActivated(!acik);
        int y = Ayar.yontem(this);
        yontem.setText("Yöntem: " + yontemler[y >= 0 && y < yontemler.length ? y : 0]);
        oto.setEnabled(!otoSuruyor);
        oto.setText(otoSuruyor ? "Deneniyor, yarım dakika sürebilir..." : "Yöntemi otomatik bul");
        int n = 0;
        for (String p : Ayar.uygulamalar(this)) {
            if (Ayar.kurulu(this, p)) {
                n++;
            }
        }
        uygulamalar.setText(n == 0 ? "Uygulamalar: hepsi" : "Uygulamalar: " + n + " seçili");

        String yeni = Native.kayit();
        if (!yeni.isEmpty()) {
            gecmis.append(yeni).append('\n');
            if (gecmis.length() > EN_FAZLA_KAYIT) {
                gecmis.delete(0, gecmis.length() - EN_FAZLA_KAYIT / 2);
            }
            kayit.setText(gecmis);
            kaydir.post(() -> kaydir.fullScroll(View.FOCUS_DOWN));
        }
    }

    private void acKapat() {
        if (DppVpnService.calisiyor) {
            startService(new Intent(this, DppVpnService.class).setAction(DppVpnService.DUR));
            return;
        }
        Intent izin = VpnService.prepare(this);
        if (izin != null) {
            startActivityForResult(izin, IZIN_VPN);
        } else {
            baslat();
        }
    }

    @Override
    protected void onActivityResult(int istek, int sonuc, Intent veri) {
        if (istek == IZIN_VPN) {
            if (sonuc == RESULT_OK) {
                baslat();
            } else {
                Toast.makeText(this, "VPN izni verilmeden çalışamaz.", Toast.LENGTH_LONG).show();
            }
        }
    }

    private void baslat() {
        startForegroundService(new Intent(this, DppVpnService.class));
    }

    /** Ayar değişince, açıksa yeni ayarla baştan kurar. */
    private void yenidenBaslat() {
        if (DppVpnService.calisiyor) {
            baslat();
        }
    }

    private void yontemSec() {
        new AlertDialog.Builder(this)
            .setTitle("Yöntem")
            .setSingleChoiceItems(yontemler, Math.max(0, Ayar.yontem(this)), (d, i) -> {
                Ayar.ac(this).edit().putInt("yontem", i).apply();
                d.dismiss();
                yenile();
                yenidenBaslat();
            })
            .show();
    }

    private void uygulamaSec() {
        PackageManager pm = getPackageManager();
        Set<String> secili = Ayar.uygulamalar(this);
        Set<String> gorulen = new HashSet<>();
        List<Uyg> liste = new ArrayList<>();
        Intent q = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        for (ResolveInfo r : pm.queryIntentActivities(q, 0)) {
            String p = r.activityInfo.packageName;
            if (p.equals(getPackageName()) || !gorulen.add(p)) {
                continue;
            }
            Uyg u = new Uyg();
            u.ad = r.activityInfo.applicationInfo.loadLabel(pm).toString();
            u.paket = p;
            liste.add(u);
        }
        Collator sira = Collator.getInstance(new Locale("tr"));
        liste.sort((x, y) -> {
            boolean a = secili.contains(x.paket), b = secili.contains(y.paket);
            return a != b ? (a ? -1 : 1) : sira.compare(x.ad, y.ad); // seçililer üstte
        });
        String[] adlar = new String[liste.size()];
        boolean[] isaret = new boolean[liste.size()];
        for (int i = 0; i < adlar.length; i++) {
            adlar[i] = liste.get(i).ad;
            isaret[i] = secili.contains(liste.get(i).paket);
        }
        new AlertDialog.Builder(this)
            .setTitle("DPP'den geçecek uygulamalar (boşsa hepsi)")
            .setMultiChoiceItems(adlar, isaret, (d, i, c) -> isaret[i] = c)
            .setPositiveButton("Tamam", (d, w) -> {
                Set<String> yeni = new HashSet<>();
                for (int i = 0; i < isaret.length; i++) {
                    if (isaret[i]) {
                        yeni.add(liste.get(i).paket);
                    }
                }
                Ayar.ac(this).edit().putStringSet("uygulamalar", yeni).apply();
                yenile();
                yenidenBaslat();
            })
            .setNegativeButton("Vazgeç", null)
            .show();
    }
}
