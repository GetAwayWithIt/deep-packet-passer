# DeepPacketPasser

Türkiye'deki SNI tabanlı site engellerini aşmak için küçük bir Windows aracı (GoodbyeDPI benzeri).
Go ile yazıldı, paketleri [WinDivert](https://github.com/basil00/WinDivert) ile yakalıyor.

Türk Telekom'da Discord ve Roblox ile test edildi.

## Nasıl çalışıyor
- **TLS bölme:** Giden TLS ClientHello paketini 1. bayttan ve sunucu adının (SNI) ortasından TCP parçalarına böler.
- **Sahte paket:** Gerçek paketten önce checksum'ı bozuk sahte bir ClientHello gönderir. Sunucu bunu atar, DPI ise onu görüp yanılır.
- **DNS:** DNS sorgularını yakalayıp Cloudflare DoH (`https://1.1.1.1/dns-query`) ile çözer, böylece operatörün zehirli DNS cevapları gelmez.
- **QUIC engeli:** UDP 443'ü engeller, tarayıcı TLS'e (TCP) geçer.

## Kullanım
1. `bin\` klasöründe `DeepPacketPasser.exe`, `WinDivert.dll` ve `WinDivert64.sys` yan yana olmalı.
2. `DeepPacketPasser.exe` dosyasına çift tıkla, yönetici iznini onayla, **Başlat**'a bas.
3. Tarayıcını tamamen kapatıp yeniden aç (kendi DNS önbelleği eski kayıtları tutuyor).

Program açıkken de yöntem ve ayar değiştirebilirsin, kendini yeni ayarla yeniden başlatır.

Pencereyi kapatınca program saatin yanındaki tepsiye iner ve çalışmaya devam eder. Simgeye çift tıklayınca pencere açılır, sağ tıklayınca Başlat/Durdur ve Çıkış seçenekleri çıkar. Yeşil simge açık, gri simge kapalı demek. Ayarlar `%APPDATA%\DeepPacketPasser\ayar.json` dosyasında saklanır.

### Başka operatörler
Türk Telekom dışındaysan **Otomatik bul** düğmesine bas. Program önce birkaç test sitesinin (discord.com, roblox.com, wattpad.com, imgur.com) engelli olup olmadığına bakar. Sonra hazır yöntemleri sırayla dener, engelli sitelere gerçekten bağlanabilen ilk yöntemi seçer ve başlatır. Hiçbir yöntem işe yaramazsa operatör büyük ihtimalle IP engeli kullanıyordur; o durumda VPN gerekir.

Komut satırı sürümü (yönetici terminalinde):

```
dpp.exe [-oto] [-bol 1,sni] [-sahte chksum|ttl|seq] [-ttl 5] [-ters] [-quic-engelle=false] [-doh URL | -doh ""] [-v] [-sure 60s]
```

`-oto`, otomatik ayarı komut satırından çalıştırır.

## Android (deneme sürümü)
Root gerekmez. Uygulama Android'in VPN arayüzünü kullanır ama uzak bir sunucuya bağlanmaz: seçtiğin uygulamaların trafiği telefonun içinde işlenip doğrudan siteye gider.

1. `DeepPacketPasser.apk` dosyasını kur (Android 8+, 64 bit ARM).
2. **Yöntemi otomatik bul** düğmesine bas, sonra **Başlat** ve VPN iznini onayla.
3. **Uygulamalar** düğmesinden hangi uygulamaların DPP'den geçeceğini seç. Banka uygulamalarını seçmemek iyi olur.

Sınırlar: root'suz ham paket gönderilemediği için bozuk checksum ve yanlış sıra numarası yöntemleri yok. Aynı anda başka bir VPN çalışamaz. Açıkken seçili uygulamalarda IPv6 kapalıdır.

Derlemek için Android SDK, NDK ve JDK 17 ile `powershell -File android\build.ps1` (Gradle gerekmez), çıktı `bin\DeepPacketPasser.apk`.

## Derleme
Go 1.27+ gerekli.

1. [WinDivert 2.2.2-A](https://github.com/basil00/WinDivert/releases) dosyasını indirip `third_party\` içine aç.
2. `powershell -File build.ps1` komutunu çalıştır. `bin\dpp.exe` (komut satırı) ve `bin\DeepPacketPasser.exe` (pencere) oluşur.
3. Testler için: `go test ./...` (yönetici gerekmez).

## Notlar
- Windows Defender WinDivert'i `Misleading:Win32/Malgent` diye işaretleyebilir. Bu bir yanlış pozitif: WinDivert, GoodbyeDPI'ın da kullandığı imzalı açık kaynak bir sürücüdür.
- Program sadece giden TLS el sıkışmasını, DNS sorgularını ve QUIC'i görür. Başka trafiğe dokunmaz, hiçbir şeyi kaydetmez ya da dışarı göndermez (DNS sorguları hariç, onlar seçtiğin DoH sunucusuna gider).
- Başka operatörlerde farklı ayar gerekebilir: `-sahte ttl -ttl 5` ya da `-bol 2,sni` dene.
