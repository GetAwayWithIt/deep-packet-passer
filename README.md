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

Komut satırı sürümü (yönetici terminalinde):

```
dpp.exe [-bol 1,sni] [-sahte chksum|ttl|seq] [-ttl 5] [-ters] [-quic-engelle=false] [-doh URL | -doh ""] [-v] [-sure 60s]
```

## Derleme
Go 1.27+ gerekli.

1. [WinDivert 2.2.2-A](https://github.com/basil00/WinDivert/releases) dosyasını indirip `third_party\` içine aç.
2. `powershell -File build.ps1` komutunu çalıştır. `bin\dpp.exe` (komut satırı) ve `bin\DeepPacketPasser.exe` (pencere) oluşur.
3. Testler için: `go test ./...` (yönetici gerekmez).

## Notlar
- Windows Defender WinDivert'i `Misleading:Win32/Malgent` diye işaretleyebilir. Bu bir yanlış pozitif: WinDivert, GoodbyeDPI'ın da kullandığı imzalı açık kaynak bir sürücüdür.
- Program sadece giden TLS el sıkışmasını, DNS sorgularını ve QUIC'i görür. Başka trafiğe dokunmaz, hiçbir şeyi kaydetmez ya da dışarı göndermez (DNS sorguları hariç, onlar seçtiğin DoH sunucusuna gider).
- Başka operatörlerde farklı ayar gerekebilir: `-sahte ttl -ttl 5` ya da `-bol 2,sni` dene.
