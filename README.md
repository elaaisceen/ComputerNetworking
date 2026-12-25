# ComputerNetworking
BSM317 Bilgisayar Ağları dönem projesi: TELNET, DHCP, DNS, HTTP ve UDP Log hizmetlerinin C# ile uygulanması Bartın Üniversitesi BSM317 Bilgisayar Ağları projesi | C# ile TELNET, DHCP, DNS, HTTP ve Log sunucuları

DNS testleri C# 5 ile `DNSServer/Tests/TestDNSServer.cs` dosyasındadır. Windows PowerShell veya Komut İstemi'nde proje kökünden çalıştırın:

```powershell
.\DNSServer\run_tests.bat
```

Betik, Windows .NET Framework 4.x ile gelen C# derleyicisini kullanır; Python veya ek test paketi gerektirmez. DNS sunucusunu ve testleri `/langversion:5` ile derler. A/NS/PTR kayıtlarını, DNS paketlerini ve hata yanıtlarını, yapılandırma doğrulamasını ve yeniden yüklemeyi, konsol komutlarını, eşzamanlı istemcileri ve kapanışı denetler. Windows `nslookup` aracıyla da sorgu gönderir. Başarısız testte çıkış kodu `1`, bütün testler geçtiğinde `0` döner.

Testler ayrı çalışma klasörlerinde çalışır; asıl `DNSServer.conf` dosyasını değiştirmez. Sonuçlar ve sunucu çıktıları `DNSServer/Tests/bin/runs/` altında tutulur. `127.0.0.3:53` kullanımda ise boş bir UDP portu seçilir ve `nslookup` kontrolleri atlanır; bu durum `UNVERIFIED` olarak yazdırılır. Testler yalnızca başlattıkları sunucu süreçlerini kapatır.
