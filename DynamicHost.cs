using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;

class DynamicHost
{
    // Varsayilan DHCP sunucu ayarlari (DHCPServer.conf ile uyumlu)
    static string serverIP = "127.0.0.2";
    static int serverPort = 67;
    static int clientPort = 68;
    static int receiveTimeoutMs = 5000;

    // Istemciye ozel rastgele 6 baytlik MAC adresi
    static byte[] clientMacBytes = new byte[6];
    static string clientMacString = string.Empty;

    // Aktif IP kirasi (lease) bilgileri
    static string currentIP = null;
    static string subnetMask = null;
    static string routerIP = null;
    static string activeServerIP = null;
    static uint leaseDurationSeconds = 0;
    static DateTime leaseExpiresAt = DateTime.MinValue;

    // UDP soketi ve yerel baglanti noktasi (Port 68)
    static UdpClient udpClient = null;
    static IPEndPoint localEndPoint = null;
    static IPEndPoint serverEndPoint = null;

    // Arka plan ag dinleme thread'i ve is parcacigi guvenli yanit kuyrugu
    static readonly object replyQueueLock = new object();
    static readonly Queue<DhcpReply> replyQueue = new Queue<DhcpReply>();
    static readonly AutoResetEvent replyAvailableEvent = new AutoResetEvent(false);
    static volatile bool isListening = false;

    // Konsol loglamasi icin kilit nesnesi
    static readonly object logLock = new object();

    // Olaylari saat:dakika:saniye.milisaniye zaman damgasiyla ekrana basar
    static void Log(string message)
    {
        lock (logLock)
        {
            string timestamp = DateTime.Now.ToString("HH:mm:ss.fff");
            Console.WriteLine("[" + timestamp + "] " + message);
        }
    }

    static bool IsHexDigit(char c)
    {
        return (c >= '0' && c <= '9') ||
               (c >= 'a' && c <= 'f') ||
               (c >= 'A' && c <= 'F');
    }

    // "06:BF:B5:97:1F:CC" (veya '-' ayiracli) bicimindeki MAC argumanini ayristirir
    static bool TryParseMac(string text)
    {
        if (string.IsNullOrEmpty(text) || text.Length != 17)
        {
            return false;
        }

        char sep = text[2];
        if (sep != ':' && sep != '-')
        {
            return false;
        }

        string[] parts = text.Split(sep);
        if (parts.Length != 6)
        {
            return false;
        }

        byte[] bytes = new byte[6];
        for (int i = 0; i < 6; i++)
        {
            if (parts[i].Length != 2 ||
                !IsHexDigit(parts[i][0]) ||
                !IsHexDigit(parts[i][1]) ||
                !byte.TryParse(parts[i], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out bytes[i]))
            {
                return false;
            }
        }

        clientMacBytes = bytes;
        clientMacString = BitConverter.ToString(bytes).Replace("-", ":");
        return true;
    }

    // Dort oktetli gecerli bir IPv4 adresini ayristirir (kisa/ondalik bicimleri reddeder)
    static bool TryParseIPv4(string text, out IPAddress parsedIP)
    {
        parsedIP = null;
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        string[] parts = text.Split('.');
        if (parts.Length != 4)
        {
            return false;
        }

        for (int i = 0; i < 4; i++)
        {
            byte octet;
            if (!byte.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out octet))
            {
                return false;
            }
        }

        IPAddress addr;
        if (!IPAddress.TryParse(text, out addr) || addr.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        parsedIP = addr;
        return true;
    }

    // Her acilista kriptografik olarak benzersiz 6 baytlik rastgele MAC adresi uretir
    static void GenerateRandomMac()
    {
        using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
        {
            rng.GetBytes(clientMacBytes);
        }

        // IEEE 802 standardi: Ilk baytin 0. biti 0 (Unicast), 1. biti 1 (Locally Administered) yapilir
        clientMacBytes[0] = (byte)((clientMacBytes[0] & 0xFE) | 0x02);
        clientMacString = BitConverter.ToString(clientMacBytes).Replace("-", ":");
    }

    // Her DHCP islemi icin rastgele 4 baytlik Transaction ID (xid) uretir
    static byte[] GenerateTransactionId()
    {
        byte[] xid = new byte[4];
        using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
        {
            rng.GetBytes(xid);
        }
        return xid;
    }

    // 4 baytlik xid degerini loglarda okunabilir hex metne cevirir
    static string FormatXid(byte[] xid)
    {
        return "0x" + BitConverter.ToString(xid).Replace("-", "");
    }

    // DHCPServer cevaplari sabit 68 portuna gonderdigi icin istemciyi 68 portuna baglar.
    // Loopback ortaminda ayni makinede birden fazla DynamicHost acilirsa port 68 cakismasini
    // onlemek icin bos bir loopback IP (127.0.0.1, doluysa 127.0.0.3..99) uzerinden port 68'e baglanir.
    static bool InitializeUdpSocket()
    {
        IPAddress parsedServerIp = IPAddress.Parse(serverIP);
        serverEndPoint = new IPEndPoint(parsedServerIp, serverPort);

        if (IPAddress.IsLoopback(parsedServerIp))
        {
            // Oncelikle 127.0.0.1:68 denenir; mesgulse sunucu IP'si ve 100-150 havuzu haric baska loopback IP denenir
            int[] candidateLastOctets = new int[98];
            candidateLastOctets[0] = 1;
            int idx = 1;
            for (int octet = 3; octet <= 99; octet++)
            {
                candidateLastOctets[idx++] = octet;
            }

            for (int i = 0; i < candidateLastOctets.Length; i++)
            {
                string candidateIp = "127.0.0." + candidateLastOctets[i];
                if (candidateIp == serverIP)
                {
                    continue;
                }

                try
                {
                    IPEndPoint ep = new IPEndPoint(IPAddress.Parse(candidateIp), clientPort);
                    UdpClient client = new UdpClient(ep);
                    ConfigureUdpClient(client);
                    udpClient = client;
                    localEndPoint = ep;
                    return true;
                }
                catch (SocketException)
                {
                    // Bu loopback IP'nin 68 portu mesgul, bir sonrakini dene
                }
            }

            Log("HATA: Loopback uzerinde uygun bir 68 portu bulunamadi.");
            return false;
        }
        else
        {
            // Yerel ag (loopback disi) bir sunucuya baglaniliyorsa 0.0.0.0:68 dinlenir
            try
            {
                IPEndPoint ep = new IPEndPoint(IPAddress.Any, clientPort);
                UdpClient client = new UdpClient(ep);
                ConfigureUdpClient(client);
                udpClient = client;
                localEndPoint = ep;
                return true;
            }
            catch (SocketException ex)
            {
                Log("HATA: UDP 68 portu acilamadi (" + ex.Message + ").");
                return false;
            }
        }
    }

    // Windows'ta sunucu kapaliyken gelen ICMP Port Unreachable kaynakli 10054 hatasini engeller
    static void ConfigureUdpClient(UdpClient client)
    {
        try
        {
            const int SIO_UDP_CONNRESET = -1744830452;
            client.Client.IOControl(
                (IOControlCode)SIO_UDP_CONNRESET,
                new byte[] { 0, 0, 0, 0 },
                null
            );
        }
        catch
        {
            // Windows disi platformlarda yoksayilir
        }
    }

    // Yeni istek oncesi kuyrukta kalmis eski yanit paketlerini temizler
    static void DrainPendingPackets()
    {
        lock (replyQueueLock)
        {
            replyQueue.Clear();
            replyAvailableEvent.Reset();
        }
    }

    // Sunucudan gelen ve parse edilen DHCP yanitini tutan yardimci sinif
    class DhcpReply
    {
        public byte[] Xid;
        public byte MessageType;
        public string OfferedIP;
        public string ServerIdentifier;
        public uint LeaseTimeSeconds;
        public string SubnetMask;
        public string RouterIP;
    }

    // Iki 4 baytlik Transaction ID (xid) degerinin esit olup olmadigini kontrol eder
    static bool XidMatches(byte[] xidA, byte[] xidB)
    {
        if (xidA == null || xidB == null || xidA.Length != 4 || xidB.Length != 4)
        {
            return false;
        }

        for (int i = 0; i < 4; i++)
        {
            if (xidA[i] != xidB[i])
            {
                return false;
            }
        }

        return true;
    }

    // RFC 2131 uyumlu DHCP istemci paketi olusturur (DISCOVER, REQUEST, RELEASE)
    static byte[] BuildDhcpPacket(
        byte messageType,
        byte[] xid,
        string clientIpForCiaddr,
        string requestedIpOption50,
        string serverIdOption54)
    {
        // RFC 2131 / BOOTP minimum paket boyutu 300 bayttir (240 bayt sabit baslik + magic cookie + options)
        byte[] packet = new byte[300];

        // --- SABIT DHCP / BOOTP BASLIGI (0..235 arasi) ---
        packet[0] = 1; // op: 1 = BOOTREQUEST (Istemciden sunucuya giden istek)
        packet[1] = 1; // htype: 1 = Ethernet (10Mb)
        packet[2] = 6; // hlen: 6 = MAC adres uzunlugu (6 bayt)
        packet[3] = 0; // hops: 0 (Istemci tarafindan sifir olarak baslatilir)

        // xid (4..7): 4 bayt Transaction ID - istemci ile sunucu arasindaki oturumu eslestirir
        Array.Copy(xid, 0, packet, 4, 4);

        // secs (8..9) = 0, flags (10..11) = 0x0000 (Unicast yanit)

        // ciaddr (12..15): Client IP Address - Renew ve Release isteklerinde mevcut IP yazilir
        if (!string.IsNullOrEmpty(clientIpForCiaddr))
        {
            byte[] ciaddrBytes = IPAddress.Parse(clientIpForCiaddr).GetAddressBytes();
            Array.Copy(ciaddrBytes, 0, packet, 12, 4);
        }

        // yiaddr (16..19), siaddr (20..23), giaddr (24..27): Istemci isteklerinde 0.0.0.0 kalir

        // chaddr (28..43): 16 baytlik Client Hardware Address alaninin ilk 6 baytina MAC yazilir
        Array.Copy(clientMacBytes, 0, packet, 28, 6);

        // sname (44..107) ve file (108..235): 0 olarak kalir

        // --- DHCP MAGIC COOKIE (236..239) ---
        // Paketin duz BOOTP degil, DHCP secenekleri icerdigini gosteren sabit 4 bayt (0x63825363)
        packet[236] = 99;
        packet[237] = 130;
        packet[238] = 83;
        packet[239] = 99;

        // --- DHCP OPTIONS (240. bayttan itibaren TLV: Type - Length - Value formati) ---
        int p = 240;

        // Option 53: DHCP Message Type (1=DISCOVER, 3=REQUEST, 7=RELEASE)
        packet[p++] = 53;
        packet[p++] = 1;
        packet[p++] = messageType;

        // Option 50: Requested IP Address (DORA asamasindaki REQUEST'te sunucunun teklif ettigi IP)
        if (!string.IsNullOrEmpty(requestedIpOption50))
        {
            byte[] reqIpBytes = IPAddress.Parse(requestedIpOption50).GetAddressBytes();
            packet[p++] = 50;
            packet[p++] = 4;
            Array.Copy(reqIpBytes, 0, packet, p, 4);
            p += 4;
        }

        // Option 54: DHCP Server Identifier (Hangi DHCP sunucusunun secildigini belirtir)
        if (!string.IsNullOrEmpty(serverIdOption54))
        {
            byte[] srvIpBytes = IPAddress.Parse(serverIdOption54).GetAddressBytes();
            packet[p++] = 54;
            packet[p++] = 4;
            Array.Copy(srvIpBytes, 0, packet, p, 4);
            p += 4;
        }

        // Option 255: End Option (Secenekler bolumunun bittigini belirtir)
        packet[p++] = 255;

        // Paket 300 bayttan buyukse genislet, kucukse RFC 2131 minimum 300 baytta birak
        if (p > packet.Length)
        {
            Array.Resize(ref packet, p);
        }

        return packet;
    }

    // Gelen UDP paketini dogrular (op, chaddr, magic cookie) ve xid ile DHCP option'larini cozer
    static DhcpReply ParseDhcpReply(byte[] data)
    {
        // En az 240 bayt olmali (sabit baslik + 4 bayt magic cookie)
        if (data == null || data.Length < 240)
        {
            return null;
        }

        // op (0. bayt) sunucu yaniti oldugu icin 2 (BOOTREPLY) olmalidir
        if (data[0] != 2)
        {
            return null;
        }

        // chaddr (28..33) alanindaki MAC adresi bizim istemcimizin MAC adresiyle eslesmelidir
        for (int i = 0; i < 6; i++)
        {
            if (data[28 + i] != clientMacBytes[i])
            {
                return null;
            }
        }

        // Magic Cookie (236..239) dogrulamasi: 99, 130, 83, 99
        if (data[236] != 99 || data[237] != 130 || data[238] != 83 || data[239] != 99)
        {
            return null;
        }

        DhcpReply reply = new DhcpReply();

        // xid (4..7): Transaction ID
        reply.Xid = new byte[] { data[4], data[5], data[6], data[7] };

        // yiaddr (16..19): Sunucunun teklif veya tahsis ettigi IP adresi
        reply.OfferedIP = new IPAddress(
            new byte[] { data[16], data[17], data[18], data[19] }
        ).ToString();

        // siaddr (20..23): Option 54 yoksa yedek sunucu IP'si
        string siaddr = new IPAddress(
            new byte[] { data[20], data[21], data[22], data[23] }
        ).ToString();

        // Option'lari TLV (Type-Length-Value) yapisinda 240. bayttan itibaren oku
        int index = 240;
        while (index < data.Length)
        {
            byte option = data[index++];

            // Option 255: Seceneklerin sonu (NAK paketindeki takip eden 0'lari yoksayar)
            if (option == 255)
            {
                break;
            }

            // Option 0: Padding (dolgu bayti)
            if (option == 0)
            {
                continue;
            }

            if (index >= data.Length)
            {
                break;
            }

            int length = data[index++];
            if (index + length > data.Length)
            {
                return null;
            }

            if (option == 53 && length == 1)
            {
                // Option 53: DHCP Message Type (2=OFFER, 5=ACK, 6=NAK)
                reply.MessageType = data[index];
            }
            else if (option == 54 && length == 4)
            {
                // Option 54: DHCP Server Identifier
                reply.ServerIdentifier = new IPAddress(
                    new byte[] { data[index], data[index + 1], data[index + 2], data[index + 3] }
                ).ToString();
            }
            else if (option == 51 && length == 4)
            {
                // Option 51: Lease Time (Network Byte Order / Big-Endian 32-bit tam sayi)
                reply.LeaseTimeSeconds =
                    ((uint)data[index] << 24) |
                    ((uint)data[index + 1] << 16) |
                    ((uint)data[index + 2] << 8) |
                    (uint)data[index + 3];
            }
            else if (option == 1 && length == 4)
            {
                // Option 1: Subnet Mask
                reply.SubnetMask = new IPAddress(
                    new byte[] { data[index], data[index + 1], data[index + 2], data[index + 3] }
                ).ToString();
            }
            else if (option == 3 && length == 4)
            {
                // Option 3: Router (Varsayilan Ag Gecidi)
                reply.RouterIP = new IPAddress(
                    new byte[] { data[index], data[index + 1], data[index + 2], data[index + 3] }
                ).ToString();
            }

            index += length;
        }

        if (string.IsNullOrEmpty(reply.ServerIdentifier) && siaddr != "0.0.0.0")
        {
            reply.ServerIdentifier = siaddr;
        }

        return reply;
    }

    // Arka plan thread'inde UDP 68 portunu dinler, gelen paketleri parse edip guvenli kuyruga atar
    static void ListenUdp()
    {
        while (isListening)
        {
            try
            {
                IPEndPoint remoteEP = new IPEndPoint(IPAddress.Any, 0);
                byte[] received = udpClient.Receive(ref remoteEP);

                DhcpReply reply = ParseDhcpReply(received);
                if (reply == null)
                {
                    // Gecersiz veya baska bir istemciye ait paket geldiyse yoksay
                    continue;
                }

                lock (replyQueueLock)
                {
                    if (!isListening)
                    {
                        break;
                    }

                    if (replyQueue.Count >= 100)
                    {
                        replyQueue.Dequeue();
                    }

                    replyQueue.Enqueue(reply);
                    replyAvailableEvent.Set();
                }
            }
            catch (SocketException ex)
            {
                if (!isListening)
                {
                    break;
                }

                if (ex.SocketErrorCode == SocketError.Interrupted ||
                    ex.SocketErrorCode == SocketError.OperationAborted)
                {
                    break;
                }

                Log("UDP dinleme hatasi: " + ex.Message);
                Thread.Sleep(50);
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                if (!isListening)
                {
                    break;
                }

                Log("UDP dinleme beklenmeyen hatasi: " + ex.Message);
                Thread.Sleep(50);
            }
        }
    }

    // Kuyruktaki paketleri tarar; beklenen xid ve mesaj turlerinden biriyle eslesen ilk yaniti dondurur
    static DhcpReply TryDequeueMatchingReply(byte[] expectedXid, byte expectedType1, byte expectedType2)
    {
        while (true)
        {
            DhcpReply reply = null;
            lock (replyQueueLock)
            {
                if (replyQueue.Count > 0)
                {
                    reply = replyQueue.Dequeue();
                }
            }

            if (reply == null)
            {
                return null;
            }

            if (XidMatches(reply.Xid, expectedXid) &&
                (reply.MessageType == expectedType1 ||
                 (expectedType2 != 0 && reply.MessageType == expectedType2)))
            {
                return reply;
            }

            // Baska bir isleme/mesaj turune ait paket geldiyse yoksayip kuyruktaki sonraki pakete bak
        }
    }

    // Belirtilen xid ve beklenen mesaj turlerinden biri gelene kadar olay uzerinden zaman asimiyla bekler
    static DhcpReply WaitForReply(byte[] expectedXid, byte expectedType1, byte expectedType2)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(receiveTimeoutMs);

        while (true)
        {
            DhcpReply matched = TryDequeueMatchingReply(expectedXid, expectedType1, expectedType2);
            if (matched != null)
            {
                return matched;
            }

            int remainingMs = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
            if (remainingMs <= 0)
            {
                break;
            }

            if (!replyAvailableEvent.WaitOne(remainingMs))
            {
                // Zaman asimi sinirinda kuyruga yeni dusen paket varsa son kez kontrol edilir
                return TryDequeueMatchingReply(expectedXid, expectedType1, expectedType2);
            }
        }

        return null;
    }

    // Yerel kira bilgilerini sifirlar
    static void ClearLease()
    {
        currentIP = null;
        subnetMask = null;
        routerIP = null;
        activeServerIP = null;
        leaseDurationSeconds = 0;
        leaseExpiresAt = DateTime.MinValue;
    }

    // Yerel kiranin suresi dolduysa otomatik temizler
    static void CheckLeaseExpiration()
    {
        if (currentIP != null && DateTime.UtcNow >= leaseExpiresAt)
        {
            Log("IP kirasinin suresi doldu: " + currentIP);
            ClearLease();
        }
    }

    // DORA akisi: DISCOVER -> OFFER -> REQUEST -> ACK / NAK
    static void RunDhcpDora()
    {
        DrainPendingPackets();

        // Tum DORA dongusu boyunca ayni Transaction ID (xid) kullanilir
        byte[] xid = GenerateTransactionId();

        // 1. ADIM: DHCPDISCOVER gonder
        byte[] discoverPacket = BuildDhcpPacket(1, xid, null, null, null);
        try
        {
            udpClient.Send(discoverPacket, discoverPacket.Length, serverEndPoint);
            Log("DHCPDISCOVER gonderildi -> " + serverEndPoint + " (XID: " + FormatXid(xid) + ", MAC: " + clientMacString + ")");
        }
        catch (Exception ex)
        {
            Log("DHCPDISCOVER gonderilemedi: " + ex.Message);
            return;
        }

        // 2. ADIM: DHCPOFFER bekle
        DhcpReply offer = WaitForReply(xid, 2, 0);
        if (offer == null)
        {
            Log("Zaman asimi: Sunucudan DHCPOFFER alinamadi.");
            return;
        }

        string offerServer = string.IsNullOrEmpty(offer.ServerIdentifier) ? serverIP : offer.ServerIdentifier;
        Log("DHCPOFFER alindi <- Sunucu: " + offerServer +
            ", Teklif edilen IP: " + offer.OfferedIP +
            ", Kira suresi: " + offer.LeaseTimeSeconds + " sn");

        // 3. ADIM: Teklif edilen IP icin DHCPREQUEST gonder (Option 50 = OfferedIP, Option 54 = ServerID)
        byte[] requestPacket = BuildDhcpPacket(3, xid, null, offer.OfferedIP, offerServer);
        try
        {
            udpClient.Send(requestPacket, requestPacket.Length, serverEndPoint);
            Log("DHCPREQUEST gonderildi -> " + serverEndPoint +
                " (Talep edilen IP: " + offer.OfferedIP + ", Sunucu ID: " + offerServer + ")");
        }
        catch (Exception ex)
        {
            Log("DHCPREQUEST gonderilemedi: " + ex.Message);
            return;
        }

        // 4. ADIM: DHCPACK (5) veya DHCPNAK (6) bekle
        DhcpReply finalReply = WaitForReply(xid, 5, 6);
        if (finalReply == null)
        {
            Log("Zaman asimi: Sunucudan DHCPACK/DHCPNAK alinamadi.");
            return;
        }

        if (finalReply.MessageType == 5)
        {
            currentIP = finalReply.OfferedIP;
            leaseDurationSeconds = finalReply.LeaseTimeSeconds;
            leaseExpiresAt = DateTime.UtcNow.AddSeconds(leaseDurationSeconds);
            subnetMask = finalReply.SubnetMask;
            routerIP = finalReply.RouterIP;
            activeServerIP = string.IsNullOrEmpty(finalReply.ServerIdentifier) ? offerServer : finalReply.ServerIdentifier;

            Log("DHCPACK alindi <- IP atandi: " + currentIP +
                " | Maske: " + (subnetMask ?? "-") +
                " | Router: " + (routerIP ?? "-") +
                " | Kira: " + leaseDurationSeconds + " sn");
        }
        else if (finalReply.MessageType == 6)
        {
            ClearLease();
            Log("DHCPNAK alindi <- Sunucu IP talebini reddetti.");
        }
    }

    // Mevcut IP icin kira yenileme akisi: REQUEST (ciaddr dolu) -> ACK / NAK
    static void RunDhcpRenew()
    {
        CheckLeaseExpiration();

        if (currentIP == null)
        {
            Log("Yenilenecek aktif bir IP yok. Once 'dhcp' komutu ile IP alin.");
            return;
        }

        DrainPendingPackets();

        // Yenileme islemi icin yeni bir Transaction ID uretilir
        byte[] xid = GenerateTransactionId();

        // RFC 2131 RENEWING durumu: Mevcut IP ciaddr (12..15) alanina yazilir, Option 50 ve 54 gonderilmez.
        // DHCPServer.cs Option 50 olmadiginda IP'yi ciaddr alanindan okuyarak kirayi uzatir.
        byte[] renewPacket = BuildDhcpPacket(3, xid, currentIP, null, null);
        try
        {
            udpClient.Send(renewPacket, renewPacket.Length, serverEndPoint);
            Log("DHCPREQUEST (Renew) gonderildi -> " + serverEndPoint +
                " (ciaddr: " + currentIP + ", XID: " + FormatXid(xid) + ")");
        }
        catch (Exception ex)
        {
            Log("DHCPREQUEST (Renew) gonderilemedi: " + ex.Message);
            return;
        }

        // DHCPACK (5) veya DHCPNAK (6) bekle
        DhcpReply reply = WaitForReply(xid, 5, 6);
        if (reply == null)
        {
            Log("Zaman asimi: Yenileme icin DHCPACK/DHCPNAK alinamadi.");
            return;
        }

        if (reply.MessageType == 5)
        {
            currentIP = reply.OfferedIP;
            leaseDurationSeconds = reply.LeaseTimeSeconds;
            leaseExpiresAt = DateTime.UtcNow.AddSeconds(leaseDurationSeconds);
            subnetMask = reply.SubnetMask;
            routerIP = reply.RouterIP;
            if (!string.IsNullOrEmpty(reply.ServerIdentifier))
            {
                activeServerIP = reply.ServerIdentifier;
            }

            Log("DHCPACK alindi <- Kira yenilendi: " + currentIP +
                " | Yeni kira suresi: " + leaseDurationSeconds + " sn");
        }
        else if (reply.MessageType == 6)
        {
            Log("DHCPNAK alindi <- Sunucu kira yenilemeyi reddetti. Yerel IP sifirlaniyor.");
            ClearLease();
        }
    }

    // Mevcut IP kirasini sunucuya iade eder (DHCPRELEASE) ve yerel IP'yi sifirlar
    static void RunDhcpRelease()
    {
        CheckLeaseExpiration();

        if (currentIP == null)
        {
            Log("Serbest birakilacak aktif bir IP yok.");
            return;
        }

        byte[] xid = GenerateTransactionId();
        string targetServerId = string.IsNullOrEmpty(activeServerIP) ? serverIP : activeServerIP;

        // RFC 2131 DHCPRELEASE: Option 53 = 7, ciaddr = mevcut IP, Option 54 = sunucu IP
        byte[] releasePacket = BuildDhcpPacket(7, xid, currentIP, null, targetServerId);
        try
        {
            udpClient.Send(releasePacket, releasePacket.Length, serverEndPoint);
            Log("DHCPRELEASE gonderildi -> " + serverEndPoint +
                " (Serbest birakilan IP: " + currentIP + ", MAC: " + clientMacString + ")");
        }
        catch (Exception ex)
        {
            Log("DHCPRELEASE gonderilemedi: " + ex.Message);
        }

        // RFC 2131 geregi DHCPRELEASE icin sunucudan yanit beklenmez; yerel IP hemen sifirlanir
        ClearLease();
        Log("Yerel IP bilgisi sifirlandi.");
    }

    // Aktif IP ve kalan kira suresini gosterir
    static void ShowIp()
    {
        CheckLeaseExpiration();

        if (currentIP == null)
        {
            Console.WriteLine("0.0.0.0");
            return;
        }

        TimeSpan remaining = leaseExpiresAt - DateTime.UtcNow;
        int remainingSeconds = Math.Max(0, (int)remaining.TotalSeconds);

        Console.WriteLine("IP Adresi    : " + currentIP);
        Console.WriteLine("Kalan Kira   : " + remainingSeconds + " saniye");
        if (!string.IsNullOrEmpty(subnetMask))
        {
            Console.WriteLine("Alt Ag Maske : " + subnetMask);
        }
        if (!string.IsNullOrEmpty(routerIP))
        {
            Console.WriteLine("Router       : " + routerIP);
        }
        if (!string.IsNullOrEmpty(activeServerIP))
        {
            Console.WriteLine("DHCP Sunucu  : " + activeServerIP);
        }
    }

    // Komut girisindeki birden fazla bosluk ve sekmeyi tek bosluga indirger, kucuk harfe cevirir
    static string NormalizeCommand(string input)
    {
        string[] tokens = input.Split(
            new char[] { ' ', '\t' },
            StringSplitOptions.RemoveEmptyEntries
        );
        return string.Join(" ", tokens).ToLowerInvariant();
    }

    static void Main(string[] args)
    {
        // Argumanlar opsiyoneldir, sirasi onemsizdir:
        //   MAC adresi (06:BF:B5:97:1F:CC) -> istemcinin MAC'i
        //   IPv4 adresi (127.0.0.2)        -> DHCP sunucu IP'si
        bool macGiven = false;
        bool ipGiven = false;
        for (int i = 0; i < args.Length; i++)
        {
            IPAddress parsedIP;
            if (TryParseMac(args[i]))
            {
                if (macGiven)
                {
                    Console.WriteLine("HATA: Birden fazla MAC adresi argumani verildi: " + args[i]);
                    return;
                }
                macGiven = true;
            }
            else if (TryParseIPv4(args[i], out parsedIP))
            {
                if (ipGiven)
                {
                    Console.WriteLine("HATA: Birden fazla IPv4 adresi argumani verildi: " + args[i]);
                    return;
                }
                serverIP = parsedIP.ToString();
                ipGiven = true;
            }
            else
            {
                Console.WriteLine("HATA: Gecersiz arguman (MAC veya IPv4 bekleniyor): " + args[i]);
                return;
            }
        }

        if (!macGiven)
        {
            GenerateRandomMac();   // MAC verilmediyse rastgele uret
        }

        if (!InitializeUdpSocket())
        {
            return;
        }

        // Ag dinleme islemini ayri arka plan thread'inde baslat
        isListening = true;
        Thread listenerThread = new Thread(ListenUdp);
        listenerThread.IsBackground = true;
        listenerThread.Start();

        Log("DynamicHost (DHCP Client) baslatildi.");
        Log("MAC Adresi       : " + clientMacString);
        Log("Yerel UDP Soketi : " + localEndPoint);
        Log("Hedef DHCP Sunucu: " + serverEndPoint);
        Console.WriteLine("Komutlar: show ip | echo <mesaj> | dhcp | dhcp renew | dhcp release | exit | quit");

        // Ana thread uzerinde konsol komut dongusu
        try
        {
            while (true)
            {
                Console.Write("> ");
                string input = Console.ReadLine();

                if (input == null)
                {
                    break;
                }

                string trimmed = input.Trim();
                if (trimmed.Length == 0)
                {
                    continue;
                }

                string normalized = NormalizeCommand(trimmed);

                if (normalized == "show ip")
                {
                    ShowIp();
                }
                else if (normalized == "echo")
                {
                    Console.WriteLine();
                }
                else if (normalized.StartsWith("echo "))
                {
                    Console.WriteLine(trimmed.Substring(4).TrimStart());
                }
                else if (normalized == "dhcp")
                {
                    RunDhcpDora();
                }
                else if (normalized == "dhcp renew")
                {
                    RunDhcpRenew();
                }
                else if (normalized == "dhcp release")
                {
                    RunDhcpRelease();
                }
                else if (normalized == "exit" || normalized == "quit")
                {
                    Log("DynamicHost kapatiliyor.");
                    break;
                }
                else
                {
                    Console.WriteLine("Bilinmeyen komut: " + trimmed);
                }
            }
        }
        finally
        {
            isListening = false;
            if (udpClient != null)
            {
                udpClient.Close();
            }
            if (listenerThread != null && listenerThread.IsAlive)
            {
                listenerThread.Join(500);
            }
            if (listenerThread == null || !listenerThread.IsAlive)
            {
                replyAvailableEvent.Close();
            }
        }
    }
}