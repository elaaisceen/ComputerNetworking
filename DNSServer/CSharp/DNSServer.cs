using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Collections.Generic;
using System.Globalization;

public class DNSServer
{
    #region Constants and Settings
    private const ushort TypeA = 1, TypeNS = 2, TypePTR = 12;
    private const int HeaderLength = 12, MaxResponseLength = 512;
    private static readonly object ConsoleLock = new object();
    private static readonly object StopLock = new object();
    private static readonly StringBuilder Input = new StringBuilder();
    private static readonly string ConfigPath = Path.Combine(
        AppDomain.CurrentDomain.BaseDirectory, "DNSServer.conf");
    private static volatile Settings config;
    private static volatile bool running, debug;
    private static bool promptVisible;
    private static Socket serverSocket;
    private static Thread listener;
    private static IPEndPoint activeEndpoint;
    private static DateTime startedAt;
    private static long totalQueries, successfulAnswers, nxdomains, nodata, invalidQueries;
    #endregion

    #region DNS Record Models
    private class Record
    {
        public ushort Type;
        public string Name, Value;
    }

    private class Settings
    {
        public IPAddress IP = IPAddress.Parse("127.0.0.3");
        public int Port = 53;
        public uint TTL = 300;
        public readonly List<Record> Records = new List<Record>();
    }

    private class Query
    {
        public ushort ID, Flags, Type, Class;
        public string Name;
    }
    #endregion

    #region Configuration
    private static IPAddress ParseIPv4(string value, bool loopbackOnly)
    {
        IPAddress address;
        // TryParse kısa/ondalık IP biçimlerini de kabul edebilir; dört oktet istiyoruz.
        string[] parts = value.Split('.');
        if (!IPAddress.TryParse(value, out address) ||
            address.AddressFamily != AddressFamily.InterNetwork || parts.Length != 4)
            throw new FormatException("Geçersiz IPv4 adresi: " + value);
        foreach (string part in parts)
        {
            byte octet;
            if (!byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out octet))
                throw new FormatException("Geçersiz IPv4 adresi: " + value);
        }
        if (loopbackOnly && address.GetAddressBytes()[0] != 127)
            throw new FormatException("Sunucu IP adresi 127.0.0.0/8 loopback ağında olmalıdır.");
        return address;
    }

    private static Settings LoadConfig()
    {
        Settings result = new Settings();
        // Dosya, çalışma dizininden değil EXE'nin bulunduğu klasörden okunur.
        string[] lines = File.ReadAllLines(ConfigPath, Encoding.UTF8);
        HashSet<string> settings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        HashSet<string> records = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
            try
            {
                int equals = line.IndexOf('=');
                if (equals <= 0) throw new FormatException("anahtar=değer biçimi bekleniyor.");
                string key = line.Substring(0, equals).Trim().ToLowerInvariant();
                string value = line.Substring(equals + 1).Trim();
                if (key == "ip" || key == "port" || key == "ttl")
                {
                    if (!settings.Add(key)) throw new FormatException("Tekrarlanan ayar: " + key);
                    if (key == "ip") result.IP = ParseIPv4(value, true);
                    else if (key == "port")
                    {
                        int port;
                        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out port) ||
                            port < 1 || port > 65535)
                            throw new FormatException("Port 1..65535 aralığında olmalıdır.");
                        result.Port = port;
                    }
                    else
                    {
                        uint ttl;
                        if (!uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out ttl) ||
                            ttl > 2147483647)
                            throw new FormatException("TTL 0..2147483647 aralığında olmalıdır.");
                        result.TTL = ttl;
                    }
                    continue;
                }
                ushort type;
                if (key == "a") type = TypeA;
                else if (key == "ns") type = TypeNS;
                else if (key == "ptr") type = TypePTR;
                else throw new FormatException("Bilinmeyen ayar: " + key);
                string[] fields = value.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length != 2) throw new FormatException("Kayıt için ad ve değer bekleniyor.");
                string name = NormalizeDomain(fields[0]);
                string data = type == TypeA ? ParseIPv4(fields[1], false).ToString() : NormalizeDomain(fields[1]);
                string identity = type.ToString(CultureInfo.InvariantCulture) + " " + name + " " + data;
                if (records.Add(identity))
                    result.Records.Add(new Record { Type = type, Name = name, Value = data });
            }
            catch (FormatException error)
            {
                throw new FormatException(string.Format(CultureInfo.InvariantCulture,
                    "DNSServer.conf satır {0}: {1}", i + 1, error.Message));
            }
        }
        return result;
    }

    private static void WarnServerRecord(Settings settings)
    {
        List<Record> addresses = FindRecords(settings, "ns1.ex", TypeA);
        bool matches = false;
        foreach (Record record in addresses)
            if (record.Value == activeEndpoint.Address.ToString()) matches = true;
        if (!matches)
            WriteMessage("Uyarı: ns1.ex A kaydı aktif IP ile eşleşmiyor; kayıtlar değiştirilmedi.");
    }
    #endregion

    #region Main
    public static void Main(string[] args)
    {
        try
        {
            Console.OutputEncoding = new UTF8Encoding(false);
            Console.InputEncoding = new UTF8Encoding(false);
            if (args.Length > 1) throw new FormatException("Kullanım: DNSServer.exe [127.x.x.x]");
            config = LoadConfig();
            // Komut satırındaki IP yalnızca bind adresini değiştirir; kayıtları değiştirmez.
            IPAddress ip = args.Length == 1 ? ParseIPv4(args[0], true) : config.IP;
            Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e)
            {
                e.Cancel = true;
                StopServer();
                // Yönlendirilmiş girişte ReadLine beklemesini de sonlandırır; socket/thread kapanmıştır.
                if (Console.IsInputRedirected) Environment.Exit(0);
            };
            StartServer(ip, config.Port);
            WarnServerRecord(config);
            while (running)
            {
                string command = ReadCommand();
                if (command == null) break;
                ProcessCommand(command);
            }
        }
        catch (SocketException error)
        {
            WriteMessage("Socket hatası: " + error.Message +
                " IP/port kullanımda veya erişime kapalı olabilir; diğer uygulamaları kapatmayın.");
            Environment.ExitCode = 1;
        }
        catch (Exception error)
        {
            WriteMessage("Hata: " + error.Message);
            Environment.ExitCode = 1;
        }
        finally { StopServer(); }
    }
    #endregion

    #region Console Commands
    private static string ReadCommand()
    {
        lock (ConsoleLock)
        {
            promptVisible = true;
            Console.Write(">");
        }
        if (Console.IsInputRedirected)
        {
            // Ana thread'deki ReadLine, ayrı listener thread'inin UDP alımını engellemez.
            string line = Console.ReadLine();
            lock (ConsoleLock) { promptVisible = false; Console.WriteLine(); }
            return line;
        }
        // Etkileşimli girişte tamponu biz tutarız; DNS logundan sonra yazılan komut geri çizilir.
        // shortcut: satır sonundan yazma/silme desteklenir; gelişmiş düzenleme gerekirse genişletin.
        while (running)
        {
            if (!Console.KeyAvailable) { Thread.Sleep(20); continue; }
            ConsoleKeyInfo key = Console.ReadKey(true);
            lock (ConsoleLock)
            {
                if (key.Key == ConsoleKey.Enter)
                {
                    string line = Input.ToString();
                    Input.Length = 0;
                    promptVisible = false;
                    Console.WriteLine();
                    return line;
                }
                if (key.Key == ConsoleKey.Backspace && Input.Length > 0)
                {
                    Input.Length--;
                    Console.Write("\b \b");
                }
                else if (!char.IsControl(key.KeyChar))
                {
                    Input.Append(key.KeyChar);
                    Console.Write(key.KeyChar);
                }
            }
        }
        return null;
    }

    private static void ProcessCommand(string line)
    {
        string command = line.Trim();
        if (command.Length == 0) return;
        if (command.Equals("exit", StringComparison.OrdinalIgnoreCase) ||
            command.Equals("quit", StringComparison.OrdinalIgnoreCase)) { StopServer(); return; }
        if (command.Equals("show ip", StringComparison.OrdinalIgnoreCase))
            WriteMessage(activeEndpoint.Address.ToString());
        else if (command.Equals("echo", StringComparison.OrdinalIgnoreCase)) WriteMessage("");
        else if (command.StartsWith("echo ", StringComparison.OrdinalIgnoreCase))
            WriteMessage(command.Substring(5));
        else if (command.Equals("debug on", StringComparison.OrdinalIgnoreCase) ||
                 command.Equals("debug off", StringComparison.OrdinalIgnoreCase))
        {
            debug = command.EndsWith("on", StringComparison.OrdinalIgnoreCase);
            WriteMessage(debug ? "Debug açık." : "Debug kapalı.");
        }
        else if (command.Equals("show records", StringComparison.OrdinalIgnoreCase))
        {
            StringBuilder text = new StringBuilder("TYPE    NAME                            VALUE");
            Settings snapshot = config;
            foreach (Record record in snapshot.Records)
                text.AppendFormat(CultureInfo.InvariantCulture, "\n{0,-7} {1,-31} {2}",
                    TypeName(record.Type), record.Name, record.Value);
            WriteMessage(text.ToString());
        }
        else if (command.Equals("show stats", StringComparison.OrdinalIgnoreCase))
            WriteMessage(string.Format(CultureInfo.InvariantCulture,
                "Total Queries: {0}\nSuccessful Answers: {1}\nNXDOMAIN: {2}\nNODATA: {3}\nInvalid Queries: {4}\nServer Uptime: {5}",
                Interlocked.Read(ref totalQueries), Interlocked.Read(ref successfulAnswers),
                Interlocked.Read(ref nxdomains), Interlocked.Read(ref nodata),
                Interlocked.Read(ref invalidQueries), DateTime.UtcNow - startedAt));
        else if (command.Equals("reload", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                Settings updated = LoadConfig();
                // Başarılı okumanın sonunda tek referans değişir; hatada çalışan kayıtlar korunur.
                config = updated;
                WriteMessage("Konfigürasyon yeniden yüklendi.");
                if (!updated.IP.Equals(activeEndpoint.Address) || updated.Port != activeEndpoint.Port)
                    WriteMessage("IP/port değişikliği yeniden başlatma gerektirir; varsa komut satırı IP'si önceliklidir.");
                WarnServerRecord(updated);
            }
            catch (Exception error) { WriteMessage("Reload başarısız; mevcut kayıtlar korundu: " + error.Message); }
        }
        else if (command.Equals("help", StringComparison.OrdinalIgnoreCase))
            WriteMessage("show ip | echo <message> | exit | quit | show records | show stats | reload | debug on | debug off | help");
        else WriteMessage("Bilinmeyen komut. Desteklenen komutlar için help yazın.");
    }
    #endregion

    #region UDP Server
    private static void StartServer(IPAddress ip, int port)
    {
        // IPv4 + datagram + UDP; harici DNS çözümleyicisi veya kütüphanesi kullanılmaz.
        serverSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        serverSocket.ExclusiveAddressUse = true;
        // Bind gerçek dinleme IP/portunu belirler; show ip bu endpoint'i kullanır.
        serverSocket.Bind(new IPEndPoint(ip, port));
        activeEndpoint = (IPEndPoint)serverSocket.LocalEndPoint;
        startedAt = DateTime.UtcNow;
        running = true;
        WriteMessage("DNS listening on " + activeEndpoint);
        // Her paket için thread açılmaz; tek listener sırayla cevap verir.
        listener = new Thread(ListenForQueries);
        listener.IsBackground = true;
        listener.Start();
    }

    private static void StopServer()
    {
        lock (StopLock)
        {
            running = false;
            // Socket'i kapatmak ReceiveFrom beklemesini keser; Thread.Abort kullanılmaz.
            if (serverSocket != null) { serverSocket.Close(); serverSocket = null; }
            if (listener != null && listener != Thread.CurrentThread)
            {
                listener.Join();
                listener = null;
            }
        }
    }

    private static void ListenForQueries()
    {
        Socket socket = serverSocket;
        byte[] buffer = new byte[65535];
        while (running)
        {
            try
            {
                EndPoint client = new IPEndPoint(IPAddress.Any, 0);
                // ReceiveFrom uzak IP ve portu aynı datagrama ait endpoint içinde verir.
                int length = socket.ReceiveFrom(buffer, ref client);
                byte[] packet = new byte[length];
                Buffer.BlockCopy(buffer, 0, packet, 0, length);
                // Cevap paketlerine cevap verilmez (QR=1); ID içermeyen paket sessizce atılır.
                if (length < 2 || (length >= 4 && (ReadUInt16(packet, 2) & 0x8000) != 0)) continue;
                Interlocked.Increment(ref totalQueries);
                Query query = null;
                Settings snapshot = config;
                byte[] response;
                try { query = ParseQuery(packet); response = BuildResponse(query, snapshot, 0); }
                catch (FormatException)
                {
                    // Eksik header'da dahi mevcut ID ve RD/opcode korunabilir; FORMERR=1.
                    Query invalid = new Query { ID = ReadUInt16(packet, 0),
                        Flags = length >= 4 ? ReadUInt16(packet, 2) : (ushort)0 };
                    response = BuildResponse(invalid, snapshot, 1);
                }
                // SendTo, Transaction ID ile birlikte bu sorgunun gerçek istemcisine cevap verir.
                socket.SendTo(response, client);
                int rcode = ReadUInt16(response, 2) & 15;
                int answers = ReadUInt16(response, 6);
                if (rcode == 3) Interlocked.Increment(ref nxdomains);
                else if (rcode != 0) Interlocked.Increment(ref invalidQueries);
                else if (answers > 0) Interlocked.Increment(ref successfulAnswers);
                else if ((ReadUInt16(response, 2) & 0x0200) == 0) Interlocked.Increment(ref nodata);
                string result = rcode == 0 ? (answers == 0 ? "NODATA" : DescribeAnswers(response)) : RcodeName(rcode);
                if ((ReadUInt16(response, 2) & 0x0200) != 0) result = "TRUNCATED";
                string log = "DNS query from " + client + ": " +
                    (query == null ? "INVALID" : TypeName(query.Type) + " " + query.Name) +
                    " -> " + result + " (" + answers.ToString(CultureInfo.InvariantCulture) + " ans)";
                if (debug) log += "\n" + DebugPacket("DNS QUERY", packet) + "\n" + DebugPacket("DNS RESPONSE", response);
                WriteMessage(log);
            }
            catch (ObjectDisposedException) { if (running) WriteMessage("Socket beklenmedik şekilde kapatıldı."); break; }
            catch (SocketException error)
            {
                if (!running) break;
                WriteMessage("UDP hatası: " + error.Message);
            }
        }
    }
    #endregion

    #region DNS Packet Parsing
    private static ushort ReadUInt16(byte[] packet, int offset)
    {
        if (offset < 0 || offset > packet.Length - 2) throw new FormatException("Eksik DNS alanı.");
        // Network byte order: yüksek byte 8 bit sola kaydırılır ve düşük byte ile birleştirilir.
        return (ushort)((packet[offset] << 8) | packet[offset + 1]);
    }

    private static uint ReadUInt32(byte[] packet, int offset)
    {
        return ((uint)ReadUInt16(packet, offset) << 16) | ReadUInt16(packet, offset + 2);
    }

    private static Query ParseQuery(byte[] packet)
    {
        if (packet.Length < HeaderLength) throw new FormatException("DNS header 12 byte olmalıdır.");
        ushort flags = ReadUInt16(packet, 2);
        // QDCOUNT=1 desteklenir; kesik sorgu, ayrılmış Z biti veya cevap biçimi kabul edilmez.
        // AD/CD bitleri modern istemcilerden gelebilir; DNSSEC sunulmadığı için cevapta sıfırlanır.
        if (ReadUInt16(packet, 4) != 1 || (flags & 0x8240) != 0 || (flags & 15) != 0)
            throw new FormatException("Geçersiz DNS sorgu header'ı.");
        int offset = HeaderLength;
        string name = ReadDomainName(packet, ref offset); // QNAME: uzunluk önekli etiketler.
        ushort type = ReadUInt16(packet, offset);          // QTYPE: kayıt türü, opcode değildir.
        ushort qclass = ReadUInt16(packet, offset + 2);    // QCLASS: Internet sınıfı IN=1.
        offset += 4;
        // Ek bölümler (ör. EDNS OPT) cevapta kopyalanmaz; sınırları yine de doğrulanır.
        int count = ReadUInt16(packet, 6) + ReadUInt16(packet, 8) + ReadUInt16(packet, 10);
        for (int i = 0; i < count; i++)
        {
            ReadDomainName(packet, ref offset);
            int dataLength = ReadUInt16(packet, offset + 8);
            offset += 10;
            if (offset > packet.Length - dataLength) throw new FormatException("Eksik RDATA.");
            offset += dataLength;
        }
        if (offset != packet.Length) throw new FormatException("DNS paketinde fazla/eksik veri.");
        return new Query { ID = ReadUInt16(packet, 0), Flags = flags, Name = name, Type = type, Class = qclass };
    }

    private static List<Record> FindRecords(Settings settings, string name, ushort type)
    {
        List<Record> found = new List<Record>();
        foreach (Record record in settings.Records)
            if (record.Type == type && record.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) found.Add(record);
        return found;
    }

    private static bool NameExists(Settings settings, string name)
    {
        foreach (Record record in settings.Records)
            if (record.Name == name || record.Name.EndsWith("." + name, StringComparison.OrdinalIgnoreCase)) return true;
        return name == "." && settings.Records.Count > 0;
    }

    private static bool IsAuthoritative(Settings settings, string name)
    {
        foreach (Record record in settings.Records)
            if (record.Name == name || (record.Type == TypeNS && (record.Name == "." ||
                name.EndsWith("." + record.Name, StringComparison.OrdinalIgnoreCase)))) return true;
        return false;
    }
    #endregion

    #region DNS Response Building
    private static byte[] BuildResponse(Query query, Settings settings, int error)
    {
        List<Record> answers = new List<Record>();
        List<Record> additional = new List<Record>();
        bool authoritative = false;
        int opcode = (query.Flags >> 11) & 15;
        if (error == 0)
        {
            if (opcode != 0) error = 4; // NOTIMP: desteklenmeyen işlem kodu; bilinmeyen QTYPE farklıdır.
            else if (query.Class != 1) error = 5; // REFUSED: yalnızca Internet kayıtları sunulur.
            else
            {
                authoritative = IsAuthoritative(settings, query.Name);
                if (!authoritative) error = 5; // Bölge dışına recursive sorgu yapılmaz.
                else if (!NameExists(settings, query.Name)) error = 3; // NXDOMAIN: alan adı yok.
                else
                {
                    // Ad var, tür yoksa (AAAA dahil) boş Answer + NOERROR = NODATA.
                    answers = FindRecords(settings, query.Name, query.Type);
                    foreach (Record record in answers)
                        if (record.Type == TypeNS)
                            foreach (Record address in FindRecords(settings, record.Value, TypeA))
                                if (!additional.Contains(address)) additional.Add(address);
                }
            }
        }
        List<byte> packet = new List<byte>(MaxResponseLength);
        for (int i = 0; i < HeaderLength; i++) packet.Add(0);
        if (query.Name != null)
        {
            WriteDomainName(packet, query.Name);
            WriteUInt16(packet, query.Type);
            WriteUInt16(packet, query.Class);
        }
        int questionEnd = packet.Count;
        foreach (Record record in answers) WriteRecord(packet, record, settings.TTL, query.Name);
        bool truncated = packet.Count > MaxResponseLength;
        if (truncated)
        {
            // RRset yarım gönderilmez; TC istemciye cevabın tamamlanamadığını bildirir.
            packet.RemoveRange(questionEnd, packet.Count - questionEnd);
            answers.Clear();
            additional.Clear();
        }
        else
        {
            int answerEnd = packet.Count;
            foreach (Record record in additional) WriteRecord(packet, record, settings.TTL, query.Name);
            if (packet.Count > MaxResponseLength)
            {
                // Additional isteğe bağlıdır; sığmazsa Answer korunarak bütün Additional çıkarılır.
                packet.RemoveRange(answerEnd, packet.Count - answerEnd);
                additional.Clear();
            }
        }
        // shortcut: RFC1035 UDP sınırı 512 byte; büyük RRset gerekiyorsa TCP/EDNS ekleyin.
        // QR bit15=1, OPCODE bit14..11 korunur, AA bit10, TC bit9, RD bit8 sorgudan alınır.
        // RA bit7=0 (recursion yok), Z/AD/CD=0; RCODE alt dört bitte taşınır.
        ushort flags = (ushort)(0x8000 | (query.Flags & 0x7900) | error);
        if (authoritative) flags |= 0x0400;
        if (truncated) flags |= 0x0200;
        SetUInt16(packet, 0, query.ID); // Transaction ID istemcinin sorgusuyla aynıdır.
        SetUInt16(packet, 2, flags);
        SetUInt16(packet, 4, query.Name == null ? (ushort)0 : (ushort)1);
        SetUInt16(packet, 6, (ushort)answers.Count);
        SetUInt16(packet, 8, 0); // NSCOUNT: Authority bölümü; NS cevabı Answer'dadır.
        SetUInt16(packet, 10, (ushort)additional.Count);
        return packet.ToArray();
    }

    private static void WriteRecord(List<byte> packet, Record record, uint ttl, string questionName)
    {
        if (record.Name == questionName)
            WriteUInt16(packet, 0xC00C); // Compression pointer: 0xC000 | 12, paketin 12. byte'ındaki QNAME.
        else WriteDomainName(packet, record.Name);
        WriteUInt16(packet, record.Type);
        WriteUInt16(packet, 1); // CLASS = IN.
        WriteUInt32(packet, ttl); // TTL saniye cinsinden, big-endian 32 bit.
        if (record.Type == TypeA) WriteARecord(packet, record);
        else if (record.Type == TypeNS) WriteNSRecord(packet, record);
        else WritePTRRecord(packet, record);
    }

    private static void WriteARecord(List<byte> packet, Record record)
    {
        WriteUInt16(packet, 4); // RDLENGTH: IPv4 RDATA her zaman dört byte.
        packet.AddRange(IPAddress.Parse(record.Value).GetAddressBytes());
    }

    private static void WriteNSRecord(List<byte> packet, Record record)
    {
        List<byte> data = new List<byte>();
        WriteDomainName(data, record.Value);
        WriteUInt16(packet, (ushort)data.Count);
        packet.AddRange(data);
    }

    private static void WritePTRRecord(List<byte> packet, Record record)
    {
        // PTR RDATA metin veya IP byte'ları değildir; NS gibi DNS domain-name biçimindedir.
        WriteNSRecord(packet, record);
    }

    private static void WriteUInt16(List<byte> packet, ushort value)
    {
        packet.Add((byte)(value >> 8));
        packet.Add((byte)(value & 0xFF));
    }

    private static void WriteUInt32(List<byte> packet, uint value)
    {
        WriteUInt16(packet, (ushort)(value >> 16));
        WriteUInt16(packet, (ushort)(value & 0xFFFF));
    }

    private static void SetUInt16(List<byte> packet, int offset, ushort value)
    {
        packet[offset] = (byte)(value >> 8);
        packet[offset + 1] = (byte)(value & 0xFF);
    }
    #endregion

    #region Domain Name Encoding
    private static string NormalizeDomain(string name)
    {
        if (name == ".") return ".";
        if (name.EndsWith(".", StringComparison.Ordinal)) name = name.Substring(0, name.Length - 1);
        if (name.Length == 0 || name.Length > 253) throw new FormatException("Geçersiz alan adı uzunluğu.");
        foreach (string label in name.Split('.'))
        {
            if (label.Length == 0 || label.Length > 63) throw new FormatException("DNS etiketi 1..63 byte olmalıdır.");
            foreach (char c in label)
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-' || c == '_'))
                    throw new FormatException("Alan adında ASCII harf, rakam, tire veya alt çizgi kullanın.");
        }
        return name.ToLowerInvariant();
    }

    private static string ReadDomainName(byte[] packet, ref int offset)
    {
        int position = offset, end = -1, wireLength = 1;
        HashSet<int> visited = new HashSet<int>();
        StringBuilder name = new StringBuilder();
        while (true)
        {
            if (position < HeaderLength || position >= packet.Length || !visited.Add(position))
                throw new FormatException("DNS adı sınır dışında veya pointer döngüsü içeriyor.");
            int length = packet[position++];
            if ((length & 0xC0) == 0xC0)
            {
                if (position >= packet.Length) throw new FormatException("Eksik compression pointer.");
                // İlk iki bit 11; kalan 14 bit DNS mesajının başından itibaren byte konumudur.
                int target = ((length & 0x3F) << 8) | packet[position++];
                if (target >= position - 2 || target < HeaderLength)
                    throw new FormatException("Compression pointer önceki bir ada işaret etmelidir.");
                if (end < 0) end = position;
                position = target;
                continue;
            }
            if ((length & 0xC0) != 0) throw new FormatException("Geçersiz DNS etiket türü.");
            if (length == 0)
            {
                offset = end < 0 ? position : end;
                return name.Length == 0 ? "." : NormalizeDomain(name.ToString());
            }
            wireLength += length + 1;
            if (wireLength > 255 || position > packet.Length - length)
                throw new FormatException("Eksik veya çok uzun DNS adı.");
            if (name.Length > 0) name.Append('.');
            // Encoding.ASCII sessizce '?' üretmesin; geçersiz byte'ları reddet.
            for (int i = 0; i < length; i++)
            {
                byte c = packet[position++];
                if (c > 127 || c == '.') throw new FormatException("Geçersiz DNS etiket karakteri.");
                name.Append((char)c);
            }
        }
    }

    private static void WriteDomainName(List<byte> packet, string name)
    {
        // www.ex => 03 77 77 77 02 65 78 00: 3 byte 'www', 2 byte 'ex', kök için 0.
        if (name != ".")
            foreach (string label in name.Split('.'))
            {
                byte[] bytes = Encoding.ASCII.GetBytes(label);
                packet.Add((byte)bytes.Length);
                packet.AddRange(bytes);
            }
        packet.Add(0);
    }
    #endregion

    #region Debug and Logging
    private static void WriteMessage(string message)
    {
        // Tek kilit: log, debug ve prompt çıktıları birbirinin arasına girmez.
        lock (ConsoleLock)
        {
            if (promptVisible) Console.WriteLine();
            Console.WriteLine(message);
            if (promptVisible) Console.Write(">" + Input.ToString());
        }
    }

    private static string ReadRecordData(byte[] packet, ref int offset, out uint ttl)
    {
        ReadDomainName(packet, ref offset);
        ushort type = ReadUInt16(packet, offset);
        ttl = ReadUInt32(packet, offset + 4);
        int length = ReadUInt16(packet, offset + 8);
        offset += 10;
        int end = offset + length;
        if (end > packet.Length) throw new FormatException("Eksik RDATA.");
        string value;
        if (type == TypeA && length == 4)
            value = new IPAddress(new byte[] { packet[offset], packet[offset + 1], packet[offset + 2], packet[offset + 3] }).ToString();
        else if (type == TypeNS || type == TypePTR)
        {
            int position = offset;
            value = ReadDomainName(packet, ref position);
            if (position != end) throw new FormatException("Geçersiz RDLENGTH.");
        }
        else value = BitConverter.ToString(packet, offset, length);
        offset = end;
        return value;
    }

    private static string DescribeAnswers(byte[] packet)
    {
        int offset = HeaderLength;
        ReadDomainName(packet, ref offset);
        offset += 4;
        List<string> values = new List<string>();
        for (int i = 0; i < ReadUInt16(packet, 6); i++)
        {
            uint ttl;
            values.Add(ReadRecordData(packet, ref offset, out ttl));
        }
        return string.Join(", ", values.ToArray());
    }

    private static string DebugPacket(string title, byte[] packet)
    {
        StringBuilder text = new StringBuilder("---------------- " + title + " ----------------\n");
        text.AppendLine("HEX            : " + BitConverter.ToString(packet).Replace('-', ' '));
        try
        {
            ushort flags = ReadUInt16(packet, 2);
            text.AppendFormat(CultureInfo.InvariantCulture,
                "Transaction ID : 0x{0:X4}\nQR             : {1}\nOPCODE         : {2}\nAA             : {3}\nTC             : {4}\nRD             : {5}\nRA             : {6}\nZ              : {7}\nRCODE          : {8}\nQDCOUNT        : {9}\nANCOUNT        : {10}\nNSCOUNT        : {11}\nARCOUNT        : {12}\n",
                ReadUInt16(packet, 0), (flags >> 15) & 1, (flags >> 11) & 15,
                (flags >> 10) & 1, (flags >> 9) & 1, (flags >> 8) & 1, (flags >> 7) & 1,
                (flags >> 4) & 7, flags & 15, ReadUInt16(packet, 4), ReadUInt16(packet, 6),
                ReadUInt16(packet, 8), ReadUInt16(packet, 10));
            int offset = HeaderLength;
            int questions = ReadUInt16(packet, 4);
            for (int i = 0; i < questions; i++)
            {
                string name = ReadDomainName(packet, ref offset);
                ushort type = ReadUInt16(packet, offset), qclass = ReadUInt16(packet, offset + 2);
                offset += 4;
                text.AppendFormat(CultureInfo.InvariantCulture, "QNAME          : {0}\nQTYPE          : {1} ({2})\nQCLASS         : {3} ({4})\n",
                    name, type, TypeName(type), qclass, qclass == 1 ? "IN" : "OTHER");
            }
            int count = ReadUInt16(packet, 6) + ReadUInt16(packet, 8) + ReadUInt16(packet, 10);
            for (int i = 0; i < count; i++)
            {
                uint ttl;
                string value = ReadRecordData(packet, ref offset, out ttl);
                text.AppendFormat(CultureInfo.InvariantCulture, "TTL            : {0}\nRDATA          : {1}\n", ttl, value);
            }
        }
        catch (FormatException error) { text.AppendLine("Decode error   : " + error.Message); }
        text.Append("-------------------------------------------");
        return text.ToString();
    }

    private static string TypeName(ushort type)
    {
        switch (type)
        {
            case TypeA: return "A";
            case TypeNS: return "NS";
            case TypePTR: return "PTR";
            case 28: return "AAAA";
            default: return type.ToString(CultureInfo.InvariantCulture);
        }
    }

    private static string RcodeName(int rcode)
    {
        switch (rcode)
        {
            case 1: return "FORMERR";
            case 3: return "NXDOMAIN";
            case 4: return "NOTIMP";
            case 5: return "REFUSED";
            default: return rcode.ToString(CultureInfo.InvariantCulture);
        }
    }
    #endregion
}
