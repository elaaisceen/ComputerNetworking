using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Diagnostics;
using System.Collections.Generic;
using System.Runtime.InteropServices;

class TestDNSServer
{
    static string root, binary, original, runRoot;
    static int passed, failed, port = 53;
    static List<Host> hosts = new List<Host>();
    static void Check(bool condition, string name)
    {
        Console.WriteLine((condition ? "PASS " : "FAIL ") + name);
        if (condition) passed++; else failed++;
    }
    sealed class Host : IDisposable
    {
        public Process Process;
        public string Directory;
        readonly StringBuilder output = new StringBuilder();
        public string Text { get { lock (output) return output.ToString(); } }
        public Host(string name, string config, string args)
        {
            Directory = Path.Combine(runRoot, name);
            System.IO.Directory.CreateDirectory(Directory);
            File.Copy(binary, Path.Combine(Directory, "DNSServer.exe"));
            if (config != null) File.WriteAllText(Path.Combine(Directory, "DNSServer.conf"), config, Encoding.UTF8);
            Process = new Process();
            Process.StartInfo = new ProcessStartInfo(Path.Combine(Directory, "DNSServer.exe"), args);
            Process.StartInfo.WorkingDirectory = Directory; // Sunucu .conf dosyasını çalışma dizininden okur.
            Process.StartInfo.UseShellExecute = false;
            Process.StartInfo.CreateNoWindow = true;
            Process.StartInfo.RedirectStandardInput = true;
            Process.StartInfo.RedirectStandardOutput = true;
            Process.StartInfo.RedirectStandardError = true;
            Process.StartInfo.StandardOutputEncoding = Encoding.UTF8;
            Process.StartInfo.StandardErrorEncoding = Encoding.UTF8;
            Process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
            { if (e.Data != null) lock (output) output.AppendLine(e.Data); };
            Process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
            { if (e.Data != null) lock (output) output.AppendLine(e.Data); };
            Process.Start(); Process.BeginOutputReadLine(); Process.BeginErrorReadLine();
            hosts.Add(this);
        }
        public bool WaitFor(string value, int start)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < 4000)
            {
                if (Text.Substring(Math.Min(start, Text.Length)).Contains(value)) return true;
                if (Process.HasExited) { Process.WaitForExit(); break; }
                Thread.Sleep(20);
            }
            return Text.Substring(Math.Min(start, Text.Length)).Contains(value);
        }
        public void Command(string command, string expected)
        {
            int start = Text.Length;
            byte[] bytes = Encoding.UTF8.GetBytes(command + Environment.NewLine);
            Process.StandardInput.BaseStream.Write(bytes, 0, bytes.Length);
            Process.StandardInput.BaseStream.Flush();
            Check(WaitFor(expected, start), "command " + command);
        }
        public void Stop(string command)
        {
            Process.StandardInput.WriteLine(command); Process.StandardInput.Flush();
            bool exited = Process.WaitForExit(5000);
            Check(exited && Process.ExitCode == 0, "clean stop " + command);
            if (exited) Process.WaitForExit();
        }
        public void Dispose()
        {
            if (!Process.HasExited)
            {
                Process.StandardInput.WriteLine("quit"); Process.StandardInput.Flush();
                if (!Process.WaitForExit(5000)) { Process.Kill(); Process.WaitForExit(); }
            }
            Process.WaitForExit();
            File.WriteAllText(Path.Combine(Directory, "transcript.txt"), Text, Encoding.UTF8);
            Process.Dispose();
        }
    }
    static void U16(List<byte> b, int n) { b.Add((byte)(n >> 8)); b.Add((byte)n); }
    static int R16(byte[] b, int p) { return (b[p] << 8) | b[p + 1]; }
    static uint R32(byte[] b, int p) { return ((uint)R16(b, p) << 16) | (uint)R16(b, p + 2); }
    static byte[] MakeQuery(string name, int type, int id, int flags, int cls)
    {
        List<byte> b = new List<byte>();
        U16(b, id); U16(b, flags); U16(b, 1); U16(b, 0); U16(b, 0); U16(b, 0);
        if (name != ".") foreach (string label in name.TrimEnd('.').Split('.'))
        { b.Add((byte)label.Length); b.AddRange(Encoding.ASCII.GetBytes(label)); }
        b.Add(0); U16(b, type); U16(b, cls); return b.ToArray();
    }
    static byte[] Exchange(byte[] request, string ip, int targetPort)
    {
        using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            s.ReceiveTimeout = 2000;
            s.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            s.SendTo(request, new IPEndPoint(IPAddress.Parse(ip), targetPort));
            byte[] buffer = new byte[65535]; EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
            int count = s.ReceiveFrom(buffer, ref remote);
            IPEndPoint sender = (IPEndPoint)remote;
            if (sender.Address.ToString() != ip || sender.Port != targetPort) throw new Exception("wrong source endpoint");
            byte[] result = new byte[count]; Buffer.BlockCopy(buffer, 0, result, 0, count); return result;
        }
    }
    static string Name(byte[] b, ref int offset)
    {
        StringBuilder result = new StringBuilder(); int p = offset, end = -1;
        HashSet<int> visited = new HashSet<int>();
        while (true)
        {
            if (p >= b.Length || !visited.Add(p)) throw new Exception("invalid response name");
            int n = b[p++];
            if ((n & 192) == 192) { if (end < 0) end = p + 1; p = ((n & 63) << 8) | b[p]; continue; }
            if (n == 0) { offset = end < 0 ? p : end; return result.Length == 0 ? "." : result.ToString(); }
            if (result.Length > 0) result.Append('.'); result.Append(Encoding.ASCII.GetString(b, p, n)); p += n;
        }
    }
    sealed class RR { public string Name, Data; public int Type; public uint TTL; }
    sealed class Reply
    {
        public int ID, Flags, Code, Questions, Answers, Authority, Additional;
        public string QName;
        public List<RR> Records = new List<RR>();
    }
    static Reply Parse(byte[] b)
    {
        Reply r = new Reply { ID = R16(b, 0), Flags = R16(b, 2), Code = R16(b, 2) & 15,
            Questions = R16(b, 4), Answers = R16(b, 6), Authority = R16(b, 8), Additional = R16(b, 10) };
        int p = 12;
        for (int i = 0; i < r.Questions; i++) { r.QName = Name(b, ref p); p += 4; }
        for (int i = 0; i < r.Answers + r.Authority + r.Additional; i++)
        {
            RR rr = new RR(); rr.Name = Name(b, ref p); rr.Type = R16(b, p); rr.TTL = R32(b, p + 4);
            int length = R16(b, p + 8); p += 10; int end = p + length;
            if (rr.Type == 1 && length == 4) rr.Data = new IPAddress(new byte[] { b[p], b[p+1], b[p+2], b[p+3] }).ToString();
            else if (rr.Type == 2 || rr.Type == 12) { int at = p; rr.Data = Name(b, ref at); if (at != end) throw new Exception("RDLENGTH mismatch"); }
            else rr.Data = BitConverter.ToString(b, p, length);
            p = end; r.Records.Add(rr);
        }
        if (p != b.Length) throw new Exception("response section boundaries");
        return r;
    }
    static Reply Ask(string name, int type) { return Parse(Exchange(MakeQuery(name, type, 0x1A2B, 0x100, 1), "127.0.0.3", port)); }
    static void ErrorCase(string name, byte[] b)
    {
        Reply r = Parse(Exchange(b, "127.0.0.3", port));
        Check(r.Code == 1 && r.ID == R16(b, 0) && r.Answers == 0, "malformed " + name + " FORMERR/ID");
    }
    static void StartupError(string name, string conf, string args, string expected)
    {
        Host h = new Host(name, conf, args);
        bool exited = h.Process.WaitForExit(4000); if (exited) h.Process.WaitForExit();
        Check(exited && h.Process.ExitCode == 1 && h.Text.Contains(expected), "startup " + name);
        if (!exited) throw new Exception("startup failure test did not exit: " + name);
    }
    static string RunTool(string exe, string args)
    {
        using (Process p = new Process())
        {
            p.StartInfo = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true };
            p.Start(); string text = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(); return text;
        }
    }
    static int FreePort()
    {
        using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        { s.Bind(new IPEndPoint(IPAddress.Parse("127.0.0.3"), 0)); return ((IPEndPoint)s.LocalEndPoint).Port; }
    }
    public static void Main(string[] args)
    {
        root = Path.GetFullPath(args[0]); binary = Path.Combine(root, "DNSServer/Tests/bin/DNSServer.exe");
        original = File.ReadAllText(Path.Combine(root, "DNSServer/CSharp/DNSServer.conf"));
        runRoot = Path.Combine(root, "DNSServer/Tests/bin/runs/" + DateTime.Now.ToString("yyyyMMdd-HHmmss-fff"));
        Directory.CreateDirectory(runRoot);
        try
        {
            try
            {
                using (Socket probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                { probe.ExclusiveAddressUse = true; probe.Bind(new IPEndPoint(IPAddress.Parse("127.0.0.3"), 53)); }
            }
            catch (SocketException) { port = FreePort(); Console.WriteLine("UNVERIFIED default port 53 occupied; alternative " + port); }
            string baseline = original.Replace("port=53", "port=" + port);
            Host primary = new Host("default", baseline, "");
            Check(primary.WaitFor("DNS listening on 127.0.0.3:" + port, 0), "no-argument start/config from working directory");
            primary.Command("ShOw Ip", "127.0.0.3"); primary.Command("EcHo Merhaba Dunya", "Merhaba Dunya");
            primary.Command("echo Merhaba Dünya", "Merhaba Dünya");
            primary.Command("help", "show records"); primary.Command("show records", "host1.ex");
            primary.Command("unknown", "Bilinmeyen komut");
            primary.Process.StandardInput.WriteLine(""); primary.Process.StandardInput.Flush();
            Reply a = Ask("www.ex", 1);
            Check(a.Code == 0 && a.Answers == 1 && a.Records[0].Data == "127.0.0.4", "A www.ex / blank command keeps service alive");
            Check(a.ID == 0x1A2B && a.Records[0].TTL == 300, "transaction ID + TTL=300");
            Check((a.Flags & 0x8580) == 0x8500 && (a.Flags & 0x70) == 0, "QR=1 AA=1 RD=1 RA=0 Z=0");
            a = Parse(Exchange(MakeQuery("www.ex", 1, 0xFFFF, 0, 1), "127.0.0.3", port));
            Check(a.ID == 0xFFFF && (a.Flags & 0x100) == 0, "RD=0 preserved + ID=FFFF");
            a = Ask("ns1.ex", 1); Check(a.Answers == 1 && a.Records[0].Data == "127.0.0.3", "A ns1.ex");
            a = Ask("host1.ex", 1); Check(a.Answers == 1 && a.Records[0].Data == "127.0.0.1", "A host1.ex");
            a = Ask("ex", 2);
            Check(a.Code == 0 && a.Answers == 1 && a.Additional == 1 && a.Authority == 0 &&
                a.Records[0].Type == 2 && a.Records[0].Data == "ns1.ex" && a.Records[1].Type == 1 &&
                a.Records[1].Name == "ns1.ex" && a.Records[1].Data == "127.0.0.3", "NS answer + A Additional + section boundaries");
            a = Ask("3.0.0.127.in-addr.arpa.", 12);
            Check(a.Code == 0 && a.Answers == 1 && a.Records[0].Data == "ns1.ex", "PTR domain RDATA / trailing dot");
            a = Ask("host2.ex", 1); Check(a.Code == 3 && a.Answers == 0 && (a.Flags & 0x400) != 0, "authoritative NXDOMAIN");
            a = Ask("www.ex", 28); Check(a.Code == 0 && a.Answers == 0, "AAAA NODATA");
            a = Ask("www.ex", 16); Check(a.Code == 0 && a.Answers == 0, "unknown QTYPE is NODATA, not NOTIMP");
            a = Ask("WWW.EX.", 1); Check(a.Records[0].Data == "127.0.0.4", "uppercase + final dot");
            a = Parse(Exchange(MakeQuery("www.ex", 1, 765, 0x900, 1), "127.0.0.3", port));
            Check(a.Code == 4 && (a.Flags & 0x7800) == 0x800 && (a.Flags & 0x400) == 0, "unsupported OPCODE NOTIMP + preserved opcode");
            a = Parse(Exchange(MakeQuery("www.ex", 1, 767, 0x100, 3), "127.0.0.3", port));
            Check(a.Code == 5 && (a.Flags & 0x400) == 0, "non-IN class REFUSED");
            a = Ask("outside.invalid", 1); Check(a.Code == 5 && (a.Flags & 0x480) == 0, "outside zone REFUSED, no recursion or false AA");
            a = Ask(".", 2); Check(a.Code == 5 && (a.Flags & 0x400) == 0, "server does not claim root authority");
            byte[] compressed = Exchange(MakeQuery("www.ex", 1, 123, 0x100, 1), "127.0.0.3", port);
            int pos = 12; Name(compressed, ref pos); pos += 4;
            Check(R16(compressed, pos) == 0xC00C, "response compression pointer C00C");
            List<byte> withAdditional = new List<byte>(MakeQuery("www.ex", 1, 1234, 0x100, 1));
            withAdditional[11] = 1; U16(withAdditional, 0xC00C); U16(withAdditional, 1); U16(withAdditional, 1);
            withAdditional.AddRange(new byte[] { 0,0,0,0,0,4,127,0,0,1 });
            Check(Parse(Exchange(withAdditional.ToArray(), "127.0.0.3", port)).Answers == 1, "parse valid compressed additional owner");
            List<byte> edns = new List<byte>(MakeQuery("www.ex", 1, 1235, 0x100, 1));
            edns[11] = 1; edns.AddRange(new byte[] { 0,0,41,4,208,0,0,0,0,0,0 });
            Check(Parse(Exchange(edns.ToArray(), "127.0.0.3", port)).Answers == 1, "bounded query with EDNS OPT");
            ErrorCase("ID-only", new byte[] {0x12,0x34});
            ErrorCase("short header", new byte[] {0x12,0x34,1,0});
            byte[] b = MakeQuery("www.ex", 1, 2345, 0x100, 1);
            byte[] cut = new byte[14]; Buffer.BlockCopy(b,0,cut,0,14); ErrorCase("truncated name",cut);
            List<byte> bad = new List<byte>(); bad.AddRange(new byte[] {1,2,1,0,0,1,0,0,0,0,0,0});
            bad.AddRange(new byte[] {0xC0,0x0C,0,1,0,1}); ErrorCase("self pointer loop",bad.ToArray());
            bad[13] = 0xFF; ErrorCase("out of bounds pointer",bad.ToArray());
            bad[12] = 0x40; bad[13] = 0; ErrorCase("invalid label tag",bad.ToArray());
            b[5] = 2; ErrorCase("multiple questions", b); b[5] = 0; ErrorCase("zero questions",b);
            b = MakeQuery("www.ex",1,456,0x140,1); ErrorCase("reserved Z bit",b);
            b = MakeQuery("www.ex",1,457,0x300,1); ErrorCase("TC in query",b);
            bad = new List<byte>(MakeQuery("www.ex",1,458,0x100,1)); bad.Add(42); ErrorCase("trailing data",bad.ToArray());
            withAdditional.RemoveAt(withAdditional.Count-1); ErrorCase("truncated RR RDATA",withAdditional.ToArray());
            string longName = new string('a',63)+"."+new string('b',63)+"."+new string('c',63)+"."+new string('d',63);
            ErrorCase("expanded name over 255",MakeQuery(longName,1,459,0x100,1));
            using (Socket s = new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp))
            {
                s.ReceiveTimeout=150; s.SendTo(new byte[] {1},new IPEndPoint(IPAddress.Parse("127.0.0.3"),port));
                bool ignored=false; try { s.Receive(new byte[512]); } catch(SocketException) { ignored=true; }
                Check(ignored,"ID-less packet ignored");
            }
            Check(Ask("www.ex",1).Answers==1,"server survives malformed packets");
            primary.Command("debug on", "Debug"); a=Ask("www.ex",1);
            Check(primary.WaitFor("Transaction ID : 0x1A2B",0) && primary.WaitFor("RDATA          : 127.0.0.4",0) &&
                primary.WaitFor("TTL            : 300",0),"debug values decoded from real packets");
            primary.Command("debug off", "Debug"); int afterDebug = primary.Text.Length;
            Ask("www.ex",1); primary.WaitFor("www.ex ->",afterDebug);
            Check(!primary.Text.Substring(afterDebug).Contains("DNS QUERY ---"),"debug disabled");
            Exception concurrentError = null; List<Thread> clients = new List<Thread>();
            for(int i=0;i<16;i++)
            {
                int id=0x2000+i;
                Thread t=new Thread(delegate() { try {
                    Reply answer=Parse(Exchange(MakeQuery("www.ex",1,id,0x100,1),"127.0.0.3",port));
                    if(answer.ID!=id || answer.Records[0].Data!="127.0.0.4") throw new Exception("mixed client reply");
                } catch(Exception e) { Interlocked.CompareExchange(ref concurrentError,e,null); } });
                clients.Add(t); t.Start();
            }
            foreach(Thread t in clients)t.Join(); Check(concurrentError==null,"16 simultaneous UDP clients / unique IDs and ports");
            if(port==53)
            {
                string[] commands={"-q=A www.ex 127.0.0.3","-q=NS ex 127.0.0.3","-q=A host1.ex 127.0.0.3",
                    "-q=A host2.ex 127.0.0.3","-q=AAAA www.ex 127.0.0.3","-q=PTR 3.0.0.127.in-addr.arpa. 127.0.0.3"};
                string[] values={"127.0.0.4","ns1.ex","127.0.0.1","host2.ex","www.ex","ns1.ex"};
                for(int i=0;i<commands.Length;i++)
                {
                    string text=RunTool("nslookup.exe",commands[i]); File.WriteAllText(Path.Combine(runRoot,"nslookup-"+i+".txt"),text);
                    Console.WriteLine("NSLOOKUP "+commands[i]+"\n"+text);
                    Check(text.Contains(values[i]) && text.Contains("ns1.ex") && !text.Contains("Unknown") && !text.Contains("UnKnown"),"Windows nslookup "+commands[i]);
                }
                string absoluteText=RunTool("nslookup.exe","-q=A www.ex. 127.0.0.3");
                Check(absoluteText.Contains("127.0.0.4") && absoluteText.Contains("ns1.ex"),"Windows nslookup absolute domain + server name via PTR");
            }
            StartupError("occupied-port",baseline,"","Socket");
            Check(Ask("www.ex",1).Answers==1,"occupied port test leaves original server alive");
            Host cli=new Host("cli-ip",baseline,"127.0.0.8");
            Check(cli.WaitFor("DNS listening on 127.0.0.8:"+port,0),"CLI IP overrides config");
            cli.Command("show ip","127.0.0.8");
            a=Parse(Exchange(MakeQuery("ns1.ex",1,123,0x100,1),"127.0.0.8",port));
            Check(a.Records[0].Data=="127.0.0.3" && cli.Text.Contains("ns1.ex"),"CLI override keeps DNS records and warns");
            cli.Stop("EXIT");
            string extra="\n a = TEST.EX. 127.0.0.10\na=test.ex 127.0.0.11\na=test.ex. 127.0.0.10\nns=ex ns2.ex\nns=EX. NS2.EX.\na=ns2.ex 127.0.0.5\n";
            string updated=baseline.Replace("ttl=300","ttl=42")+extra;
            File.WriteAllText(Path.Combine(primary.Directory,"DNSServer.conf"),updated);
            primary.Command("reload","yeniden yüklendi");
            a=Ask("test.ex",1);
            Check(a.Answers==2 && a.Records[0].Data=="127.0.0.10" && a.Records[1].Data=="127.0.0.11" &&
                a.Records[0].TTL==42 && a.Records[1].TTL==42,"multiple A / deduplicate / whitespace / config case+dot / TTL reload");
            a=Ask("ex",2);Check(a.Answers==2 && a.Additional==2,"multiple NS with deduplicated Additional");
            File.WriteAllText(Path.Combine(primary.Directory,"DNSServer.conf"),updated+"\nport=bad\n");
            primary.Command("reload","mevcut kayıtlar korundu");
            Check(Ask("test.ex",1).Answers==2 && Ask("www.ex",1).Records[0].TTL==42,"failed reload preserves full previous snapshot");
            File.WriteAllText(Path.Combine(primary.Directory,"DNSServer.conf"),updated.Replace("ip=127.0.0.3","ip=127.0.0.7").Replace("port="+port,"port="+FreePort()));
            primary.Command("reload","yeniden başlatma"); primary.Command("show ip","127.0.0.3");
            Check(Ask("www.ex",1).Answers==1,"reload endpoint change does not rebind");
            string noPtr=baseline.Replace("ptr=3.0.0.127.in-addr.arpa ns1.ex","");
            File.WriteAllText(Path.Combine(primary.Directory,"DNSServer.conf"),noPtr);
            primary.Command("reload","yeniden yüklendi");
            Check(Ask("www.ex",1).Answers==1 && Ask("3.0.0.127.in-addr.arpa",12).Answers==0,"removing PTR leaves server running");
            StringBuilder large=new StringBuilder(baseline);
            for(int i=1;i<50;i++) large.AppendLine("a=large.ex 127.0.1."+i);
            File.WriteAllText(Path.Combine(primary.Directory,"DNSServer.conf"),large.ToString()); primary.Command("reload","yeniden yüklendi");
            byte[] truncated=Exchange(MakeQuery("large.ex",1,999,0x100,1),"127.0.0.3",port);a=Parse(truncated);
            Check(truncated.Length<=512 && (a.Flags&0x200)!=0 && a.Answers==0,"oversize answer sets TC / no partial RRset / <=512 bytes");
            primary.Command("show stats","Total Queries:"); primary.Stop("QuIt");
            Host restart=new Host("restart",baseline,"");Check(restart.WaitFor("DNS listening",0),"restart reuses closed socket endpoint");restart.Stop("exit");
            string configIp=baseline.Replace("ip=127.0.0.3","ip=127.0.0.9");
            Host configured=new Host("config-ip",configIp,"");Check(configured.WaitFor("DNS listening on 127.0.0.9:"+port,0),"non-default config IP used without CLI");configured.Command("show ip","127.0.0.9");configured.Stop("quit");
            StartupError("missing-conf",null,"","DNSServer.conf");
            foreach(string ip in new string[]{"bad","::1","192.168.1.1","127.1","127.0.0.999"})
                StartupError("bad-ip-"+ip.Replace(':','_').Replace('.','_'),baseline,ip,"Hata:");
            StartupError("too-many-args",baseline,"127.0.0.3 extra","Kullanım:");
            string[] invalidLines={"bad line","port=0","port=65536","ttl=-1","ttl=2147483648","a=www.ex nope",
                "a=www..ex 127.0.0.4","ns=ex","unknown=value","ip=::1","ip=10.0.0.1","a=ex 127.1"};
            for(int i=0;i<invalidLines.Length;i++)StartupError("bad-config-"+i,"# comment\n\n"+invalidLines[i],"","satır 3:");
            foreach(string ttl in new string[]{"0","2147483647"})
            {
                Host h=new Host("ttl-"+ttl,baseline.Replace("ttl=300","ttl="+ttl),"");
                if(!h.WaitFor("DNS listening",0))throw new Exception("TTL boundary startup");
                Check(Ask("www.ex",1).Records[0].TTL==uint.Parse(ttl),"TTL boundary "+ttl);h.Stop("exit");
            }
            ControlCTest(baseline);
        }
        catch(Exception e) { Check(false,"unexpected exception "+e); }
        finally { foreach(Host h in hosts)h.Dispose(); }
        Console.WriteLine("RESULT passed="+passed+" failed="+failed+" artifacts="+runRoot);
        Environment.ExitCode=failed==0?0:1;
    }

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct STARTUPINFO
    {
        public int cb; public string reserved, desktop, title; public int x,y,xSize,ySize,xCount,yCount,fill,flags;
        public short show,reserved2; public IntPtr reservedPtr,input,output,error;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr process,thread; public int processId,threadId; }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool CreateProcess(string app,StringBuilder command,IntPtr pa,IntPtr ta,bool inherit,int flags,IntPtr env,string cwd,ref STARTUPINFO startup,out PROCESS_INFORMATION info);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool AttachConsole(uint id);
    [DllImport("kernel32.dll")] static extern bool FreeConsole();
    [DllImport("kernel32.dll")] static extern bool SetConsoleCtrlHandler(IntPtr handler,bool add);
    [DllImport("kernel32.dll")] static extern bool GenerateConsoleCtrlEvent(uint type,uint group);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr handle,out uint exitCode);
    [StructLayout(LayoutKind.Explicit,CharSet=CharSet.Unicode)]
    struct INPUT_RECORD
    {
        [FieldOffset(0)] public short Type;
        [FieldOffset(4)] public int Down;
        [FieldOffset(8)] public short Repeat;
        [FieldOffset(10)] public short Key;
        [FieldOffset(12)] public short Scan;
        [FieldOffset(14)] public char Character;
        [FieldOffset(16)] public int Control;
    }
    [StructLayout(LayoutKind.Sequential)] struct COORD {public short X,Y;}
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr CreateFile(string name,uint access,uint share,IntPtr security,uint mode,uint attributes,IntPtr template);
    [DllImport("kernel32.dll",EntryPoint="WriteConsoleInputW",SetLastError=true)]
    static extern bool WriteConsoleInput(IntPtr handle,INPUT_RECORD[] records,int length,out int count);
    [DllImport("kernel32.dll",EntryPoint="ReadConsoleOutputCharacterW",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool ReadConsoleOutputCharacter(IntPtr handle,StringBuilder result,int length,COORD at,out int read);
    static void Keys(IntPtr handle,string text)
    {
        List<INPUT_RECORD> keys=new List<INPUT_RECORD>();
        foreach(char c in text)
        {
            short code=c=='\r'?(short)13:c=='\b'?(short)8:(short)char.ToUpperInvariant(c);
            keys.Add(new INPUT_RECORD{Type=1,Down=1,Repeat=1,Key=code,Character=c});
            keys.Add(new INPUT_RECORD{Type=1,Down=0,Repeat=1,Key=code,Character=c});
        }
        int written;
        if(!WriteConsoleInput(handle,keys.ToArray(),keys.Count,out written) || written!=keys.Count)
            throw new Exception("WriteConsoleInput: "+Marshal.GetLastWin32Error());
    }
    static string Screen(IntPtr handle)
    {
        StringBuilder screen=new StringBuilder(32000);int read;
        if(!ReadConsoleOutputCharacter(handle,screen,31999,new COORD(),out read))
            throw new Exception("ReadConsoleOutputCharacter: "+Marshal.GetLastWin32Error());
        return screen.ToString();
    }
    static void ControlCTest(string conf)
    {
        string dir=Path.Combine(runRoot,"ctrl-c");Directory.CreateDirectory(dir);
        string exe=Path.Combine(dir,"DNSServer.exe");File.Copy(binary,exe);File.WriteAllText(Path.Combine(dir,"DNSServer.conf"),conf);
        STARTUPINFO startup=new STARTUPINFO();startup.cb=Marshal.SizeOf(typeof(STARTUPINFO));startup.flags=1;startup.show=0;
        PROCESS_INFORMATION info;
        if(!CreateProcess(exe,new StringBuilder("\""+exe+"\""),IntPtr.Zero,IntPtr.Zero,false,0x10,IntPtr.Zero,dir,ref startup,out info))
            throw new Exception("CreateProcess CTRL+C test: "+Marshal.GetLastWin32Error());
        CloseHandle(info.thread);
        using(Process owned=Process.GetProcessById(info.processId))
        {
            try
            {
                bool ready=false;
                for(int i=0;i<30 && !ready;i++){try{ready=Ask("www.ex",1).Answers==1;}catch(SocketException){Thread.Sleep(30);}}
                Check(ready,"CTRL+C test server ready in own hidden console");
                // Yalnızca oluşturduğumuz sürecin yeni konsoluna bağlanıp olay göndeririz.
                FreeConsole();
                if(!AttachConsole((uint)info.processId))throw new Exception("AttachConsole: "+Marshal.GetLastWin32Error());
                bool generated;
                try
                {
                    SetConsoleCtrlHandler(IntPtr.Zero,true);
                    IntPtr input=CreateFile("CONIN$",0xC0000000,3,IntPtr.Zero,3,0,IntPtr.Zero);
                    IntPtr output=CreateFile("CONOUT$",0x80000000,3,IntPtr.Zero,3,0,IntPtr.Zero);
                    try
                    {
                        Keys(input,"echo MerhaX\bba");Thread.Sleep(150);
                        Check(Ask("www.ex",1).Answers==1,"UDP answers while real console command partially typed");
                        Thread.Sleep(100);
                        string screen=Screen(output);
                        Check(screen.Contains(">echo Merhaba") && screen.Contains("DNS query from"),"typed input redrawn after DNS log / backspace");
                        Keys(input,"\r");Thread.Sleep(100);
                        Check(Screen(output).Contains("Merhaba"),"interactive echo command accepted");
                        Keys(input,"show ip\r");Thread.Sleep(100);
                        Check(Screen(output).Contains("127.0.0.3"),"interactive show ip accepted");
                    }
                    finally{CloseHandle(input);CloseHandle(output);}
                    generated=GenerateConsoleCtrlEvent(0,0);Thread.Sleep(100);
                }
                finally{FreeConsole();}
                bool exited=owned.WaitForExit(5000);
                uint exitCode;
                Check(generated && exited && GetExitCodeProcess(info.process,out exitCode) && exitCode==0,"real Windows CTRL+C event clean shutdown");
                using(Socket probe=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp))
                {probe.ExclusiveAddressUse=true;probe.Bind(new IPEndPoint(IPAddress.Parse("127.0.0.3"),port));}
                Check(true,"CTRL+C releases UDP endpoint");
            }
            finally{if(!owned.HasExited){owned.Kill();owned.WaitForExit();}CloseHandle(info.process);}
        }
    }
}
