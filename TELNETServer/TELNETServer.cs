using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

class TELNETServer
{
    static string ip = "127.0.0.1";   // varsayılan; conf ve argümanla değişir
    static int port = 23;

    static void Main(string[] args)
    {
        LoadConf("TELNETServer.conf");          // 1) conf
        if (args.Length > 0) ip = args[0];      // 2) argüman conf'u ezer

        TcpListener l = new TcpListener(IPAddress.Parse(ip), port);
        l.Start();
        Console.WriteLine("TELNET listening on {0}:{1}", ip, port);

        Thread t = new Thread(delegate() { AcceptLoop(l); });
        t.IsBackground = true;
        t.Start();

        while (true)                             // sunucunun kendi konsolu
        {
            Console.Write(">");
            string line = Console.ReadLine();
            if (line == null) break;
            string res = Run(line.Trim());
            if (res == null) break;              // exit/quit
            if (res != "") Console.WriteLine(res);
        }
    }

    // Host komutları: hem konsol hem TELNET bunu kullanır. null = çık
    static string Run(string cmd)
    {
        if (cmd == "show ip") return ip;
        if (cmd.StartsWith("echo ")) return cmd.Substring(5);
        if (cmd == "exit" || cmd == "quit") return null;
        return cmd == "" ? "" : "Unknown command";
    }

    static void AcceptLoop(TcpListener l)
    {
        while (true)
        {
            TcpClient c = l.AcceptTcpClient();
            Thread t = new Thread(delegate() { Client(c); });
            t.IsBackground = true;
            t.Start();
        }
    }

    static void Send(NetworkStream s, string m)
    {
        byte[] b = Encoding.ASCII.GetBytes(m);
        s.Write(b, 0, b.Length);
    }

    static void Client(TcpClient c)
    {
        string remote = c.Client.RemoteEndPoint.ToString();
        Console.WriteLine("Accepted {0} on {1}:{2}", remote, ip, port);
        try
        {
            NetworkStream s = c.GetStream();
            s.Write(new byte[] { 255, 251, 1, 255, 251, 3 }, 0, 6); // IAC WILL ECHO, WILL SGA
            Send(s, ">");
            StringBuilder sb = new StringBuilder();
            int b;
            while ((b = s.ReadByte()) != -1)
            {
                if (b == 255)                                   // IAC
                {
                    int cmd = s.ReadByte();
                    if (cmd >= 251 && cmd <= 254) s.ReadByte(); // WILL/WONT/DO/DONT + option
                    else if (cmd == 250)                        // SB ... IAC SE
                    {
                        int p = 0, x;
                        while ((x = s.ReadByte()) != -1)
                        {
                            if (p == 255 && x == 240) break;
                            p = x;
                        }
                    }
                    continue;
                }
                if (b == 13)                                    // Enter (CR)
                {
                    Send(s, "\r\n");
                    string line = sb.ToString().Trim();
                    sb.Length = 0;
                    Console.WriteLine("[{0}] TELNET ({1}): {2}", ip, remote, line);
                    string res = Run(line);
                    if (res == null) { Send(s, "Bye\r\n"); break; }
                    if (res != "") Send(s, res + "\r\n");
                    Send(s, ">");
                }
                else if (b == 8 || b == 127)                    // Backspace
                {
                    if (sb.Length > 0) { sb.Length--; Send(s, "\b \b"); }
                }
                else if (b >= 32 && b < 127)                    // yazdırılabilir karakter
                {
                    sb.Append((char)b);
                    s.WriteByte((byte)b);                       // yankı (ECHO)
                }
                // LF ve NUL yok sayılır
            }
        }
        catch (IOException) { }
        c.Close();
    }

    static void LoadConf(string path)
    {
        if (!File.Exists(path)) return;
        foreach (string raw in File.ReadAllLines(path))
        {
            string l = raw.Trim();
            if (l.Length == 0 || l.StartsWith("#")) continue;
            int i = l.IndexOf('=');
            if (i < 0) continue;
            string k = l.Substring(0, i).Trim().ToLower();
            string v = l.Substring(i + 1).Trim();
            if (k == "ip") ip = v;
            else if (k == "port") port = int.Parse(v);
        }
    }
}
