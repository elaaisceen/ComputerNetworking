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

    const int TELNET_SE   = 240; // Subnegotiation End
    const int TELNET_SB   = 250; // Subnegotiation Begin
    const int TELNET_WILL = 251;
    const int TELNET_WONT = 252;
    const int TELNET_DO   = 253;
    const int TELNET_DONT = 254;
    const int TELNET_IAC  = 255;

    const int OPT_ECHO    = 1;   // RFC 857 ECHO

    static void Send(NetworkStream s, string m)
    {
        byte[] b = Encoding.ASCII.GetBytes(m);
        s.Write(b, 0, b.Length);
    }

    static void SendIac(NetworkStream s, int cmd, int opt)
    {
        s.Write(new byte[] { (byte)TELNET_IAC, (byte)cmd, (byte)opt }, 0, 3);
    }

    static void Client(TcpClient c)
    {
        string remote = c.Client.RemoteEndPoint.ToString();
        Console.WriteLine("Accepted {0} on {1}:{2}", remote, ip, port);
        try
        {
            NetworkStream s = c.GetStream();
            bool serverEcho = false;            // RFC 857: varsayılan yankı kapalı
            bool[] wontSent = new bool[256];    // ECHO dışı DO <opt> için tekrarlı WONT önleme
            bool[] dontSent = new bool[256];    // WILL <opt> için tekrarlı DONT önleme
            bool lastWasCr = false;

            Send(s, ">");
            StringBuilder sb = new StringBuilder();
            int b;
            while ((b = s.ReadByte()) != -1)
            {
                if (b == TELNET_IAC)
                {
                    int cmd = s.ReadByte();
                    if (cmd == -1) break;

                    if (cmd == TELNET_IAC)
                    {
                        // IAC IAC kaçış dizisi: komuta karıştırmadan temizle
                        continue;
                    }
                    else if (cmd == TELNET_DO || cmd == TELNET_DONT || cmd == TELNET_WILL || cmd == TELNET_WONT)
                    {
                        int opt = s.ReadByte();
                        if (opt == -1) break;

                        if (cmd == TELNET_DO)
                        {
                            if (opt == OPT_ECHO)
                            {
                                if (!serverEcho)
                                {
                                    serverEcho = true;
                                    SendIac(s, TELNET_WILL, OPT_ECHO);
                                }
                            }
                            else if (!wontSent[opt])
                            {
                                wontSent[opt] = true;
                                SendIac(s, TELNET_WONT, opt);
                            }
                        }
                        else if (cmd == TELNET_DONT)
                        {
                            if (opt == OPT_ECHO)
                            {
                                if (serverEcho)
                                {
                                    serverEcho = false;
                                    SendIac(s, TELNET_WONT, OPT_ECHO);
                                }
                            }
                        }
                        else if (cmd == TELNET_WILL)
                        {
                            if (!dontSent[opt])
                            {
                                dontSent[opt] = true;
                                SendIac(s, TELNET_DONT, opt);
                            }
                        }
                        // TELNET_WONT için yanıt gerekmez (tüm istemci seçenekleri zaten kapalı)
                    }
                    else if (cmd == TELNET_SB)
                    {
                        // IAC SB ... IAC SE alt müzakere bloğunu temizle (IAC IAC kaçışını gözeterek)
                        bool inIac = false;
                        int x;
                        while ((x = s.ReadByte()) != -1)
                        {
                            if (inIac)
                            {
                                if (x == TELNET_SE) break;
                                inIac = false;
                            }
                            else if (x == TELNET_IAC)
                            {
                                inIac = true;
                            }
                        }
                        if (x == -1) break;
                    }
                    continue;
                }

                if (b == 13 || b == 10)                         // Enter (CR veya tekil LF)
                {
                    if (b == 10 && lastWasCr)
                    {
                        lastWasCr = false;                      // CR LF'nin LF kısmı
                        continue;
                    }
                    lastWasCr = (b == 13);

                    if (serverEcho) Send(s, "\r\n");
                    string line = sb.ToString().Trim();
                    sb.Length = 0;
                    Console.WriteLine("[{0}] TELNET ({1}): {2}", ip, remote, line);
                    string res = Run(line);
                    if (res == null)
                    {
                        Send(s, "Bye\r\n");
                        if (b == 13 && s.DataAvailable) s.ReadByte();
                        break;
                    }
                    if (res != "") Send(s, res + "\r\n");
                    Send(s, ">");
                }
                else if (b == 0)
                {
                    lastWasCr = false;                          // NVT CR NUL ve NUL yok sayılır
                }
                else if (b == 8 || b == 127)                    // Backspace / DEL
                {
                    lastWasCr = false;
                    if (sb.Length > 0)
                    {
                        sb.Length--;
                        if (serverEcho) Send(s, "\b \b");
                    }
                }
                else if (b >= 32 && b < 127)                    // yazdırılabilir karakter
                {
                    lastWasCr = false;
                    sb.Append((char)b);
                    if (serverEcho) s.WriteByte((byte)b);       // yalnızca serverEcho etkinse yankıla
                }
                else
                {
                    lastWasCr = false;
                }
            }
        }
        catch (IOException) { }
        catch (SocketException) { }
        finally
        {
            c.Close();
        }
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
