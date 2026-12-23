
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Collections.Generic;

class LogServer
{
    static string ip = "127.0.0.5";
    static int port = 5514;
    static int maxLogs = 100;

    static UdpClient udp;
    static Thread networkThread;
    static volatile bool running = false;

    static List<string> logs = new List<string>();
    static readonly object logsLock = new object();

    static void Main(string[] args)
    {
        try
        {
            LoadConfig();

            if (args.Length > 0)
            {
                ip = args[0];
            }

            ValidateConfig();
            StartServer();

            Console.WriteLine("LogServer baslatildi.");
            Console.WriteLine("IP: " + ip);
            Console.WriteLine("UDP port: " + port);
            Console.WriteLine("Max logs: " + maxLogs);

            CommandLoop();
        }
        catch (Exception ex)
        {
            Console.WriteLine("Hata: " + ex.Message);
        }
        finally
        {
            StopServer();
        }
    }

    static void LoadConfig()
    {
        if (!File.Exists("LogServer.conf"))
            return;

        string[] lines = File.ReadAllLines("LogServer.conf");

        foreach (string line in lines)
        {
            string text = line.Trim();

            if (text == "" || text.StartsWith("#"))
                continue;

            string[] parts = text.Split(new char[] { '=' }, 2);

            if (parts.Length != 2)
                continue;

            string key = parts[0].Trim().ToLower();
            string value = parts[1].Trim();

            if (key == "ip")
                ip = value;
            else if (key == "port")
                port = int.Parse(value);
            else if (key == "max_logs")
                maxLogs = int.Parse(value);
        }
    }

    static void ValidateConfig()
    {
        IPAddress address;

        if (!IPAddress.TryParse(ip, out address) ||
            address.AddressFamily != AddressFamily.InterNetwork ||
            !IPAddress.IsLoopback(address))
        {
            throw new Exception("Gecersiz loopback IP adresi.");
        }

        if (port < 1 || port > 65535)
        {
            throw new Exception("Gecersiz port.");
        }

        if (maxLogs < 1)
        {
            throw new Exception("Max logs pozitif olmalidir.");
        }
    }

    static void StartServer()
    {
        IPEndPoint localEndPoint =
            new IPEndPoint(IPAddress.Parse(ip), port);

        udp = new UdpClient(localEndPoint);

        udp.Client.ReceiveTimeout = 500;

        running = true;

        networkThread = new Thread(NetworkLoop);
        networkThread.IsBackground = true;
        networkThread.Start();
    }

    static void NetworkLoop()
    {
        while (running)
        {
            try
            {
                IPEndPoint sender =
                    new IPEndPoint(IPAddress.Any, 0);

                byte[] data = udp.Receive(ref sender);

                if (!running)
                    break;

                string message = Encoding.UTF8.GetString(data);

                SaveLog(sender, message);
            }
            catch (SocketException ex)
            {
                if (!running)
                    break;

                if (ex.SocketErrorCode == SocketError.TimedOut ||
                    ex.SocketErrorCode == SocketError.WouldBlock)
                {
                    continue;
                }

                Console.WriteLine("UDP hatasi: " + ex.Message);
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
        }
    }

    static void SaveLog(IPEndPoint sender, string message)
    {
        string timestamp =
            DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");

        string entry =
            "[" + timestamp + "] " +
            "host=" + sender.Address +
            " msg=" + message;

        lock (logsLock)
        {
            logs.Add(entry);

            while (logs.Count > maxLogs)
            {
                logs.RemoveAt(0);
            }
        }

        Console.WriteLine(entry);
        Console.Write("> ");
    }

    static void ShowLogs()
    {
        string[] savedLogs;

        lock (logsLock)
        {
            savedLogs = logs.ToArray();
        }

        if (savedLogs.Length == 0)
        {
            Console.WriteLine("Kayit bulunamadi.");
            return;
        }

        foreach (string entry in savedLogs)
        {
            Console.WriteLine(entry);
        }

        Console.WriteLine("Toplam kayit: " + savedLogs.Length);
    }

    static void StopServer()
    {
        running = false;

        if (networkThread != null && networkThread.IsAlive)
        {
            networkThread.Join(2000);
        }

        if (udp != null)
        {
            udp.Close();
        }
    }

    static void CommandLoop()
    {
        while (true)
        {
            Console.Write("> ");

            string command = Console.ReadLine();

            if (command == null)
                break;

            command = command.Trim();

            if (command == "show ip")
            {
                Console.WriteLine(ip);
            }
            else if (command == "show logs")
            {
                ShowLogs();
            }
            else if (command.StartsWith("echo "))
            {
                Console.WriteLine(command.Substring(5));
            }
            else if (command == "exit" || command == "quit")
            {
                Console.WriteLine("LogServer kapatiliyor...");
                break;
            }
            else if (command != "")
            {
                Console.WriteLine("Bilinmeyen komut.");
            }
        }
    }
}
