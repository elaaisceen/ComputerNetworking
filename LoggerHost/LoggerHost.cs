
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

class LoggerHost
{
    static string ip = "127.0.0.9";
    static string serverIp = "127.0.0.5";
    static int serverPort = 5514;

    static UdpClient udp;
    static IPEndPoint serverEndPoint;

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
            StartClient();

            Console.WriteLine("LoggerHost starting.");
            Console.WriteLine("IP: " + ip);
            Console.WriteLine(
                "LogServer: " + serverIp + ":" + serverPort
            );

            SendLog("LoggerHost (" + ip + ") starting.");

            CommandLoop();
        }
        catch (Exception ex)
        {
            Console.WriteLine("Hata: " + ex.Message);
        }
        finally
        {
            if (udp != null)
            {
                if (serverEndPoint != null)
                {
                    SendLog("LoggerHost (" + ip + ") exiting.");
                }

                udp.Close();
            }
        }
    }

    static void LoadConfig()
    {
        if (!File.Exists("LoggerHost.conf"))
            return;

        string[] lines =
            File.ReadAllLines("LoggerHost.conf");

        foreach (string line in lines)
        {
            string text = line.Trim();

            if (text == "" || text.StartsWith("#"))
                continue;

            string[] parts =
                text.Split(new char[] { '=' }, 2);

            if (parts.Length != 2)
                continue;

            string key = parts[0].Trim().ToLower();
            string value = parts[1].Trim();

            if (key == "ip")
                ip = value;
            else if (key == "server_ip")
                serverIp = value;
            else if (key == "server_port")
                serverPort = int.Parse(value);
        }
    }

    static bool IsValidIp(string value)
    {
        IPAddress address;

        return IPAddress.TryParse(value, out address) &&
               address.AddressFamily ==
                   AddressFamily.InterNetwork &&
               IPAddress.IsLoopback(address);
    }

    static void ValidateConfig()
    {
        if (!IsValidIp(ip))
            throw new Exception("Gecersiz host IP adresi.");

        if (!IsValidIp(serverIp))
            throw new Exception("Gecersiz server IP adresi.");

        if (serverPort < 1 || serverPort > 65535)
            throw new Exception("Gecersiz port.");
    }

    static void StartClient()
    {
        IPEndPoint localEndPoint =
            new IPEndPoint(IPAddress.Parse(ip), 0);

        udp = new UdpClient(localEndPoint);

        serverEndPoint =
            new IPEndPoint(
                IPAddress.Parse(serverIp),
                serverPort
            );
    }

    static bool SendLog(string message)
    {
        try
        {
            byte[] data = Encoding.UTF8.GetBytes(message);

            udp.Send(data, data.Length, serverEndPoint);

            return true;
        }
        catch (SocketException ex)
        {
            Console.WriteLine("UDP hatasi: " + ex.Message);
            return false;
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

            if (command == "")
                continue;

            if (command == "show ip")
            {
                SendLog("source=CONSOLE cmd=show_ip");

                Console.WriteLine(ip);
            }
            else if (command.StartsWith("echo "))
            {
                SendLog("source=CONSOLE cmd=" + command);

                Console.WriteLine(command.Substring(5));
            }
            else if (command.StartsWith("log "))
            {
                string message = command.Substring(4);

                if (SendLog("source=CONSOLE event=" + message))
                {
                    Console.WriteLine("Log sent.");
                }
            }
            else if (command == "log")
            {
                SendLog("source=CONSOLE cmd=log");

                Console.WriteLine("Kullanim: log <mesaj>");
            }
            else if (command == "exit" || command == "quit")
            {
                SendLog("source=CONSOLE cmd=" + command);

                Console.WriteLine("LoggerHost kapatiliyor...");
                break;
            }
            else
            {
                SendLog("source=CONSOLE unknown=" + command);

                Console.WriteLine("Bilinmeyen komut.");
            }
        }
    }
}
