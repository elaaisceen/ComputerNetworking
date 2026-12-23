
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

class HTTPServer
{
    static string ip = "127.0.0.4";
    static int port = 80;
    static string root = "www";
    static string index = "index.html";

    static TcpListener listener;
    static Thread networkThread;
    static volatile bool running = false;

    static void Main(string[] args)
    {
        try
        {
            LoadConfig();

            if (args.Length > 0)
                ip = args[0];

            ValidateConfig();
            StartServer();

            Console.WriteLine("HTTPServer baslatildi.");
            Console.WriteLine("IP: " + ip);
            Console.WriteLine("TCP port: " + port);
            Console.WriteLine("Root: " + root);
            Console.WriteLine("Index: " + index);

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
        if (!File.Exists("HTTPServer.conf"))
            return;

        string[] lines =
            File.ReadAllLines("HTTPServer.conf");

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
            else if (key == "port")
                port = int.Parse(value);
            else if (key == "root")
                root = value;
            else if (key == "index")
                index = value;
        }
    }

    static void ValidateConfig()
    {
        IPAddress address;

        if (!IPAddress.TryParse(ip, out address) ||
            address.AddressFamily != AddressFamily.InterNetwork ||
            !IPAddress.IsLoopback(address))
        {
            throw new Exception("Gecersiz IP adresi.");
        }

        if (port < 1 || port > 65535)
            throw new Exception("Gecersiz port.");

        if (root == "" || !Directory.Exists(root))
            throw new Exception("Root dizini bulunamadi.");

        if (index == "" || index == "." || index == ".." ||
            index.IndexOfAny(new char[] { '/', '\\', ':' }) >= 0)
            throw new Exception("Gecersiz index dosyasi.");
    }

    static void StartServer()
    {
        listener = new TcpListener(
            IPAddress.Parse(ip), port
        );

        listener.Start();

        running = true;

        networkThread = new Thread(NetworkLoop);
        networkThread.IsBackground = true;
        networkThread.Start();
    }

    static void NetworkLoop()
    {
        try
        {
            while (running)
            {
                if (!listener.Pending())
                {
                    Thread.Sleep(50);
                    continue;
                }

                using (TcpClient client =
                    listener.AcceptTcpClient())
                {
                    try
                    {
                        client.ReceiveTimeout = 3000;
                        client.SendTimeout = 3000;

                        HandleClient(client);
                    }
                    catch (Exception ex)
                    {
                        if (running)
                            Console.WriteLine(
                                "Client hatasi: " + ex.Message
                            );
                    }
                }
            }
        }
        catch (Exception ex)
        {
            if (running)
                Console.WriteLine("TCP hatasi: " + ex.Message);
        }
    }

    static void HandleClient(TcpClient client)
    {
        string remote =
            client.Client.RemoteEndPoint.ToString();

        using (NetworkStream stream = client.GetStream())
        using (StreamReader reader =
            new StreamReader(stream, Encoding.ASCII,
                             false, 1024, true))
        {
            string requestLine = reader.ReadLine();

            if (requestLine == null)
                return;

            string[] parts = requestLine.Split(' ');

            bool isHead =
                parts.Length > 0 && parts[0] == "HEAD";

            if (parts.Length != 3 ||
                requestLine.Length > 8192 ||
                !parts[1].StartsWith("/") ||
                (parts[2] != "HTTP/1.0" &&
                 parts[2] != "HTTP/1.1"))
            {
                SendError(stream, 400, "Bad Request", isHead);
                Console.WriteLine(
                    "HTTP invalid request from " +
                    remote + " -> 400"
                );
                return;
            }

            string method = parts[0];
            string target = parts[1];

            bool hostFound = false;
            int headerCount = 0;

            while (true)
            {
                string header = reader.ReadLine();

                if (header == "")
                    break;

                if (header == null ||
                    header.Length > 8192 ||
                    header.IndexOf(':') <= 0 ||
                    ++headerCount > 100)
                {
                    SendError(stream, 400, "Bad Request", isHead);
                    Console.WriteLine(
                        "HTTP invalid headers -> 400"
                    );
                    return;
                }

                if (header.StartsWith(
                    "Host:", StringComparison.OrdinalIgnoreCase) &&
                    header.Substring(5).Trim() != "")
                {
                    hostFound = true;
                }
            }

            if (parts[2] == "HTTP/1.1" && !hostFound)
            {
                SendError(stream, 400, "Bad Request", isHead);
                Console.WriteLine("HTTP missing Host -> 400");
                return;
            }

            if (method != "GET" && method != "HEAD")
            {
                byte[] errorBody = Encoding.UTF8.GetBytes(
                    "405 Method Not Allowed"
                );

                SendResponse(
                    stream, 405, "Method Not Allowed",
                    "text/plain; charset=utf-8",
                    errorBody, false
                );

                Console.WriteLine(
                    "HTTP " + method + " " + target +
                    " from " + remote + " -> 405"
                );
                return;
            }

            string filePath;

            if (!TryGetFilePath(target, out filePath))
            {
                SendError(stream, 400, "Bad Request", isHead);

                Console.WriteLine(
                    "HTTP " + method + " " + target +
                    " from " + remote + " -> 400"
                );

                return;
            }

            if (!File.Exists(filePath))
            {
                SendError(stream, 404, "Not Found", isHead);

                Console.WriteLine(
                    "HTTP " + method + " " + target +
                    " from " + remote + " -> 404"
                );

                return;
            }

            byte[] body = File.ReadAllBytes(filePath);
            string contentType = GetContentType(filePath);

            SendResponse(
                stream, 200, "OK",
                contentType, body, isHead
            );

            Console.WriteLine(
                "HTTP " + method + " " + target +
                " from " + remote +
                " -> 200 (" + body.Length + " bytes)"
            );

            Console.Write("> ");
        }
    }

    static bool TryGetFilePath(
        string target, out string filePath)
    {
        filePath = null;

        try
        {
            string path = target.Split('?')[0];
            path = Uri.UnescapeDataString(path);

            if (!path.StartsWith("/") ||
                path.IndexOfAny(
                    new char[] { '\\', ':', '\0' }) >= 0)
            {
                return false;
            }

            if (path == "/")
                path = "/" + index;

            string rootPath = Path.GetFullPath(root);

            string[] segments = path.Split(
                new char[] { '/' },
                StringSplitOptions.RemoveEmptyEntries
            );

            string currentPath = rootPath;

            foreach (string segment in segments)
            {
                if (segment == "." || segment == ".." ||
                    segment.EndsWith(".") ||
                    segment.EndsWith(" ") ||
                    segment.IndexOfAny(
                        Path.GetInvalidFileNameChars()) >= 0)
                {
                    return false;
                }

                currentPath = Path.Combine(
                    currentPath, segment
                );

                if (File.Exists(currentPath) ||
                    Directory.Exists(currentPath))
                {
                    FileAttributes attributes =
                        File.GetAttributes(currentPath);

                    if ((attributes &
                        FileAttributes.ReparsePoint) != 0)
                    {
                        return false;
                    }
                }
            }

            filePath = Path.GetFullPath(currentPath);

            string safeRoot = rootPath.TrimEnd(
                Path.DirectorySeparatorChar,
                Path.AltDirectorySeparatorChar
            ) + Path.DirectorySeparatorChar;

            return filePath.StartsWith(
                safeRoot, StringComparison.Ordinal
            );
        }
        catch
        {
            return false;
        }
    }

    static string GetContentType(string filePath)
    {
        string ext =
            Path.GetExtension(filePath).ToLower();

        switch (ext)
        {
            case ".html":
            case ".htm":
                return "text/html; charset=utf-8";

            case ".jpg":
            case ".jpeg":
                return "image/jpeg";

            case ".png":
                return "image/png";

            case ".gif":
                return "image/gif";

            case ".svg":
                return "image/svg+xml";

            case ".css":
                return "text/css; charset=utf-8";

            case ".js":
                return "application/javascript";

            case ".txt":
                return "text/plain; charset=utf-8";

            case ".ico":
                return "image/x-icon";

            default:
                return "application/octet-stream";
        }
    }

    static void SendError(
        NetworkStream stream,
        int statusCode,
        string reason,
        bool isHead)
    {
        string html =
            "<html><body><h1>" +
            statusCode + " " + reason +
            "</h1></body></html>";

        byte[] body = Encoding.UTF8.GetBytes(html);

        SendResponse(
            stream, statusCode, reason,
            "text/html; charset=utf-8", body, isHead
        );
    }

    static void SendResponse(
        NetworkStream stream,
        int statusCode,
        string reason,
        string contentType,
        byte[] body,
        bool isHead)
    {
        string headers =
            "HTTP/1.1 " + statusCode +
            " " + reason + "\r\n" +
            "Content-Type: " + contentType + "\r\n" +
            "Content-Length: " + body.Length + "\r\n" +
            "Connection: close\r\n";

        if (statusCode == 405)
            headers += "Allow: GET, HEAD\r\n";

        headers += "\r\n";

        byte[] headerBytes =
            Encoding.ASCII.GetBytes(headers);

        stream.Write(
            headerBytes, 0, headerBytes.Length
        );

        if (!isHead)
        {
            stream.Write(body, 0, body.Length);
        }

        stream.Flush();
    }

    static void StopServer()
    {
        running = false;

        if (listener != null)
            listener.Stop();

        if (networkThread != null &&
            networkThread.IsAlive)
        {
            networkThread.Join(1000);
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
            else if (command.StartsWith("echo "))
            {
                Console.WriteLine(command.Substring(5));
            }
            else if (command == "exit" ||
                     command == "quit")
            {
                Console.WriteLine(
                    "HTTPServer kapatiliyor..."
                );

                break;
            }
            else if (command != "")
            {
                Console.WriteLine("Bilinmeyen komut.");
            }
        }
    }
}
