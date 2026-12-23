
using System.Net.Sockets;
using System.Threading;
using System;
using System.IO;
using System.Net;
using System.Collections.Generic;

class DHCPServer
{
    class LeaseInfo
    {
        public string IP = string.Empty;
        public DateTime ExpiresAt;
    }
    static string serverIP = "127.0.0.2";
    static string poolStart = "127.0.0.100";
    static string poolEnd = "127.0.0.150";
    static int leaseSeconds = 3600;
    static int udpPort = 67;

    static Dictionary<string, LeaseInfo> leases =
    new Dictionary<string, LeaseInfo>();

    static readonly object leaseLock = new object();

    static void LoadConfig()
    {
        if (!File.Exists("DHCPServer.conf"))
        {
            Console.WriteLine("Config file not found!");
            return;
        }

        string[] lines = File.ReadAllLines("DHCPServer.conf");

        foreach (string line in lines)
        {
            string[] parts = line.Split('=');

            if (parts.Length != 2)
                continue;

            string key = parts[0].Trim();
            string value = parts[1].Trim();

            if (key == "ip")
                serverIP = value;

            if (key == "pool_start")
                poolStart = value;

            if (key == "pool_end")
                poolEnd = value;

            if (key == "lease_seconds")
                leaseSeconds = int.Parse(value);

            if (key == "udp_port")
                udpPort = int.Parse(value);
        }
    }

    static void ShowIP()
    {
        Console.WriteLine(serverIP);
    }
    static void RemoveExpiredLeases()
    {
        lock (leaseLock)
        {
            List<string> expiredClients = new List<string>();

            foreach (var lease in leases)
            {
                if (DateTime.UtcNow >= lease.Value.ExpiresAt)
                {
                    expiredClients.Add(lease.Key);
                }
            }

            foreach (string mac in expiredClients)
            {
                Console.WriteLine(
                    "Lease expired: " + mac +
                    " -> " + leases[mac].IP
                );

                leases.Remove(mac);
            }
        }
    }

    static void LeaseCleanupLoop()
    {
        while (true)
        {
            Thread.Sleep(5000);
            RemoveExpiredLeases();
        }
    }

    static void ShowLeases()
    {
        RemoveExpiredLeases();

        lock (leaseLock)
        {
            Console.WriteLine("DHCP Leases:");

            if (leases.Count == 0)
            {
                Console.WriteLine("No active leases.");
                return;
            }

            foreach (var lease in leases)
            {
                TimeSpan remaining =
                    lease.Value.ExpiresAt - DateTime.UtcNow;

                Console.WriteLine(
                    lease.Key + " -> " +
                    lease.Value.IP +
                    " | Remaining: " +
                    Math.Max(0, (int)remaining.TotalSeconds) +
                    " seconds"
                );
            }
        }
    }

    static void ListenUdp()
    {
        UdpClient udp = null;

        try
        {
            IPEndPoint localEndPoint = new IPEndPoint(
                IPAddress.Parse(serverIP), udpPort
            );

            udp = new UdpClient(localEndPoint);

            Console.WriteLine(
                "UDP listening on " + serverIP + ":" + udpPort
            );

            while (true)
            {
                IPEndPoint remoteEndPoint =
                    new IPEndPoint(IPAddress.Any, 0);

                byte[] data = udp.Receive(ref remoteEndPoint);

                Console.WriteLine(
                    "UDP packet received from " +
                    remoteEndPoint.Address + ":" +
                    remoteEndPoint.Port
                );

                ProcessDhcpPacket(data, remoteEndPoint, udp);
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine("UDP Error: " + ex.Message);
        }
        finally
        {
            if (udp != null)
                udp.Close();
        }
    }


    static uint IpToNumber(string ip)
    {
        byte[] b = IPAddress.Parse(ip).GetAddressBytes();

        return ((uint)b[0] << 24) |
               ((uint)b[1] << 16) |
               ((uint)b[2] << 8) |
               b[3];
    }

    static string NumberToIp(uint number)
    {
        byte[] b = new byte[4];

        b[0] = (byte)(number >> 24);
        b[1] = (byte)(number >> 16);
        b[2] = (byte)(number >> 8);
        b[3] = (byte)number;

        return new IPAddress(b).ToString();
    }

    static string GetFreeIP()
    {
        RemoveExpiredLeases();

        uint start = IpToNumber(poolStart);
        uint end = IpToNumber(poolEnd);

        lock (leaseLock)
        {
            for (uint i = start; i <= end; i++)
            {
                string candidate = NumberToIp(i);

                bool isUsed = false;

                foreach (var lease in leases.Values)
                {
                    if (lease.IP == candidate)
                    {
                        isUsed = true;
                        break;
                    }
                }

                if (!isUsed)
                {
                    return candidate;
                }
            }
        }

        return null;
    }


    static byte[] BuildDhcpOffer(byte[] request, string offeredIP)
    {
        byte[] reply = new byte[300];

        // BOOTP reply
        reply[0] = 2;
        reply[1] = request[1];
        reply[2] = request[2];
        reply[3] = request[3];

        // Transaction ID
        Array.Copy(request, 4, reply, 4, 4);

        // Flags
        Array.Copy(request, 10, reply, 10, 2);

        // Your offered IP address
        byte[] ip = IPAddress.Parse(offeredIP).GetAddressBytes();
        Array.Copy(ip, 0, reply, 16, 4);

        // DHCP server IP
        byte[] server = IPAddress.Parse(serverIP).GetAddressBytes();
        Array.Copy(server, 0, reply, 20, 4);

        // Client hardware address
        Array.Copy(request, 28, reply, 28, 16);

        // DHCP magic cookie
        reply[236] = 99;
        reply[237] = 130;
        reply[238] = 83;
        reply[239] = 99;

        int p = 240;

        // Option 53: DHCP Message Type = OFFER
        reply[p++] = 53;
        reply[p++] = 1;
        reply[p++] = 2;

        // Option 54: DHCP Server Identifier
        reply[p++] = 54;
        reply[p++] = 4;
        Array.Copy(server, 0, reply, p, 4);
        p += 4;

        // Option 51: Lease Time
        reply[p++] = 51;
        reply[p++] = 4;

        reply[p++] = (byte)(leaseSeconds >> 24);
        reply[p++] = (byte)(leaseSeconds >> 16);
        reply[p++] = (byte)(leaseSeconds >> 8);
        reply[p++] = (byte)leaseSeconds;

        // Option 1: Subnet Mask
        reply[p++] = 1;
        reply[p++] = 4;
        reply[p++] = 255;
        reply[p++] = 255;
        reply[p++] = 255;
        reply[p++] = 0;

        // Option 3: Router
        reply[p++] = 3;
        reply[p++] = 4;
        reply[p++] = 127;
        reply[p++] = 0;
        reply[p++] = 0;
        reply[p++] = 1;

        // End option
        reply[p++] = 255;

        Array.Resize(ref reply, p);

        return reply;
    }


    static byte[] BuildDhcpAck(byte[] request, string offeredIP)
    {
        byte[] reply = BuildDhcpOffer(request, offeredIP);

        // Change DHCP message type from OFFER (2) to ACK (5)
        reply[242] = 5;

        return reply;
    }

    static byte[] BuildDhcpNak(byte[] request)
    {
        byte[] reply = new byte[300];

        reply[0] = 2;
        reply[1] = request[1];
        reply[2] = request[2];

        Array.Copy(request, 4, reply, 4, 4);
        Array.Copy(request, 28, reply, 28, 16);

        // DHCP magic cookie
        reply[236] = 99;
        reply[237] = 130;
        reply[238] = 83;
        reply[239] = 99;

        // DHCP message type: NAK
        reply[240] = 53;
        reply[241] = 1;
        reply[242] = 6;

        // Server identifier
        reply[243] = 54;
        reply[244] = 4;

        byte[] serverBytes =
            IPAddress.Parse(serverIP).GetAddressBytes();

        Array.Copy(serverBytes, 0, reply, 245, 4);

        reply[249] = 255;

        return reply;
    }

    static void ProcessDhcpPacket(
    byte[] data,
    IPEndPoint remoteEndPoint,
    UdpClient udp)
    {
        // DHCP packet must contain at least 240 bytes
        if (data.Length < 240)
        {
            Console.WriteLine("Invalid DHCP packet: too short.");
            return;
        }

        // Check DHCP magic cookie
        if (data[236] != 99 ||
            data[237] != 130 ||
            data[238] != 83 ||
            data[239] != 99)
        {
            Console.WriteLine("Invalid DHCP magic cookie.");
            return;
        }

        // Read client hardware address
        int macLength = data[2];

        if (macLength < 1 || macLength > 16)
        {
            Console.WriteLine("Invalid MAC address length.");
            return;
        }

        string macAddress =
            BitConverter.ToString(data, 28, macLength)
            .Replace("-", ":");

        // Find DHCP message type (option 53)
        int messageType = 0;
        int index = 240;

        string requestedIP = null;
        string requestedServer = null;

        while (index < data.Length)
        {
            byte option = data[index++];

            // End option
            if (option == 255)
                break;

            // Padding option
            if (option == 0)
                continue;

            if (index >= data.Length)
                break;

            int length = data[index++];

            if (index + length > data.Length)
            {
                Console.WriteLine("Invalid DHCP option.");
                return;
            }

            if (option == 53 && length == 1)
            {
                messageType = data[index];
            }

            if (option == 50 && length == 4)
            {
                requestedIP = new IPAddress(
                    new byte[] {
            data[index],
            data[index + 1],
            data[index + 2],
            data[index + 3]
                    }
                ).ToString();
            }

            if (option == 54 && length == 4)
            {
                requestedServer = new IPAddress(
                    new byte[] {
            data[index],
            data[index + 1],
            data[index + 2],
            data[index + 3]
                    }
                ).ToString();
            }

            index += length;
        }

        string messageName = "UNKNOWN";

        switch (messageType)
        {
            case 1:
                messageName = "DHCPDISCOVER";
                break;

            case 2:
                messageName = "DHCPOFFER";
                break;

            case 3:
                messageName = "DHCPREQUEST";
                break;

            case 4:
                messageName = "DHCPDECLINE";
                break;

            case 5:
                messageName = "DHCPACK";
                break;

            case 6:
                messageName = "DHCPNAK";
                break;

            case 7:
                messageName = "DHCPRELEASE";
                break;

            case 8:
                messageName = "DHCPINFORM";
                break;
        }



        if (messageType == 1)
        {
            Console.WriteLine("DHCPDISCOVER from " + macAddress);

            RemoveExpiredLeases();

            string offeredIP;

            lock (leaseLock)
            {
                LeaseInfo existingLease;

                if (leases.TryGetValue(macAddress, out existingLease))
                {
                    offeredIP = existingLease.IP;

                    Console.WriteLine(
                        "Existing IP reused: " + offeredIP
                    );
                }
                else
                {
                    offeredIP = GetFreeIP();
                }
            }

            if (offeredIP == null)
            {
                Console.WriteLine("No free IP addresses available.");
                return;
            }

            lock (leaseLock)
            {
                if (!leases.ContainsKey(macAddress))
                {
                    leases[macAddress] = new LeaseInfo
                    {
                        IP = offeredIP,
                        ExpiresAt = DateTime.UtcNow.AddSeconds(60)
                    };
                }
            }

            byte[] offer = BuildDhcpOffer(data, offeredIP);

            IPEndPoint clientEndPoint =
                new IPEndPoint(remoteEndPoint.Address, 68);

            udp.Send(offer, offer.Length, clientEndPoint);

            Console.WriteLine(
                "DHCPOFFER " + offeredIP + " sent to " + macAddress
            );
        }
        else if (messageType == 3)
        {
            Console.WriteLine("DHCPREQUEST from " + macAddress);

            string clientIP;

            if (requestedIP == null)
            {
                clientIP = new IPAddress(
                    new byte[] { data[12], data[13], data[14], data[15] }
                ).ToString();
            }
            else
            {
                clientIP = requestedIP;
            }

            if (requestedServer != null &&
    requestedServer != serverIP)
            {
                Console.WriteLine("Request belongs to another DHCP server.");
                return;
            }

            RemoveExpiredLeases();

            bool isReserved = false;

            lock (leaseLock)
            {
                LeaseInfo reservedLease;

                if (leases.TryGetValue(macAddress, out reservedLease) &&
                    reservedLease.IP == clientIP &&
                    reservedLease.ExpiresAt > DateTime.UtcNow)
                {
                    reservedLease.ExpiresAt =
                        DateTime.UtcNow.AddSeconds(leaseSeconds);

                    isReserved = true;
                }
            }
            if (isReserved)
            {
                byte[] ack = BuildDhcpAck(data, clientIP);

                IPEndPoint clientEndPoint =
                    new IPEndPoint(remoteEndPoint.Address, 68);

                udp.Send(ack, ack.Length, clientEndPoint);

                Console.WriteLine(
                    "DHCPACK " + clientIP + " sent to " + macAddress
                );
            }
            else
            {
                byte[] nak = BuildDhcpNak(data);

                IPEndPoint clientEndPoint =
                    new IPEndPoint(remoteEndPoint.Address, 68);

                udp.Send(nak, nak.Length, clientEndPoint);

                Console.WriteLine(
                    "DHCPNAK sent to " + macAddress
                );
            }
        }
        else if (messageType == 7)
        {
            Console.WriteLine("DHCPRELEASE from " + macAddress);

            bool removed;

            lock (leaseLock)
            {
                removed = leases.Remove(macAddress);
            }

            if (removed)
            {
                Console.WriteLine("IP address released.");
            }
            else
            {
                Console.WriteLine("No lease found for this client.");
            }
        }
        else
        {
            Console.WriteLine(
                messageName + " from " + macAddress
            );
        }


    }


    static void Main(string[] args)
    {
        LoadConfig();

        if (args.Length > 0)
        {
            IPAddress parsedIP;

            if (IPAddress.TryParse(args[0], out parsedIP) &&
                parsedIP.AddressFamily == AddressFamily.InterNetwork &&
                IPAddress.IsLoopback(parsedIP))
            {
                serverIP = parsedIP.ToString();
            }
            else
            {
                Console.WriteLine("Invalid IP address.");
                return;
            }
        }

        Thread listenerThread = new Thread(ListenUdp);
        listenerThread.IsBackground = true;
        listenerThread.Start();
        Thread cleanupThread = new Thread(LeaseCleanupLoop);
        cleanupThread.IsBackground = true;
        cleanupThread.Start();

        Console.WriteLine(
            "DHCP Server started on " +
            serverIP + " (UDP " + udpPort + ")"
        );

        Console.WriteLine(
            "IP Pool: " + poolStart + " - " + poolEnd
        );

        string command;

        while (true)
        {
            Console.Write("> ");
            command = Console.ReadLine();

            if (command == null)
                break;

            command = command.Trim();

            if (command == "show ip")
            {
                ShowIP();
            }
            else if (command.StartsWith("echo "))
            {
                Console.WriteLine(command.Substring(5));
            }
            else if (command == "show leases")
            {
                ShowLeases();
            }
            else if (command == "exit" || command == "quit")
            {
                Console.WriteLine("DHCP Server stopped.");
                break;
            }
            else
            {
                Console.WriteLine("Unknown command.");
            }
        }
    }
}
