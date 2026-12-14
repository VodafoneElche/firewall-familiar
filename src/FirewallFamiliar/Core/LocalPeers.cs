using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace FirewallFamiliar.Core;

/// <summary>
/// ¿Quién es esa dirección de la red de casa? Este mismo PC (su propia IP o 127.0.0.1) o uno de los
/// ordenadores de la familia (por su MAC, en la tabla ARP de Windows). Sirve para no tomar por
/// ataque la revisión de la red que hace el firewall de otro PC de casa, ni el tráfico del propio PC.
/// </summary>
public static class LocalPeers
{
    private static readonly object Lock = new();
    private static HashSet<IPAddress> _own = new();
    private static Dictionary<IPAddress, string> _arp = new();
    private static DateTime _ownAt = DateTime.MinValue, _arpAt = DateTime.MinValue;

    /// <summary>Es este mismo PC: 127.0.0.1 o una de sus propias direcciones.</summary>
    public static bool IsThisPc(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        lock (Lock)
        {
            if (DateTime.UtcNow - _ownAt > TimeSpan.FromSeconds(60))
            {
                var own = new HashSet<IPAddress>();
                try
                {
                    foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
                        foreach (var a in n.GetIPProperties().UnicastAddresses) own.Add(a.Address);
                }
                catch { }
                _own = own;
                _ownAt = DateTime.UtcNow;
            }
            return _own.Contains(ip);
        }
    }

    /// <summary>Nombre del ordenador de la familia que tiene esa IP ahora mismo, o null.</summary>
    public static string? FamilyPc(IPAddress ip)
    {
        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return null;
        string? mac;
        lock (Lock)
        {
            if (DateTime.UtcNow - _arpAt > TimeSpan.FromSeconds(30))
            {
                _arp = ReadArp();
                _arpAt = DateTime.UtcNow;
            }
            _arp.TryGetValue(ip, out mac);
            // La copia de la tabla puede ser de antes de que llegara ese PC (pasó el 2/12): se vuelve a leer
            if ((mac == null || Family.Lookup(mac) == null) && DateTime.UtcNow - _arpAt > TimeSpan.FromSeconds(2))
            {
                _arp = ReadArp();
                _arpAt = DateTime.UtcNow;
                _arp.TryGetValue(ip, out mac);
            }
        }
        // Si el otro PC solo ha llamado (y se le ha bloqueado), Windows aún no sabe su MAC:
        // se le pregunta directamente (una consulta ARP, solo en la red local)
        if (mac == null && IpInfo.Special(ip) != null && !IPAddress.IsLoopback(ip))
        {
            mac = AskMac(ip);
            if (mac != null) lock (Lock) _arp[ip] = mac;
        }
        return mac != null && Family.Lookup(mac) is { } f && Family.IsPc(f.Kind) ? f.Name : null;
    }

    [DllImport("iphlpapi.dll")]
    private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref int physAddrLen);

    private static string? AskMac(IPAddress ip)
    {
        try
        {
            var mac = new byte[6];
            int len = mac.Length;
            if (SendARP(BitConverter.ToUInt32(ip.GetAddressBytes(), 0), 0, mac, ref len) != 0 || len != 6) return null;
            return string.Join("-", mac.Select(x => x.ToString("X2")));
        }
        catch { return null; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibIpNetRow
    {
        public int Index;
        public int PhysAddrLen;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)] public byte[] PhysAddr;
        public uint Addr;
        public int Type; // 2 = no válida, 3 = dinámica, 4 = fija
    }

    [DllImport("iphlpapi.dll")]
    private static extern int GetIpNetTable(IntPtr table, ref int size, bool order);

    private static Dictionary<IPAddress, string> ReadArp()
    {
        var map = new Dictionary<IPAddress, string>();
        try
        {
            int size = 0;
            GetIpNetTable(IntPtr.Zero, ref size, false);
            if (size <= 0) return map;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                if (GetIpNetTable(buf, ref size, false) != 0) return map;
                int n = Marshal.ReadInt32(buf);
                int rowSize = Marshal.SizeOf<MibIpNetRow>();
                for (int i = 0; i < n; i++)
                {
                    var row = Marshal.PtrToStructure<MibIpNetRow>(buf + 4 + i * rowSize);
                    if (row.Type == 2 || row.PhysAddrLen != 6) continue;
                    map[new IPAddress(row.Addr)] = string.Join("-", row.PhysAddr.Take(6).Select(x => x.ToString("X2")));
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        catch { }
        return map;
    }
}
