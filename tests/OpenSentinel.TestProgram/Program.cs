using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using OpenSentinel.TestProgram;

// Erzeugt kurzlebige Kinder und Enkel für die Integrationstests.
// Aufruf: root <Marker> <Anzahl>. Exitcodes: Wurzel 0, Kind 7, Enkel 9.
// Außerdem bekannte Zugriffe: activity <Ordner> <Registry-Testschlüssel> und write <Ordner>.
// Netzwerk nur über Loopback: net-server und net-client <TCPv4> <TCPv6> <UDPv4> <UDPv6> <DNS-Name>.
// Verkehr für den Paketmitschnitt: traffic <TCPv4> <UDPv4>.
// Gefälschte DNS-Antwort: fake-dns <Name> <PID des angeblich Anfragenden>.
// Ablauf für die Analyse, nur über Loopback und mit erzeugten Inhalten: chain <Ordner> <Port>.
// Eine Bibliothek laden: load-module <Pfad>.
// Die empfangenen Argumente als JSON festhalten: args <Datei> <Argumente …>.
switch (args[0])
{
    case "args":
        File.WriteAllText(args[1], System.Text.Json.JsonSerializer.Serialize(args[2..]));
        return 3;
    case "chain":
        return Chain(args[1], args[2]);
    case "chain-send":
        ChainSend(args[1], int.Parse(args[2], CultureInfo.InvariantCulture));
        return 0;
    case "load-module":
        NativeLibrary.Load(args[1]);
        Console.WriteLine("geladen");
        Console.ReadLine();
        return 0;
    case "activity":
        Activity(args[1], args[2]);
        return 0;
    case "write":
        WriteExactly(Path.Combine(args[1], "nachher.bin"), 2222);
        return 0;
    case "net-server":
        NetServer();
        return 0;
    case "net-client":
        NetClient([.. args[1..5].Select(port => int.Parse(port, CultureInfo.InvariantCulture))], args[5]);
        return 0;
    case "traffic":
        Exchange(Connect(IPAddress.Loopback, int.Parse(args[1], CultureInfo.InvariantCulture)));
        Datagrams(IPAddress.Loopback, int.Parse(args[2], CultureInfo.InvariantCulture));
        return 0;
    case "fake-dns":
        return FakeDnsEvent.Write(args[1], uint.Parse(args[2], CultureInfo.InvariantCulture));
}

var (role, marker, number) = (args[0], args[1], args[2]);

switch (role)
{
    case "root":
        var count = int.Parse(number, System.Globalization.CultureInfo.InvariantCulture);
        Parallel.For(0, count, new ParallelOptions { MaxDegreeOfParallelism = 16 }, i => Run("child", i.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        return 0;
    case "child":
        Run("leaf", number);
        return 7;
    default:
        return 9;
}

void Run(string childRole, string childNumber)
{
    // Das Kennwort dient dem Test der Schwärzung.
    using var process = Process.Start(Environment.ProcessPath!, [childRole, marker, childNumber, $"--password=geheim-{marker}"]);
    process.WaitForExit();
}

// Nach der Freigabe: alle Dateien des Ordners lesen, packen und von einem zweiten Prozess senden lassen.
// Ausgegeben wird dessen PID.
static int Chain(string folder, string port)
{
    Console.WriteLine("ready");
    Console.ReadLine();

    var contents = Directory.GetFiles(folder).Select(path => (Name: Path.GetFileName(path), Bytes: ReadCompletely(path))).ToList();
    var zip = Path.Combine(folder, "paket.zip");
    using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
    {
        foreach (var (name, bytes) in contents)
        {
            using var entry = archive.CreateEntry(name).Open();
            entry.Write(bytes);
        }
    }

    using var sender = Process.Start(Environment.ProcessPath!, ["chain-send", zip, port]);
    Console.WriteLine(sender.Id);
    sender.WaitForExit();
    // Offen bleiben, bis der Test die Prüfung des Programms abgewartet hat.
    Console.ReadLine();
    return sender.ExitCode;
}

static void ChainSend(string zip, int port)
{
    var content = ReadCompletely(zip);
    using var socket = Connect(IPAddress.Loopback, port);
    socket.Send(content);
    socket.Shutdown(SocketShutdown.Send);
    // Die Gegenseite schließt erst später, so lange läuft dieser Prozess.
    socket.Receive(new byte[1]);
}

// Ungepuffert und vollständig.
static byte[] ReadCompletely(string path)
{
    using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 0);
    var bytes = new byte[stream.Length];
    stream.ReadExactly(bytes);
    return bytes;
}

// Die Dateien zum Lesen, Umbenennen und Löschen legt der Test vorher an.
static void Activity(string folder, string testKey)
{
    string In(string name) => Path.Combine(folder, name);

    // Vor dem Start des Dienstes geöffnet; erst nach der Freigabe durch den Test wird weitergemacht.
    using var held = Open(In("held.bin"));
    using var heldKey = Registry.CurrentUser.CreateSubKey($@"{testKey}\held");
    Console.WriteLine("ready");
    Console.ReadLine();

    held.ReadExactly(new byte[1000]);
    WriteExactly(In("created.bin"), 12345);
    File.ReadAllBytes(In("read.bin"));
    Open(In("open.bin")).Dispose();
    File.Move(In("rename.bin"), In("renamed.bin"));
    File.Move(In("move.bin"), In(@"sub\moved.bin"));
    File.Copy(In("copy.bin"), In("copy2.bin"));
    File.SetAttributes(In("attr.bin"), FileAttributes.ReadOnly);
    File.SetAttributes(In("attr.bin"), FileAttributes.Normal);
    File.Delete(In("delete.bin"));
    using (var temporary = new FileStream(In("onclose.tmp"), FileMode.CreateNew, FileAccess.Write, FileShare.None, 0, FileOptions.DeleteOnClose))
    {
        temporary.Write(new byte[10]);
    }

    using (var created = Registry.CurrentUser.CreateSubKey($@"{testKey}\neu"))
    {
        created.SetValue("wert", 1);
        created.GetValue("wert");
        created.DeleteValue("wert");
    }

    Registry.CurrentUser.DeleteSubKey($@"{testKey}\neu");
    heldKey.SetValue("spaet", "x");

    static FileStream Open(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 0);
}

// Meldet die Ports und bedient Verbindungen, bis die Eingabe endet.
static void NetServer()
{
    IPAddress[] addresses = [IPAddress.Loopback, IPAddress.IPv6Loopback];
    var ports = new List<int>();
    foreach (var address in addresses)
    {
        var listener = new TcpListener(address, 0);
        listener.Start();
        ports.Add(((IPEndPoint)listener.LocalEndpoint).Port);
        new Thread(() =>
        {
            while (true)
            {
                var connection = listener.AcceptSocket();
                new Thread(() => Serve(connection)) { IsBackground = true }.Start();
            }
        })
        { IsBackground = true }.Start();
    }

    foreach (var address in addresses)
    {
        var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(address, 0));
        ports.Add(((IPEndPoint)socket.LocalEndPoint!).Port);
        new Thread(() =>
        {
            var buffer = new byte[2000];
            while (true)
            {
                EndPoint sender = new IPEndPoint(address, 0);
                socket.ReceiveFrom(buffer, ref sender);
                socket.SendTo(new byte[333], sender);
            }
        })
        { IsBackground = true }.Start();
    }

    Console.WriteLine(string.Join(' ', ports));
    Console.ReadLine();

    static void Serve(Socket connection)
    {
        using (connection)
        {
            ReceiveExactly(connection, 12345);
            connection.Send(new byte[54321]);
            // Erst schließen, wenn die Gegenseite fertig ist.
            connection.Receive(new byte[1]);
        }
    }
}

static void NetClient(int[] ports, string dnsName)
{
    // Vor dem Start des Dienstes geöffnet; erst nach der Freigabe durch den Test wird weitergemacht.
    var early = Connect(IPAddress.Loopback, ports[0]);
    Console.WriteLine("ready");
    Console.ReadLine();

    Exchange(early);
    Exchange(Connect(IPAddress.Loopback, ports[0]));
    Exchange(Connect(IPAddress.IPv6Loopback, ports[1]));
    Datagrams(IPAddress.Loopback, ports[2]);
    Datagrams(IPAddress.IPv6Loopback, ports[3]);

    // Ein gerade freigegebener Port: Dort lauscht niemand.
    var released = new TcpListener(IPAddress.Loopback, 0);
    released.Start();
    var refused = ((IPEndPoint)released.LocalEndpoint).Port;
    released.Stop();
    try
    {
        Connect(IPAddress.Loopback, refused).Dispose();
    }
    catch (SocketException exception) when (exception.SocketErrorCode == SocketError.ConnectionRefused)
    {
        Console.WriteLine(refused);
    }

    try
    {
        Dns.GetHostAddresses(dnsName);
    }
    catch (SocketException)
    {
        // Der Name existiert nicht.
    }

    Console.ReadLine();
}

static Socket Connect(IPAddress address, int port)
{
    var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
    socket.Connect(address, port);
    return socket;
}

static void Exchange(Socket socket)
{
    using (socket)
    {
        socket.Send(new byte[12345]);
        ReceiveExactly(socket, 54321);
        socket.Shutdown(SocketShutdown.Send);
        socket.Receive(new byte[1]);
    }
}

static void Datagrams(IPAddress address, int port)
{
    using var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
    socket.Connect(address, port);
    var buffer = new byte[2000];
    for (var i = 0; i < 5; i++)
    {
        socket.Send(new byte[777]);
        socket.Receive(buffer);
    }
}

static void ReceiveExactly(Socket socket, int length)
{
    using var stream = new NetworkStream(socket, ownsSocket: false);
    stream.ReadExactly(new byte[length]);
}

// Ungepuffert: genau ein Schreibvorgang mit genau dieser Länge.
static void WriteExactly(string path, int length)
{
    using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 0);
    stream.Write(new byte[length]);
}
