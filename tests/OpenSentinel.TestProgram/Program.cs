using System.Diagnostics;
using Microsoft.Win32;

// Erzeugt kurzlebige Kinder und Enkel für die Integrationstests.
// Aufruf: root <Marker> <Anzahl>. Exitcodes: Wurzel 0, Kind 7, Enkel 9.
// Außerdem bekannte Zugriffe: activity <Ordner> <Registry-Testschlüssel> und write <Ordner>.
switch (args[0])
{
    case "activity":
        Activity(args[1], args[2]);
        return 0;
    case "write":
        WriteExactly(Path.Combine(args[1], "nachher.bin"), 2222);
        return 0;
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

// Ungepuffert: genau ein Schreibvorgang mit genau dieser Länge.
static void WriteExactly(string path, int length)
{
    using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 0);
    stream.Write(new byte[length]);
}
