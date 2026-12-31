using System.Diagnostics;

// Erzeugt kurzlebige Kinder und Enkel für die Integrationstests.
// Aufruf: root <Marker> <Anzahl>. Exitcodes: Wurzel 0, Kind 7, Enkel 9.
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
