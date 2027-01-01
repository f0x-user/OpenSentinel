using OpenSentinel.Processes;

namespace OpenSentinel.UnitTests;

[Collection(TimingTests.Name)]
public class CommandLineRedactorTests
{
    [Theory]
    [InlineData("a --password=GEHEIM")]
    [InlineData("a --password GEHEIM --x")]
    [InlineData("a --password \"GEHEIM MIT LEER\"")]
    [InlineData("a --password='GEHEIM MIT LEER'")]
    [InlineData("a \"--password=GEHEIM MIT LEER\"")]
    [InlineData("a /password:GEHEIM")]
    [InlineData("a /p:Password=GEHEIM")]
    [InlineData("a -passwd GEHEIM")]
    [InlineData("a pwd=GEHEIM")]
    [InlineData("a -pass GEHEIM")]
    [InlineData("a --token GEHEIM")]
    [InlineData("a --access-token=GEHEIM")]
    [InlineData("a --secret:GEHEIM")]
    [InlineData("a --api-key GEHEIM")]
    [InlineData("a /apikey:GEHEIM")]
    [InlineData("a --access-key=GEHEIM")]
    [InlineData("a --client-secret GEHEIM")]
    [InlineData("a DB_PASSWORD=GEHEIM")]
    [InlineData("a {\"password\": \"GEHEIM\"}")]
    [InlineData("cmd /c \"b --password \\\"GEHEIM MIT LEER\\\"\"")]
    [InlineData("a \"Server=x;User Id=y;Password=GEHEIM MIT LEER;Timeout=5\"")]
    [InlineData("a \"Password=GEHEIM MIT LEER;Server=x\"")]
    [InlineData("curl -H \"Authorization: Bearer GEHEIM\" x")]
    [InlineData("curl -H \"Authorization: Basic GEHEIM==\" x")]
    [InlineData("git clone https://nutzer:GEHEIM@example.org/r.git")]
    [InlineData("git clone https://GEHEIM@example.org/r.git")]
    [InlineData("a \"https://example.org/?token=GEHEIM&x=1\"")]
    [InlineData("curl -H \"Authorization: ApiKey GEHEIM\" x")]
    [InlineData("curl -H \"Authorization: Negotiate GEHEIM LEER==\" x")]
    [InlineData("curl -H \"Authorization: Digest username=\\\"a\\\", response=\\\"GEHEIM\\\"\" x")]
    [InlineData("curl -H 'Authorization: Digest username=\"a\", response=\"GEHEIM\"' x")]
    [InlineData("cmd /c \"curl -H \\\"Authorization: ApiKey GEHEIM LEER\\\" x\"")]
    [InlineData("a {\"Authorization\": \"Custom GEHEIM LEER\"}")]
    [InlineData("a Authorization=Custom GEHEIM LEER")]
    [InlineData("a Authorization: \"ApiKey GEHEIM LEER\"")]
    [InlineData("a --secret-key GEHEIM")]
    [InlineData("a --secretkey=GEHEIM")]
    [InlineData("a --private-key \"GEHEIM LEER\"")]
    [InlineData("a PRIVATE_KEY=GEHEIM")]
    public void Secret_is_removed(string commandLine)
    {
        var result = CommandLineRedactor.Redact(commandLine);

        Assert.DoesNotContain("GEHEIM", result, StringComparison.Ordinal);
        Assert.DoesNotContain("LEER", result, StringComparison.Ordinal);
        Assert.Contains("***", result, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("curl -H \"Authorization: ApiKey abc def\" https://x", "curl -H \"Authorization: ***\" https://x")]
    [InlineData("curl -H 'Authorization: Digest a=\"b\"' x", "curl -H 'Authorization: ***' x")]
    public void Authorization_header_is_redacted_up_to_its_closing_quote(string commandLine, string expected) =>
        Assert.Equal(expected, CommandLineRedactor.Redact(commandLine));

    [Fact]
    public void Surrounding_parts_are_kept() =>
        Assert.Equal(
            "a \"Server=x;Password=***;Timeout=5\" --port 80",
            CommandLineRedactor.Redact("a \"Server=x;Password=abc;Timeout=5\" --port 80"));

    [Theory]
    [InlineData("docker run -p 8080:80 nginx")]
    [InlineData("ssh -p 8080 host")]
    [InlineData("a --bypass 1 --compass=2")]
    [InlineData("a --passthrough on")]
    [InlineData("a --password-file C:\\x.txt")]
    [InlineData("a --password --verbose")]
    [InlineData("for /f \"tokens=1,2\" %a in (x) do y")]
    [InlineData("git clone https://example.org/a@b")]
    [InlineData(@"C:\tools\pass\tool.exe --output C:\secret\data")]
    public void Harmless_command_line_is_unchanged(string commandLine) =>
        Assert.Equal(commandLine, CommandLineRedactor.Redact(commandLine));

    [Fact]
    public void Result_is_shortened_after_redaction()
    {
        var commandLine = new string('x', CommandLineRedactor.MaxLength - 16) + " --password=GEHEIM " + new string('y', 100);

        var result = CommandLineRedactor.Redact(commandLine);

        Assert.Equal(CommandLineRedactor.MaxLength, result.Length);
        Assert.DoesNotContain("GEHEI", result, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData('a')]
    [InlineData('-')]
    [InlineData('"')]
    public void Longest_possible_command_line_is_processed(char filler) =>
        Assert.DoesNotContain(
            "nicht möglich",
            CommandLineRedactor.Redact(new string(filler, 32_767)),
            StringComparison.Ordinal);

    [Theory]
    [InlineData("--password ")]
    [InlineData("--password=\"")]
    [InlineData("password=\\\"")]
    [InlineData("--a-token")]
    [InlineData("\"--x-")]
    [InlineData(";password ")]
    [InlineData("password=\"\\")]
    [InlineData("Authorization: ")]
    [InlineData("a:@://")]
    public void Hostile_command_line_does_not_stall_the_monitor(string part)
    {
        // 32.767 Zeichen sind die Obergrenze von Windows. Die Schwärzung läuft im Verarbeitungsthread.
        var commandLine = string.Concat(Enumerable.Repeat(part, 32_767 / part.Length));
        CommandLineRedactor.Redact(commandLine);

        // Die schnellste Messung zählt: Gleichzeitig laufende Tests verlängern einzelne Messungen.
        var fastest = Enumerable.Range(0, 5).Min(_ =>
        {
            var watch = System.Diagnostics.Stopwatch.StartNew();
            CommandLineRedactor.Redact(commandLine);
            return watch.ElapsedMilliseconds;
        });

        Assert.True(fastest < 200, $"{fastest} ms");
    }

    [Theory]
    [InlineData("""app.exe "--password" "geheim" --host x""")]
    [InlineData("""app.exe "--password" "-geheim" --host x""")]
    [InlineData("""app.exe "--password" geheim --host x""")]
    [InlineData("""app.exe '--api-key' 'geheim' --host x""")]
    [InlineData("""app.exe "/password" "ge heim" --host x""")]
    [InlineData("""cmd /c "b \"--password\" \"GEheim\"" --host x""")]
    [InlineData("""app.exe "{\"password\":\"geheim\"}" --host x""")]
    public void Separately_quoted_switch_is_redacted(string commandLine)
    {
        var result = CommandLineRedactor.Redact(commandLine);

        Assert.DoesNotContain("heim", result, StringComparison.Ordinal);
        Assert.EndsWith("--host x", result, StringComparison.Ordinal);
    }
}

/// <summary>
/// Testklassen mit Zeitgrenzen laufen ohne andere daneben: Auf Rechnern mit wenigen Kernen misst die Uhr sonst
/// vor allem die Wartezeit auf die übrigen Tests.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class TimingTests
{
    public const string Name = "Zeitmessungen";
}
