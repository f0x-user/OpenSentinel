using System.Text;
using Microsoft.Extensions.Options;
using OpenSentinel.Service;

if (args is [AlertCommand.Name, .. var rest])
{
    Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    return AlertCommand.Run(rest, Console.Out, Console.Error);
}

if (args is [ExportCommand.Name, .. var exportArgs])
{
    Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    using var cancel = new CancellationTokenSource();
    // Strg+C beendet nicht sofort: Der Export bricht ab und räumt auf.
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        cancel.Cancel();
    };
    return ExportCommand.Run(exportArgs, Console.Out, Console.Error, cancellationToken: cancel.Token);
}

if (args is [SetupCommand.Name, .. var setupArgs])
{
    return SetupCommand.Run(setupArgs, Console.Error);
}

using var host = ServiceHost.Build(args);

try
{
    host.Services.GetRequiredService<IStartupValidator>().Validate();
}
// InvalidOperationException: falscher Datentyp oder unbekannter Schlüssel. OptionsValidationException: Wert außerhalb der Grenzen.
catch (Exception exception) when (exception is OptionsValidationException or InvalidOperationException)
{
    var logger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("OpenSentinel.Service");
    var errors = exception is OptionsValidationException validation
        ? string.Join(Environment.NewLine, validation.Failures)
        : exception.Message;
    ServiceLog.InvalidConfiguration(logger, errors);
    return 1;
}

var failure = new ServiceFailure(host);
await host.RunAsync();
return failure.Occurred ? 1 : 0;
