using System.Text;
using Microsoft.Extensions.Options;
using OpenSentinel.Service;

if (args is [AlertCommand.Name, .. var rest])
{
    Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    return AlertCommand.Run(rest, Console.Out, Console.Error);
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

await host.RunAsync();
return 0;
