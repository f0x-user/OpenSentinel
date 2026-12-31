using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace OpenSentinel.ETW;

/// <summary>
/// Bestand der vor dem Start offenen Dateien und Schlüssel. Windows liefert ihn erst beim Beenden einer
/// klassischen Systemsitzung, deshalb wird eine Hilfssitzung kurz gestartet und wieder angehalten.
/// </summary>
public static class InventoryTrace
{
    private static readonly TimeSpan Duration = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(15);

    // Alle Aufrufer teilen sich den Sitzungsnamen; gleichzeitig würden sie sich gegenseitig beenden.
    private static readonly Lock Gate = new();

    /// <param name="files">Erhält FileKey und Gerätepfad; <see langword="null"/>, wenn nicht gebraucht.</param>
    /// <param name="keys">Erhält KCB und vollen Schlüsselpfad; <see langword="null"/>, wenn nicht gebraucht.</param>
    /// <returns>
    /// Anzahl der nicht lesbaren Ereignisse. Von ETW verworfene sind nicht feststellbar: Die Verluste lassen sich
    /// nach dem Beenden der Sitzung nicht mehr abfragen, und erst dabei wird der Bestand geliefert.
    /// </returns>
    public static long Run(string sessionName, Action<ulong, string>? files, Action<ulong, string>? keys)
    {
        lock (Gate)
        {
            long errors = 0;
            Exception? failure = null;
            using var session = new TraceEventSession(sessionName);
            session.BufferSizeMB = 256;
            var keywords = KernelTraceEventParser.Keywords.None;
            if (files is not null)
            {
                keywords |= KernelTraceEventParser.Keywords.DiskFileIO;
            }

            if (keys is not null)
            {
                keywords |= KernelTraceEventParser.Keywords.Registry;
            }

            session.EnableKernelProvider(keywords);
            if (files is not null)
            {
                session.Source.Kernel.FileIOFileRundown += data => Read(() =>
                {
                    var valid = KernelFileEventReader.TryReadName(data.EventData(), out var key, out var name);
                    if (valid)
                    {
                        files(key, name);
                    }

                    return valid;
                });
            }

            if (keys is not null)
            {
                session.Source.Kernel.All += data =>
                {
                    if (data.OpcodeName == "KCBRundownEnd")
                    {
                        Read(() =>
                        {
                            var valid = KernelRegistryEventReader.TryRead(
                                RegistryOperation.KeyNamed, data.Version, data.EventData(), data.TimeStamp.ToUniversalTime(), data.ProcessID, out var result);
                            if (valid)
                            {
                                keys(result!.Kcb, result.Name);
                            }

                            return valid;
                        });
                    }
                };
            }

            var thread = new Thread(() =>
            {
                try
                {
                    session.Source.Process();
                }
                catch (Exception exception)
                {
                    failure = exception;
                }
            })
            {
                IsBackground = true,
                Name = sessionName,
            };
            thread.Start();
            Thread.Sleep(Duration);
            session.Stop();
            if (!thread.Join(ReadTimeout))
            {
                throw new TimeoutException("Der Bestand wurde nicht rechtzeitig geliefert.");
            }

            if (failure is not null)
            {
                throw new InvalidOperationException(failure.Message, failure);
            }

            return errors;

            void Read(Func<bool> read)
            {
                try
                {
                    if (!read())
                    {
                        errors++;
                    }
                }
                catch (Exception)
                {
                    errors++;
                }
            }
        }
    }
}
