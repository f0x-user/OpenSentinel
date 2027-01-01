using System.Diagnostics;

namespace OpenSentinel.UnitTests;

/// <summary>Sammelt die Bindungsfehler, die WPF meldet, solange das Objekt besteht.</summary>
internal sealed class BindingErrors : TraceListener, IDisposable
{
    private BindingErrors()
    {
    }

    public List<string> Messages { get; } = [];

    public static BindingErrors Listen()
    {
        var errors = new BindingErrors();
        PresentationTraceSources.DataBindingSource.Listeners.Add(errors);
        PresentationTraceSources.DataBindingSource.Switch.Level = SourceLevels.Warning;
        return errors;
    }

    public override void Write(string? message)
    {
    }

    public override void WriteLine(string? message) => Messages.Add(message ?? "");

    protected override void Dispose(bool disposing)
    {
        PresentationTraceSources.DataBindingSource.Listeners.Remove(this);
        base.Dispose(disposing);
    }
}
