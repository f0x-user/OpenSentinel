namespace OpenSentinel.Storage;

/// <summary>Speicherfehler mit einer für Benutzer verständlichen Meldung.</summary>
public sealed class StorageException : Exception
{
    public StorageException()
    {
    }

    public StorageException(string message)
        : base(message)
    {
    }

    public StorageException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
