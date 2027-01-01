namespace OpenSentinel.Service;

/// <summary>Der Datenträger des Ziels würde zu voll.</summary>
internal sealed class ExportDiskFullException() : IOException("Zu wenig freier Platz auf dem Datenträger des Ziels.");

/// <summary>
/// Schreibt in die Zieldatei und prüft dabei regelmäßig freien Platz und Abbruch. Positionieren bleibt möglich.
/// </summary>
internal sealed class ExportStream(Stream inner, Func<long> freeBytes, CancellationToken cancel) : Stream
{
    public const long MinFreeBytes = 500L * 1024 * 1024;
    private const long CheckEvery = 4 * 1024 * 1024;

    private long _sinceCheck = CheckEvery;
    private bool _full;

    public override bool CanRead => false;

    public override bool CanSeek => inner.CanSeek;

    public override bool CanWrite => true;

    public override long Length => inner.Length;

    public override long Position
    {
        get => inner.Position;
        set => inner.Position = value;
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        cancel.ThrowIfCancellationRequested();
        _sinceCheck += buffer.Length;
        if (_sinceCheck >= CheckEvery)
        {
            _sinceCheck = 0;
            _full |= freeBytes() < MinFreeBytes;
        }

        // Bleibt gesetzt: Beim Schließen der ZIP wird erneut geschrieben, auch das muss scheitern.
        if (_full)
        {
            throw new ExportDiskFullException();
        }

        inner.Write(buffer);
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Flush() => inner.Flush();

    public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);

    public override void SetLength(long value) => inner.SetLength(value);

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
