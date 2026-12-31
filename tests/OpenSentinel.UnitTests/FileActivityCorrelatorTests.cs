using OpenSentinel.Core.Activity;
using OpenSentinel.Core.Processes;
using OpenSentinel.ETW;
using OpenSentinel.FileSystem;

namespace OpenSentinel.UnitTests;

public class FileActivityCorrelatorTests
{
    private const uint Success = 0, FastIoRefused = 0xC01C0004, EndOfFile = 0xC0000011, Denied = 0xC0000022, NotFound = 0xC0000034;
    private const string Path = @"\Device\HarddiskVolume3\temp\a.txt";
    private const string Target = @"\Device\HarddiskVolume3\temp\b.txt";
    private static readonly DateTime T0 = new(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);

    private readonly List<FileAccessRecord> _records = [];
    private readonly FileActivityCorrelator _correlator;
    private ulong _irp = 100;

    public FileActivityCorrelatorTests() => _correlator = new FileActivityCorrelator(_records.Add);

    [Fact]
    public void Open_read_write_and_close_yield_one_record()
    {
        Create(10, 1, information: 2);
        Transfer(10, 1, write: true, bytes: 500);
        Transfer(10, 1, write: false, bytes: 200);
        Transfer(10, 1, write: false, bytes: 50);
        Close(10, 1);

        var record = Assert.Single(_records);
        Assert.Equal((10, Path, "", AttributionQuality.Exact), (record.ProcessId, record.Path, record.NewPath, record.Attribution));
        Assert.Equal(
            new FileCounters { Opens = 1, Creates = 1, Writes = 1, BytesWritten = 500, Reads = 2, BytesRead = 250 },
            record.Counters);
    }

    [Theory]
    [InlineData(0ul, 0, 1)]
    [InlineData(1ul, 0, 0)]
    [InlineData(3ul, 0, 1)]
    public void Disposition_tells_whether_a_file_was_overwritten(ulong information, int creates, int overwrites)
    {
        Create(10, 1, information: information);
        Close(10, 1);

        Assert.Equal((creates, overwrites), (Assert.Single(_records).Counters.Creates, _records[0].Counters.Overwrites));
    }

    [Fact]
    public void Refused_fast_io_is_counted_only_once_and_end_of_file_not_at_all()
    {
        Create(10, 1);
        Transfer(10, 1, write: true, bytes: 500, status: FastIoRefused);
        Transfer(10, 1, write: true, bytes: 500);
        Transfer(10, 1, write: false, bytes: 0, status: EndOfFile);
        Close(10, 1);

        Assert.Equal(new FileCounters { Opens = 1, Writes = 1, BytesWritten = 500 }, Assert.Single(_records).Counters);
    }

    [Fact]
    public void Paging_io_is_not_counted()
    {
        Create(10, 1);
        Transfer(4, 1, write: true, bytes: 4096, flags: 0x43);
        Close(10, 1);

        Assert.Equal(new FileCounters { Opens = 1 }, Assert.Single(_records).Counters);
    }

    [Fact]
    public void Writes_and_close_by_system_belong_to_the_opener_as_inferred()
    {
        Create(10, 1, information: 2);
        Transfer(4, 1, write: true, bytes: 7000);
        Close(4, 1);

        Assert.Equal([10, 10], _records.Select(record => record.ProcessId));
        Assert.Equal([AttributionQuality.Exact, AttributionQuality.Inferred], _records.Select(record => record.Attribution));
        Assert.Equal(7000, _records[1].Counters.BytesWritten);
    }

    [Fact]
    public void System_access_to_an_unknown_object_stays_unknown()
    {
        Transfer(4, 1, write: true, bytes: 1);
        _correlator.Flush();

        Assert.Equal((4, "", AttributionQuality.Unknown), (_records[0].ProcessId, _records[0].Path, _records[0].Attribution));
    }

    [Fact]
    public void Inventory_loaded_after_the_first_access_still_yields_the_path()
    {
        Transfer(10, 1, write: false, bytes: 1000, key: 77);
        _correlator.AddInventory(77, Path);
        _correlator.Flush();

        Assert.Equal((Path, 1000L), (Assert.Single(_records).Path, _records[0].Counters.BytesRead));
    }

    [Fact]
    public void Delete_on_close_is_reported_at_close()
    {
        Create(10, 1, information: 2, options: 0x1000);
        Close(4, 1);

        var record = Assert.Single(_records);
        Assert.Equal((10, 1L, AttributionQuality.Exact), (record.ProcessId, record.Counters.Deletes, record.Attribution));
    }

    [Fact]
    public void Delete_on_close_counts_once_when_the_last_handle_closes()
    {
        Create(10, 1, information: 2, options: 0x1000);
        _correlator.Handle(new FileCleanedUp(T0, 10, 1, 0));
        _correlator.Flush();
        Close(4, 1);

        Assert.Equal(1, Assert.Single(_records).Counters.Deletes);
    }

    [Fact]
    public void Rename_reports_old_and_new_path()
    {
        Create(10, 1);
        PathOperation(10, 1, FilePathOperation.Rename, Target);
        Transfer(10, 1, write: true, bytes: 1);
        Close(10, 1);

        var rename = Assert.Single(_records, record => record.Counters.Renames == 1);
        Assert.Equal((Path, Target), (rename.Path, rename.NewPath));
        Assert.Equal(Target, Assert.Single(_records, record => record.Counters.Writes == 1).Path);
    }

    [Fact]
    public void Information_event_with_the_same_irp_does_not_hide_the_rename()
    {
        Create(10, 1);
        var irp = ++_irp;
        _correlator.Handle(new FilePathRequested(T0, 10, FilePathOperation.Rename, irp, 1, 0, Target));
        _correlator.Handle(new FileInformationRequested(T0, 10, irp, 1, 0, 10));
        End(irp);

        Assert.Single(_records, record => record.Counters.Renames == 1);
    }

    [Theory]
    [InlineData(Denied, 1, 0)]
    [InlineData(0xC0000121u, 0, 1)]
    public void Failed_delete_and_rename_are_not_reported_as_done(uint status, int denied, int failed)
    {
        Create(10, 1);
        PathOperation(10, 1, FilePathOperation.Delete, Path, status);
        PathOperation(10, 1, FilePathOperation.Rename, Target, status);
        Close(10, 1);

        var counters = Assert.Single(_records).Counters;
        Assert.Equal((0L, 0L, 2L * denied, 2L * failed), (counters.Deletes, counters.Renames, counters.Denied, counters.Failed));
        Assert.Equal("", _records[0].NewPath);
    }

    [Fact]
    public void Successful_delete_and_attribute_change_are_counted_and_file_size_is_ignored()
    {
        Create(10, 1);
        PathOperation(10, 1, FilePathOperation.Delete, Path);
        Information(10, 1, infoClass: 4);
        Information(10, 1, infoClass: 20);
        Close(10, 1);

        Assert.Equal(new FileCounters { Opens = 1, Deletes = 1, AttributeChanges = 1 }, Assert.Single(_records).Counters);
    }

    [Fact]
    public void Link_is_reported_as_a_created_name()
    {
        Create(10, 1);
        PathOperation(10, 1, FilePathOperation.Link, Target);

        var link = Assert.Single(_records);
        Assert.Equal((Target, 1L), (link.Path, link.Counters.Creates));
    }

    [Fact]
    public void Denied_open_is_reported_with_its_path_and_missing_files_only_counted()
    {
        Create(10, 1, status: Denied);
        Create(10, 2, status: NotFound);
        Create(10, 3, status: 0xC000003A);
        Create(10, 4, status: 0x104);

        var denied = Assert.Single(_records);
        Assert.Equal((Path, 1L), (denied.Path, denied.Counters.Denied));

        _correlator.Flush();
        var misses = Assert.Single(_records, record => record.Counters.NotFound > 0);
        Assert.Equal(("", 2L), (misses.Path, misses.Counters.NotFound));
        Assert.Equal(2, _records.Count);
    }

    [Fact]
    public void Reused_file_object_gets_the_new_path()
    {
        Create(10, 1);
        Transfer(10, 1, write: false, bytes: 5);
        Create(11, 1, name: Target);
        Close(11, 1);

        Assert.Equal([Path, Target], _records.Select(record => record.Path));
        Assert.Equal([10, 11], _records.Select(record => record.ProcessId));
    }

    [Fact]
    public void File_key_names_unknown_objects_and_is_forgotten_and_reused()
    {
        _correlator.Handle(new FileNamed(T0, 0, 77, Path, false));
        Transfer(10, 1, write: false, bytes: 5, key: 77);
        Close(10, 1);
        _correlator.Handle(new FileNamed(T0, 0, 77, Path, true));
        Transfer(10, 2, write: false, bytes: 5, key: 77);
        Close(10, 2);
        _correlator.Handle(new FileNamed(T0, 0, 77, Target, false));
        Transfer(10, 3, write: false, bytes: 5, key: 77);
        Close(10, 3);

        Assert.Equal([Path, "", Target], _records.Select(record => record.Path));
    }

    [Fact]
    public void Inventory_does_not_replace_newer_names()
    {
        _correlator.Handle(new FileNamed(T0, 0, 1, Path, false));
        _correlator.AddInventory(1, Target);
        _correlator.AddInventory(2, Target);
        Transfer(10, 1, write: false, bytes: 5, key: 1);
        Transfer(10, 2, write: false, bytes: 5, key: 2);
        _correlator.Flush();

        Assert.Equal([Path, Target], _records.Select(record => record.Path));
    }

    [Fact]
    public void Changes_are_reported_after_ten_seconds_at_the_latest()
    {
        Create(10, 1);
        _correlator.Tick(T0.AddSeconds(9));
        Assert.Empty(_records);

        _correlator.Tick(T0.AddSeconds(10));
        Assert.Equal(1, Assert.Single(_records).Counters.Opens);

        _correlator.Tick(T0.AddSeconds(30));
        Assert.Single(_records);
    }

    [Fact]
    public void Full_tables_evict_the_oldest_entry_and_report_it()
    {
        var correlator = new FileActivityCorrelator(_records.Add, maxOperations: 1, maxObjects: 1, maxNames: 1);
        correlator.Handle(new FileCreateRequested(T0, 10, 1, 1, 0, Path));
        correlator.Handle(new FileCreateRequested(T0, 10, 2, 2, 0, Target));
        correlator.Handle(new FileOperationEnded(T0, 10, 1, 1, Success));
        Assert.Equal(1, correlator.Evicted);
        Assert.Empty(_records);

        correlator.Handle(new FileOperationEnded(T0, 10, 2, 1, Success));
        correlator.Handle(new FileCreateRequested(T0, 10, 3, 3, 0, Path));
        correlator.Handle(new FileOperationEnded(T0, 10, 3, 1, Success));
        correlator.AddInventory(1, Path);
        correlator.AddInventory(2, Path);

        Assert.Equal(Target, Assert.Single(_records).Path);
        Assert.Equal(3, correlator.Evicted);
    }

    private void Create(
        int processId, ulong fileObject, uint status = Success, ulong information = 1, uint options = 0, string name = Path)
    {
        var irp = ++_irp;
        _correlator.Handle(new FileCreateRequested(T0, processId, irp, fileObject, options, name));
        End(irp, status, information);
    }

    private void Transfer(
        int processId, ulong fileObject, bool write, ulong bytes, uint status = Success, uint flags = 0, ulong key = 0)
    {
        var irp = ++_irp;
        _correlator.Handle(new FileTransferRequested(T0, processId, write, irp, fileObject, key, flags));
        End(irp, status, bytes);
    }

    private void Information(int processId, ulong fileObject, uint infoClass)
    {
        var irp = ++_irp;
        _correlator.Handle(new FileInformationRequested(T0, processId, irp, fileObject, 0, infoClass));
        End(irp);
    }

    private void PathOperation(int processId, ulong fileObject, FilePathOperation operation, string path, uint status = Success)
    {
        var irp = ++_irp;
        _correlator.Handle(new FilePathRequested(T0, processId, operation, irp, fileObject, 0, path));
        End(irp, status);
    }

    private void End(ulong irp, uint status = Success, ulong information = 0) =>
        _correlator.Handle(new FileOperationEnded(T0, 0, irp, information, status));

    private void Close(int processId, ulong fileObject) => _correlator.Handle(new FileClosed(T0, processId, fileObject, 0));
}
