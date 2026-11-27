using System.Buffers;
using System.Diagnostics;
using System.Text;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.WireConstants;

namespace Smb.Server;

[Flags]
public enum ChangeNotifyFilter : uint
{
    FileName = 0x00000001,
    DirectoryName = 0x00000002,
    Attributes = 0x00000004,
    Size = 0x00000008,
    LastWrite = 0x00000010,
    LastAccess = 0x00000020,
    Creation = 0x00000040,
    ExtendedAttributes = 0x00000080,
    Security = 0x00000100
}

internal sealed partial class ServerConnection
{
    private const int MaximumPendingNotifications = 1024;
    private const ChangeNotifyFilter SupportedNotifyFilters = ChangeNotifyFilter.FileName | ChangeNotifyFilter.DirectoryName |
        ChangeNotifyFilter.Size | ChangeNotifyFilter.LastWrite;
    private const int NotifyBufferOffset = HeaderSize + 8;
    private const int NotifyRecordSize = 12;
    private const uint NotifyAdded = 1;
    private const uint NotifyRemoved = 2;
    private const uint NotifyModified = 3;

    private static readonly long PollIntervalTicks = Stopwatch.Frequency / 2;
    private readonly Dictionary<ulong, PendingNotification> _pending = [];
    private ulong _nextAsyncId;

    private uint ChangeNotify(ReadOnlyMemory<byte> message, Header header, Tree tree,
        ArrayBufferWriter<byte> output, bool encrypted, bool signedRequest, CancellationToken cancellationToken)
    {
        if (message.Length < HeaderSize + 32)
            return Error(output, StatusInvalidParameter);
        var body = message.Span[HeaderSize..];
        if (ReadUInt16LittleEndian(body) != 32)
            return Error(output, StatusInvalidParameter);

        var fileId = new WireId(body[8..24]);
        if (!tree.Opens.TryGetValue(fileId, out var open))
            return Error(output, StatusInvalidHandle);
        if (_pending.Count == MaximumPendingNotifications)
            return Error(output, StatusInsufficientResources);

        var filter = (ChangeNotifyFilter)ReadUInt32LittleEndian(body[24..]) & SupportedNotifyFilters;
        Dictionary<NotificationName, NotificationEntry> snapshot;
        try
        {
            snapshot = filter == 0 ? [] : Snapshot(open, cancellationToken);
        }
        catch (BackendEnumerationException error)
        {
            return Error(output, error.Status);
        }

        var id = ++_nextAsyncId;
        var final = Header.Create(CmdChangeNotify);
        final.MessageId = header.MessageId;
        final.SessionId = header.SessionId;
        final.CreditCharge = header.CreditCharge;
        final.Flags = FlagServerToRedir | FlagAsyncCommand;
        final.AsyncId = id;
        _pending.Add(id, new PendingNotification(final, open, filter,
            Math.Min(ReadUInt32LittleEndian(body[4..]), MaximumTransactSize), encrypted, signedRequest)
        {
            Snapshot = snapshot,
            NextPoll = Stopwatch.GetTimestamp() + PollIntervalTicks
        });
#if SMB_LIFECYCLE_PROBES
        _options.LifecycleProbe?.PendingNotification(_socket, id, _pending[id]);
#endif
        header.Flags = FlagServerToRedir | FlagAsyncCommand;
        header.AsyncId = id;
        return Error(output, StatusPending);
    }

    private void Cancel(Header header)
    {
        var notification = (header.Flags & FlagAsyncCommand) != 0
            ? _pending.GetValueOrDefault(header.AsyncId)
            : _pending.Values.FirstOrDefault(item => item.Header.MessageId == header.MessageId &&
                item.Header.SessionId == header.SessionId);

        if (notification is not null && notification.Header.SessionId == header.SessionId)
            FinishNotification(notification, StatusCancelled);
    }

    private TimeSpan GetPollDelay()
    {
        var nextPoll = _pending.Values.Min(item => item.NextPoll);
        var now = Stopwatch.GetTimestamp();
        return nextPoll > now ? Stopwatch.GetElapsedTime(now, nextPoll) : TimeSpan.Zero;
    }

    private void PollNotifications(CancellationToken cancellationToken)
    {
        foreach (var notification in _pending.Values)
        {
            var now = Stopwatch.GetTimestamp();
            var overdue = now - notification.NextPoll;
            if (overdue < 0)
                continue;
            // Keep the original 500 ms cadence if the connection wakes late.
            notification.NextPoll = now + PollIntervalTicks - overdue % PollIntervalTicks;
            if (notification.Filter == 0)
                continue;

            try
            {
                var current = Snapshot(notification.Open, cancellationToken);
                CompleteChangedNotification(notification, current);
            }
            catch (BackendEnumerationException error)
            {
                FinishNotification(notification, error.Status);
            }
        }
    }

    private void CompleteChangedNotification(PendingNotification notification,
        Dictionary<NotificationName, NotificationEntry> current)
    {
        ArrayBufferWriter<byte>? response = null;
        var previousRecord = -1;
        var maximumLength = (int)notification.MaximumLength;
        var filter = notification.Filter;
        var before = notification.Snapshot;
        foreach (var (name, entry) in current)
        {
            uint action = 0;
            if (!before.TryGetValue(name, out var previous) || previous.IsDirectory != entry.IsDirectory)
            {
                if (WatchesName(filter, entry))
                    action = NotifyAdded;
            }
            else if (((filter & ChangeNotifyFilter.Size) != 0 && !entry.IsDirectory && entry.Size != previous.Size) ||
                ((filter & ChangeNotifyFilter.LastWrite) != 0 && entry.LastWrite != previous.LastWrite))
            {
                action = NotifyModified;
            }

            if (action != 0 && !AppendEvent(action, name.Text))
                return;
        }

        foreach (var (name, entry) in before)
        {
            if (WatchesName(filter, entry) &&
                (!current.TryGetValue(name, out var remaining) || remaining.IsDirectory != entry.IsDirectory) &&
                !AppendEvent(NotifyRemoved, name.Text))
                return;
        }

        if (response is not null)
            FinishNotification(notification, StatusSuccess, response);
        else
            notification.Snapshot = current;

        bool AppendEvent(uint action, string name)
        {
            var offset = response?.WrittenCount ?? NotifyBufferOffset;
            var remaining = maximumLength - (offset - NotifyBufferOffset);
            // Round down the budget to leave space for the record's alignment padding.
            if (name.Length > ((remaining & ~3) - NotifyRecordSize) / sizeof(char))
            {
                FinishNotification(notification, StatusNotifyEnumDirectory);
                return false;
            }

            var nameLength = name.Length * sizeof(char);
            var recordLength = (NotifyRecordSize + nameLength + 3) & ~3;
            if (response is null)
            {
                response = new ArrayBufferWriter<byte>();
                response.GetSpan(NotifyBufferOffset);
                response.Advance(NotifyBufferOffset);
            }

            var record = response.GetSpan(recordLength)[..recordLength];
            record.Clear();
            WriteUInt32LittleEndian(record[4..], action);
            WriteUInt32LittleEndian(record[8..], (uint)nameLength);
            Encoding.Unicode.GetBytes(name, record[NotifyRecordSize..]);
            response.Advance(recordLength);
            if (previousRecord >= 0)
                SetNextEntryOffset(response, previousRecord, offset);
            previousRecord = offset;
            return true;
        }
    }

    private static bool WatchesName(ChangeNotifyFilter filter, NotificationEntry entry) =>
        (filter & (entry.IsDirectory ? ChangeNotifyFilter.DirectoryName : ChangeNotifyFilter.FileName)) != 0;

    private static Dictionary<NotificationName, NotificationEntry> Snapshot(Open open, CancellationToken cancellationToken)
    {
        var snapshot = new Dictionary<NotificationName, NotificationEntry>();
        foreach (var info in EnumerateBackend(open.Handle, "*", cancellationToken))
        {
            var lastWrite = (info.LastWriteTimestamp ?? LocalFileTimes.FromDateTimeOffset(info.LastWrite)).Normalize();
            snapshot[new NotificationName(info.Name, info.OriginalNameOctets)] = new NotificationEntry(info.Size, info.IsDir, lastWrite);
        }

        return snapshot;
    }

    private void CancelTreeNotifications(Tree tree)
    {
        foreach (var open in tree.Opens.Values)
            CancelOpenNotifications(open);
    }

    private void CancelOpenNotifications(Open open)
    {
        foreach (var notification in _pending.Values)
        {
            if (ReferenceEquals(open, notification.Open))
                FinishNotification(notification, StatusCancelled);
        }
    }

    private void FinishNotification(PendingNotification notification, uint status,
        ArrayBufferWriter<byte>? response = null)
    {
        _pending.Remove(notification.Header.AsyncId);
        notification.Header.Status = status;
        byte[] packet;
        if (status is StatusSuccess or StatusNotifyEnumDirectory)
        {
            packet = response is null ? new byte[NotifyBufferOffset] : response.WrittenSpan.ToArray();
            var body = packet.AsSpan(HeaderSize);
            WriteUInt16LittleEndian(body, 9);
            WriteUInt16LittleEndian(body[2..], NotifyBufferOffset);
            WriteUInt32LittleEndian(body[4..], (uint)(packet.Length - NotifyBufferOffset));
        }
        else
        {
            var error = new ArrayBufferWriter<byte>(HeaderSize + 8);
            error.Advance(HeaderSize);
            new ErrorResponse().Append(error);
            packet = error.WrittenSpan.ToArray();
        }

        notification.Header.EncodeAt(packet);
        QueueResponse(notification.Header, packet, notification.Encrypted, notification.SignedRequest);
    }

    // Distinct byte-valued names may encode to the same display text.
    private readonly record struct NotificationName
    {
        public string Text { get; init; }
        public string? OriginalOctets { get; init; }

        public NotificationName(string Text, string? OriginalOctets)
        {
            this.Text = Text;
            this.OriginalOctets = OriginalOctets;
        }

        public void Deconstruct(out string Text, out string? OriginalOctets)
        {
            Text = this.Text;
            OriginalOctets = this.OriginalOctets;
        }
    }

    private readonly record struct NotificationEntry
    {
        public long Size { get; init; }
        public bool IsDirectory { get; init; }
        public FiletimeTimestamp LastWrite { get; init; }

        public NotificationEntry(long Size, bool IsDirectory, FiletimeTimestamp LastWrite)
        {
            this.Size = Size;
            this.IsDirectory = IsDirectory;
            this.LastWrite = LastWrite;
        }

        public void Deconstruct(out long Size, out bool IsDirectory, out FiletimeTimestamp LastWrite)
        {
            Size = this.Size;
            IsDirectory = this.IsDirectory;
            LastWrite = this.LastWrite;
        }
    }

    private sealed record PendingNotification
    {
        public Header Header { get; init; }
        public Open Open { get; init; }
        public ChangeNotifyFilter Filter { get; init; }
        public uint MaximumLength { get; init; }
        public bool Encrypted { get; init; }
        public bool SignedRequest { get; init; }

        public required Dictionary<NotificationName, NotificationEntry> Snapshot { get; set; }
        public long NextPoll { get; set; }

        public PendingNotification(
            Header Header,
            Open Open,
            ChangeNotifyFilter Filter,
            uint MaximumLength,
            bool Encrypted,
            bool SignedRequest)
        {
            this.Header = Header;
            this.Open = Open;
            this.Filter = Filter;
            this.MaximumLength = MaximumLength;
            this.Encrypted = Encrypted;
            this.SignedRequest = SignedRequest;
        }

        public void Deconstruct(
            out Header Header,
            out Open Open,
            out ChangeNotifyFilter Filter,
            out uint MaximumLength,
            out bool Encrypted,
            out bool SignedRequest)
        {
            Header = this.Header;
            Open = this.Open;
            Filter = this.Filter;
            MaximumLength = this.MaximumLength;
            Encrypted = this.Encrypted;
            SignedRequest = this.SignedRequest;
        }
    }
}
