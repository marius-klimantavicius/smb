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
    private static readonly long PollIntervalTicks = Stopwatch.Frequency / 2;
    private const int MaximumPendingNotifications = 1024;
    private const ChangeNotifyFilter SupportedNotifyFilters = ChangeNotifyFilter.FileName | ChangeNotifyFilter.DirectoryName |
        ChangeNotifyFilter.Size | ChangeNotifyFilter.LastWrite;
    private const int NotifyBufferOffset = HeaderSize + 8;
    private const int NotifyRecordSize = 12;
    private const uint NotifyAdded = 1;
    private const uint NotifyRemoved = 2;
    private const uint NotifyModified = 3;
    private readonly Dictionary<ulong, PendingNotification> pending = [];
    private ulong nextAsyncId;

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
        if (pending.Count == MaximumPendingNotifications)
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

        ulong id = ++nextAsyncId;
        var final = Header.Create(CmdChangeNotify);
        final.MessageId = header.MessageId;
        final.SessionId = header.SessionId;
        final.CreditCharge = header.CreditCharge;
        final.Flags = FlagServerToRedir | FlagAsyncCommand;
        final.AsyncId = id;
        pending.Add(id, new PendingNotification(final, open, filter,
            Math.Min(ReadUInt32LittleEndian(body[4..]), MaximumTransactSize), encrypted, signedRequest)
        {
            Snapshot = snapshot,
            NextPoll = Stopwatch.GetTimestamp() + PollIntervalTicks
        });
#if SMB_LIFECYCLE_PROBES
        options.LifecycleProbe?.PendingNotification(socket, id, pending[id]);
#endif
        header.Flags = FlagServerToRedir | FlagAsyncCommand;
        header.AsyncId = id;
        return Error(output, StatusPending);
    }

    private void Cancel(Header header)
    {
        PendingNotification? notification = (header.Flags & FlagAsyncCommand) != 0
            ? pending.GetValueOrDefault(header.AsyncId)
            : pending.Values.FirstOrDefault(item => item.Header.MessageId == header.MessageId &&
                item.Header.SessionId == header.SessionId);

        if (notification is not null && notification.Header.SessionId == header.SessionId)
            FinishNotification(notification, StatusCancelled);
    }

    private TimeSpan GetPollDelay()
    {
        long nextPoll = pending.Values.Min(item => item.NextPoll);
        long now = Stopwatch.GetTimestamp();
        return nextPoll > now ? Stopwatch.GetElapsedTime(now, nextPoll) : TimeSpan.Zero;
    }

    private void PollNotifications(CancellationToken cancellationToken)
    {
        foreach (var notification in pending.Values)
        {
            long now = Stopwatch.GetTimestamp();
            long overdue = now - notification.NextPoll;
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
        int previousRecord = -1;
        int maximumLength = (int)notification.MaximumLength;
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
            int offset = response?.WrittenCount ?? NotifyBufferOffset;
            int remaining = maximumLength - (offset - NotifyBufferOffset);
            // Round down the budget to leave space for the record's alignment padding.
            if (name.Length > ((remaining & ~3) - NotifyRecordSize) / sizeof(char))
            {
                FinishNotification(notification, StatusNotifyEnumDirectory);
                return false;
            }

            int nameLength = name.Length * sizeof(char);
            int recordLength = (NotifyRecordSize + nameLength + 3) & ~3;
            if (response is null)
            {
                response = new ArrayBufferWriter<byte>();
                response.GetSpan(NotifyBufferOffset);
                response.Advance(NotifyBufferOffset);
            }

            Span<byte> record = response.GetSpan(recordLength)[..recordLength];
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
            snapshot[new NotificationName(info.Name, info.OriginalNameOctets)] = new(info.Size, info.IsDir, lastWrite);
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
        foreach (var notification in pending.Values)
        {
            if (ReferenceEquals(open, notification.Open))
                FinishNotification(notification, StatusCancelled);
        }
    }

    private void FinishNotification(PendingNotification notification, uint status,
        ArrayBufferWriter<byte>? response = null)
    {
        pending.Remove(notification.Header.AsyncId);
        notification.Header.Status = status;
        byte[] packet;
        if (status is StatusSuccess or StatusNotifyEnumDirectory)
        {
            packet = response is null ? new byte[NotifyBufferOffset] : response.WrittenSpan.ToArray();
            Span<byte> body = packet.AsSpan(HeaderSize);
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

    private void QueueOplockBreak(Oplock oplock)
    {
        var packet = new byte[HeaderSize + 24];
        var header = Header.Create(CmdOplockBreak);
        header.Flags = FlagServerToRedir | FlagAsyncCommand;
        header.AsyncId = (ulong)oplock.TreeId << 32;
        header.SessionId = oplock.SessionId;
        header.EncodeAt(packet);
        var body = packet.AsSpan(HeaderSize);
        body[0] = 1;
        WriteUInt16LittleEndian(body[2..], 24);
        body[4] = 1;
        var fileId = oplock.FileId;
        ((ReadOnlySpan<byte>)fileId).CopyTo(body[8..]);
        QueueResponse(header, packet, oplock.Encrypted);
    }

    private static uint OplockBreak(ReadOnlyMemory<byte> message, ArrayBufferWriter<byte> output)
    {
        if (message.Length < HeaderSize + 24)
            return Error(output, StatusInvalidParameter);
        var body = output.GetSpan(24)[..24];
        body.Clear();
        body[0] = 24;
        output.Advance(24);
        return StatusSuccess;
    }

    // Distinct byte-valued names may encode to the same display text in a notification.
    private readonly record struct NotificationName(string Text, string? OriginalOctets);

    private readonly record struct NotificationEntry(long Size, bool IsDirectory, FiletimeTimestamp LastWrite);

    private sealed record PendingNotification(Header Header, Open Open, ChangeNotifyFilter Filter, uint MaximumLength, bool Encrypted, bool SignedRequest)
    {
        public required Dictionary<NotificationName, NotificationEntry> Snapshot { get; set; }
        public long NextPoll { get; set; }
    }
}
