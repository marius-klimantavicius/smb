using System.Buffers;
using System.Diagnostics;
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
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(500);
    private const int MaximumPendingNotifications = 1024;
    private readonly Dictionary<ulong, PendingNotification> pending = [];
    private ulong nextAsyncId;

    private uint ChangeNotify(ReadOnlyMemory<byte> message, Header header, Tree tree,
        ArrayBufferWriter<byte> output, bool encrypted, CancellationToken cancellationToken)
    {
        if (message.Length < HeaderSize + 32)
            return Error(output, StatusInvalidParameter);
        var body = message.Span[HeaderSize..];
        var fileId = new WireId(body[8..24]);
        if (!tree.Opens.TryGetValue(fileId, out var open))
            return Error(output, StatusInvalidHandle);
        if (pending.Count == MaximumPendingNotifications)
            return Error(output, StatusInsufficientResources);

        ulong id = ++nextAsyncId;
        var final = Header.Create(CmdChangeNotify);
        final.MessageId = header.MessageId;
        final.SessionId = header.SessionId;
        final.CreditCharge = header.CreditCharge;
        final.Credit = header.Credit;
        final.Flags = FlagServerToRedir | FlagAsyncCommand;
        final.AsyncId = id;
        pending.Add(id, new PendingNotification(final, open, Snapshot(open, cancellationToken),
            (ChangeNotifyFilter)ReadUInt32LittleEndian(body[24..]),
            Math.Min(ReadUInt32LittleEndian(body[4..]), MaximumTransactSize), encrypted)
        {
            LastPoll = Stopwatch.GetTimestamp()
        });
        header.Flags = FlagServerToRedir | FlagAsyncCommand;
        header.AsyncId = id;
        return StatusPending;
    }

    private uint Cancel(Header header, ulong asyncId, ArrayBufferWriter<byte> output)
    {
        PendingNotification? notification = asyncId != 0
            ? pending.GetValueOrDefault(asyncId)
            : pending.Values.FirstOrDefault(item => item.Header.MessageId == header.MessageId &&
                item.Header.SessionId == header.SessionId);

        if (notification is not null && notification.Header.SessionId == header.SessionId)
            FinishNotification(notification, StatusCancelled);

        WireResponses.FlushResponseAppend(output);
        return StatusSuccess;
    }

    private TimeSpan GetPollDelay()
    {
        long oldest = pending.Values.Min(item => item.LastPoll);
        var wait = PollInterval - Stopwatch.GetElapsedTime(oldest);
        return wait > TimeSpan.Zero ? wait : TimeSpan.Zero;
    }

    private void PollNotifications(CancellationToken cancellationToken)
    {
        foreach (var notification in pending.Values)
        {
            if (Stopwatch.GetElapsedTime(notification.LastPoll) < PollInterval)
                continue;
            notification.LastPoll = Stopwatch.GetTimestamp();
            var current = Snapshot(notification.Open, cancellationToken);
            var events = new List<(uint Action, string Name)>();
            foreach (var (name, size) in current)
            {
                if (!notification.Snapshot.TryGetValue(name, out long previous))
                    events.Add((1, name));
                else if (size != previous && (notification.Filter & ChangeNotifyFilter.Size) != 0)
                    events.Add((3, name));
            }
            if ((notification.Filter & (ChangeNotifyFilter.FileName | ChangeNotifyFilter.DirectoryName)) != 0)
            {
                foreach (string name in notification.Snapshot.Keys)
                {
                    if (!current.ContainsKey(name))
                        events.Add((2, name));
                }
            }
            if (events.Count > 0)
                FinishNotification(notification, StatusSuccess, events);
        }
    }

    private static Dictionary<string, long> Snapshot(Open open, CancellationToken cancellationToken)
    {
        var snapshot = new Dictionary<string, long>(StringComparer.Ordinal);
        try
        {
            foreach (var info in open.Handle.Enumerate("*", cancellationToken))
                snapshot[info.Name] = info.Size;
        }
        catch (Exception error) when (IsBackendError(error))
        {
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
        List<(uint Action, string Name)>? events = null)
    {
        pending.Remove(notification.Header.AsyncId);
        notification.Header.Status = status;
        var output = new ArrayBufferWriter<byte>();
        notification.Header.Append(output);
        if (events is not null)
        {
            foreach (var (action, name) in events)
            {
                var bytes = Utf16ToBytes(name);
                const int fixedSize = 12;
                if (output.WrittenCount - HeaderSize + fixedSize + bytes.Length > notification.MaximumLength)
                    break;
                Span<byte> eventBody = output.GetSpan(fixedSize)[..fixedSize];
                eventBody.Clear();
                WriteUInt32LittleEndian(eventBody[4..], action);
                WriteUInt32LittleEndian(eventBody[8..], (uint)bytes.Length);
                output.Advance(fixedSize);
                output.Write(bytes);
            }
        }
        QueueResponse(notification.Header, output.WrittenSpan.ToArray(), notification.Encrypted);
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

    private sealed record PendingNotification(Header Header, Open Open, Dictionary<string, long> Snapshot,
        ChangeNotifyFilter Filter, uint MaximumLength, bool Encrypted)
    {
        public long LastPoll { get; set; }
    }
}
