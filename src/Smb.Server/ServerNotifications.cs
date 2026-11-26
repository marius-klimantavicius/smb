using System.Buffers;
using System.Diagnostics;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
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
    private const int NotifyGroupSize = 8;
    private const int NotifyRecordSize = 12;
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
            NextPoll = Stopwatch.GetTimestamp() + PollIntervalTicks
        });
#if SMB_LIFECYCLE_PROBES
        options.LifecycleProbe?.PendingNotification(socket, id, pending[id]);
#endif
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
            var current = Snapshot(notification.Open, cancellationToken);
            ArrayBufferWriter<byte>? response = null;
            int maximumLength = (int)notification.MaximumLength;
            bool fit = AppendNotificationChanges(current, notification.Snapshot.Entries, 1,
                (notification.Filter & ChangeNotifyFilter.Size) != 0, maximumLength, ref response);
            if (fit && (notification.Filter & (ChangeNotifyFilter.FileName | ChangeNotifyFilter.DirectoryName)) != 0)
                AppendNotificationChanges(notification.Snapshot, current.Entries, 2, false, maximumLength, ref response);
            if (response is not null)
                FinishNotification(notification, StatusSuccess, response);
        }
    }

    private static bool AppendNotificationChanges(NotificationSnapshot snapshot, Dictionary<NotificationName, long> other,
        uint missingAction, bool reportSizeChanges, int maximumLength, ref ArrayBufferWriter<byte>? response)
    {
        // An unchanged snapshot or a single event needs no iteration layout.
        string? firstName = null;
        uint firstAction = 0;
        foreach (var (name, size) in snapshot.Entries)
        {
            uint action = GetNotificationAction(other, name, size, missingAction, reportSizeChanges);
            if (action == 0)
                continue;
            if (response is null)
            {
                response = new ArrayBufferWriter<byte>();
                response.GetSpan(HeaderSize);
                response.Advance(HeaderSize);
            }
            if (maximumLength - (response.WrittenCount - HeaderSize) < NotifyRecordSize)
                return false;
            if (firstName is not null)
                return AppendOrderedNotificationChanges(snapshot, other, missingAction, reportSizeChanges, response, maximumLength);

            firstName = name.Text;
            firstAction = action;
        }

        return firstName is null || TryAppendNotificationEvent(response!, firstAction, firstName, maximumLength);
    }

    private static bool AppendOrderedNotificationChanges(NotificationSnapshot snapshot, Dictionary<NotificationName, long> other,
        uint missingAction, bool reportSizeChanges, ArrayBufferWriter<byte> response, int maximumLength)
    {
        if (snapshot.UsesTable)
        {
            using var order = new NotificationMapOrder();
            foreach (var (name, size) in snapshot.Entries)
                order.Add(name.Text, GetNotificationAction(other, name, size, missingAction, reportSizeChanges));
            return order.AppendEvents(response, maximumLength);
        }

        // A small Go map occupies successive slots in a single group, starting at slot zero.
        int start = Math.Min(Random.Shared.Next(NotifyGroupSize), snapshot.Entries.Count);
        var entries = snapshot.Entries.GetEnumerator();
        for (int i = 0; i < start; i++)
            entries.MoveNext();
        if (!AppendEntries(ref entries, snapshot.Entries.Count - start))
            return false;
        entries = snapshot.Entries.GetEnumerator();
        return AppendEntries(ref entries, start);

        bool AppendEntries(ref Dictionary<NotificationName, long>.Enumerator entries, int count)
        {
            for (int i = 0; i < count; i++)
            {
                entries.MoveNext();
                var (name, size) = entries.Current;
                uint action = GetNotificationAction(other, name, size, missingAction, reportSizeChanges);
                if (action != 0 && !TryAppendNotificationEvent(response, action, name.Text, maximumLength))
                    return false;
            }
            return true;
        }
    }

    private static uint GetNotificationAction(Dictionary<NotificationName, long> other, NotificationName name, long size,
        uint missingAction, bool reportSizeChanges)
    {
        if (!other.TryGetValue(name, out long previous))
            return missingAction;
        return reportSizeChanges && size != previous ? 3u : 0u;
    }

    private static NotificationSnapshot Snapshot(Open open, CancellationToken cancellationToken)
    {
        var snapshot = new Dictionary<NotificationName, long>();
        bool usesTable = false;
        try
        {
            foreach (var info in EnumerateBackend(open.Handle, "*", cancellationToken))
            {
                // Go grows a full small map before checking whether the next write updates a key.
                usesTable |= snapshot.Count == NotifyGroupSize;
                snapshot[new NotificationName(info.Name, info.OriginalNameOctets)] = info.Size;
            }
        }
        catch (BackendEnumerationException)
        {
        }
        return new NotificationSnapshot(snapshot, usesTable);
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
        byte[] packet = response is null ? new byte[HeaderSize] : response.WrittenSpan.ToArray();
        notification.Header.EncodeAt(packet);
        QueueResponse(notification.Header, packet, notification.Encrypted);
    }

    internal static bool TryAppendNotificationEvent(ArrayBufferWriter<byte> output, uint action, string name, int maximumLength)
    {
        int remaining = maximumLength - (output.WrittenCount - HeaderSize) - NotifyRecordSize;
        if (remaining < 0)
            return false;

        int nameLength = name.Length * 2;
        if (name.AsSpan().ContainsAnyInRange('\uD800', '\uDFFF'))
        {
            nameLength = 0;
            foreach (var rune in name.EnumerateRunes())
                nameLength += 2;
        }
        if (nameLength > remaining)
            return false;

        int recordLength = NotifyRecordSize + nameLength;
        Span<byte> eventBody = output.GetSpan(recordLength);
        Span<byte> nameBody = eventBody[NotifyRecordSize..];
        // The pinned encoder writes the low 16 bits of each Unicode scalar.
        foreach (var rune in name.EnumerateRunes())
        {
            WriteUInt16LittleEndian(nameBody, unchecked((ushort)rune.Value));
            nameBody = nameBody[2..];
        }

        WriteUInt32LittleEndian(eventBody, 0);
        WriteUInt32LittleEndian(eventBody[4..], action);
        WriteUInt32LittleEndian(eventBody[8..], (uint)nameLength);
        output.Advance(recordLength);
        return true;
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

    // Distinct Go byte strings may encode to the same display text in a notification.
    private readonly record struct NotificationName(string Text, string? OriginalOctets);

    private readonly record struct NotificationSnapshot(Dictionary<NotificationName, long> Entries, bool UsesTable);

    // Based on Go 1.26 internal/runtime/maps. Copyright 2024 The Go Authors. See notices/go-filepath.LICENSE.
    // Iteration follows the physical layout of a fresh Swiss map without deletions or concurrent mutations.
    // Model its per-map salted hash with an independent 64-bit value
    // for each distinct name. Go's actual hash and entropy sources depend on the platform.
    private sealed class NotificationMapOrder : IDisposable
    {
        private const int MaximumTableCapacity = 1024;
        private NotificationTable[] directory = [new(2 * NotifyGroupSize, 0, 0)];
        private int depth;

        public void Add(string name, uint action)
        {
            ulong hash = unchecked((ulong)Random.Shared.NextInt64(long.MinValue, long.MaxValue));
            var slot = new NotificationSlot(hash, name, action);
            while (true)
            {
                int index = depth == 0 ? 0 : (int)(hash >> (64 - depth));
                var table = directory[index];
                if (table.Count < table.Capacity * 7 / NotifyGroupSize)
                {
                    table.Insert(slot);
                    return;
                }
                if (table.Capacity < MaximumTableCapacity)
                    table.Grow();
                else
                    Split(table);
            }
        }

        private void Split(NotificationTable table)
        {
            if (table.Depth == depth)
            {
                var expanded = new NotificationTable[directory.Length * 2];
                for (int index = 0; index < directory.Length; index++)
                {
                    var old = directory[index];
                    if (old.Index == index)
                        old.Index = index * 2;
                    expanded[index * 2] = old;
                    expanded[index * 2 + 1] = old;
                }
                directory = expanded;
                depth++;
            }

            int newDepth = table.Depth + 1;
            int aliases = 1 << (depth - newDepth);
            var left = new NotificationTable(MaximumTableCapacity, table.Index, newDepth);
            var right = new NotificationTable(MaximumTableCapacity, table.Index + aliases, newDepth);
            ulong splitBit = 1UL << (64 - newDepth);
            foreach (var slot in table.Slots)
            {
                if (slot.Name is not null)
                    ((slot.Hash & splitBit) == 0 ? left : right).Insert(slot);
            }
            directory.AsSpan(left.Index, aliases).Fill(left);
            directory.AsSpan(right.Index, aliases).Fill(right);
            table.Dispose();
        }

        public bool AppendEvents(ArrayBufferWriter<byte> response, int maximumLength)
        {
            // A random directory index can alias a table. Begin at the first alias, then visit each
            // table once using the same random slot offset reduced to that table's capacity.
            int start = directory[Random.Shared.Next(directory.Length)].Index;
            int offset = Random.Shared.Next(MaximumTableCapacity);
            int index = start;
            do
            {
                var table = directory[index];
                var slots = table.Slots;
                int mask = slots.Length - 1;
                for (int i = 0; i < slots.Length; i++)
                {
                    var slot = slots[(i + offset) & mask];
                    if (slot.Action != 0 && !TryAppendNotificationEvent(response, slot.Action, slot.Name!, maximumLength))
                        return false;
                }
                index = (index + (1 << (depth - table.Depth))) & (directory.Length - 1);
            } while (index != start);

            return true;
        }

        public void Dispose()
        {
            for (int index = 0; index < directory.Length;)
            {
                var table = directory[index];
                table.Dispose();
                index += 1 << (depth - table.Depth);
            }
        }

        private readonly record struct NotificationSlot(ulong Hash, string? Name, uint Action);

        private sealed class NotificationTable(int capacity, int index, int depth) : IDisposable
        {
            private NotificationSlot[] slots = ArrayPool<NotificationSlot>.Shared.Rent(capacity);
            public int Capacity { get; private set; } = capacity;
            public int Count { get; private set; }
            public int Index { get; set; } = index;
            public int Depth { get; } = depth;
            public ReadOnlySpan<NotificationSlot> Slots => slots.AsSpan(0, Capacity);

            public void Insert(NotificationSlot slot)
            {
                int mask = (Capacity / NotifyGroupSize) - 1;
                int group = (int)((slot.Hash >> 7) & (uint)mask);
                int step = 0;
                // Probe groups at triangular offsets, then use the first vacant slot in the group.
                while (slots[group * NotifyGroupSize + NotifyGroupSize - 1].Name is not null)
                    group = (group + ++step) & mask;
                int position = group * NotifyGroupSize;
                while (slots[position].Name is not null)
                    position++;
                slots[position] = slot;
                Count++;
            }

            public void Grow()
            {
                var previous = slots;
                int previousCapacity = Capacity;
                Capacity *= 2;
                slots = ArrayPool<NotificationSlot>.Shared.Rent(Capacity);
                Count = 0;

                // Reinsertion uses physical slot order. Using the source enumeration here would
                // change which names can lead the batch after growing past 14, 28, ... entries.
                foreach (var slot in previous.AsSpan(0, previousCapacity))
                {
                    if (slot.Name is not null)
                        Insert(slot);
                }
                ArrayPool<NotificationSlot>.Shared.Return(previous, clearArray: true);
            }

            public void Dispose() => ArrayPool<NotificationSlot>.Shared.Return(slots, clearArray: true);
        }
    }

    private sealed record PendingNotification(Header Header, Open Open, NotificationSnapshot Snapshot,
        ChangeNotifyFilter Filter, uint MaximumLength, bool Encrypted)
    {
        public long NextPoll { get; set; }
    }
}
