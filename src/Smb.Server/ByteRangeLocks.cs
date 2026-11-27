using Smb.Wire;
using static Smb.Wire.WireConstants;

namespace Smb.Server;

internal sealed class ByteRangeLocks
{
    private readonly Lock sync = new();
    private readonly Dictionary<object, File> files = [];

    public File Attach(object identity)
    {
        lock (sync)
        {
            if (!files.TryGetValue(identity, out var file))
                files.Add(identity, file = new File(identity));
            file.OpenCount++;
            return file;
        }
    }

    public void Detach(File file, object owner)
    {
        file.Release(owner);
        lock (sync)
        {
            if (--file.OpenCount == 0)
                files.Remove(file.Identity);
        }
    }

    internal sealed class File(object identity)
    {
        private List<Range>? ranges;

        public object Identity { get; } = identity;
        public int OpenCount { get; set; }
        // Hold across the conflict check and the backend read or write.
        public Lock Sync { get; } = new();

        public uint Apply(object owner, ReadOnlySpan<LockElement> elements)
        {
            lock (Sync)
            {
                bool batch = elements.Length > 1;
                bool unlocking = (elements[0].Flags & LockFlagUnlock) != 0;
                // Commit a batch of acquisitions together. Apply unlocks in order.
                List<Range> updated = !unlocking && batch && ranges is not null ? new(ranges) : ranges ?? [];
                foreach (var element in elements)
                {
                    uint operation = element.Flags & ~LockFlagFailImmediately;
                    bool failImmediately = (element.Flags & LockFlagFailImmediately) != 0;
                    bool valid = unlocking
                        ? operation == LockFlagUnlock
                        : operation is (LockFlagSharedLock or LockFlagExclusiveLock) && (!batch || failImmediately);
                    if (!valid)
                        return StatusInvalidParameter;

                    // Allow the last byte offset without overflowing the exclusive end.
                    UInt128 end = (UInt128)element.Offset + element.Length;
                    if (end > (UInt128)ulong.MaxValue + 1)
                        return StatusInvalidLockRange;

                    if (unlocking)
                    {
                        int index = updated.FindIndex(range => ReferenceEquals(range.Owner, owner) &&
                            range.Offset == element.Offset && range.Length == element.Length);
                        if (index < 0)
                            return StatusRangeNotLocked;
                        updated.RemoveAt(index);
                        continue;
                    }

                    bool exclusive = operation == LockFlagExclusiveLock;
                    if (updated.Exists(range => range.Conflicts(owner, element.Offset, end, exclusive, acquiringLock: true)))
                        return failImmediately ? StatusLockNotGranted : StatusLockConflict;
                    updated.Add(new Range(owner, element.Offset, element.Length, exclusive));
                }

                ranges = updated.Count > 0 ? updated : null;
                return StatusSuccess;
            }
        }

        public bool ConflictsWithIo(object owner, ulong offset, uint length, bool exclusive)
        {
            if (length == 0 || ranges is null)
                return false;

            UInt128 end = (UInt128)offset + length;
            foreach (var range in ranges)
            {
                if (range.Conflicts(owner, offset, end, exclusive, acquiringLock: false))
                    return true;
            }
            return false;
        }

        public void Release(object owner)
        {
            lock (Sync)
            {
                ranges?.RemoveAll(range => ReferenceEquals(range.Owner, owner));
                if (ranges?.Count == 0)
                    ranges = null;
            }
        }
    }

    private readonly record struct Range(object Owner, ulong Offset, ulong Length, bool Exclusive)
    {
        public bool Conflicts(object requester, ulong offset, UInt128 end, bool exclusive, bool acquiringLock)
        {
            if (Offset >= end || offset >= (UInt128)Offset + Length)
                return false;

            return Exclusive ? !ReferenceEquals(Owner, requester) || (exclusive && acquiringLock) : exclusive;
        }
    }
}
