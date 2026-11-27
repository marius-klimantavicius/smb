using Smb.Wire;
using static Smb.Wire.WireConstants;

namespace Smb.Server;

internal sealed class ByteRangeLocks
{
    private readonly Lock _sync = new Lock();
    private readonly Dictionary<object, File> _files = [];

    public File Attach(object identity)
    {
        lock (_sync)
        {
            if (!_files.TryGetValue(identity, out var file))
                _files.Add(identity, file = new File(identity));
            file.OpenCount++;
            return file;
        }
    }

    public void Detach(File file, object owner)
    {
        file.Release(owner);
        lock (_sync)
        {
            if (--file.OpenCount == 0)
                _files.Remove(file.Identity);
        }
    }

    internal sealed class File
    {
        private List<Range>? _ranges;

        public object Identity { get; }
        public int OpenCount { get; set; }
        // Hold across the conflict check and the backend read or write.
        public Lock Sync { get; }

        public File(object identity)
        {
            Identity = identity;
            Sync = new Lock();
        }

        public uint Apply(object owner, ReadOnlySpan<LockElement> elements)
        {
            lock (Sync)
            {
                var batch = elements.Length > 1;
                var unlocking = (elements[0].Flags & LockFlagUnlock) != 0;
                // Commit a batch of acquisitions together. Apply unlocks in order.
                var updated = !unlocking && batch && _ranges is not null ? new List<Range>(_ranges) : _ranges ?? [];
                foreach (var element in elements)
                {
                    var operation = element.Flags & ~LockFlagFailImmediately;
                    var failImmediately = (element.Flags & LockFlagFailImmediately) != 0;
                    var valid = unlocking
                        ? operation == LockFlagUnlock
                        : operation is (LockFlagSharedLock or LockFlagExclusiveLock) && (!batch || failImmediately);
                    if (!valid)
                        return StatusInvalidParameter;

                    // Allow the last byte offset without overflowing the exclusive end.
                    var end = (UInt128)element.Offset + element.Length;
                    if (end > (UInt128)ulong.MaxValue + 1)
                        return StatusInvalidLockRange;

                    if (unlocking)
                    {
                        var index = updated.FindIndex(range => ReferenceEquals(range.Owner, owner) &&
                            range.Offset == element.Offset && range.Length == element.Length);
                        if (index < 0)
                            return StatusRangeNotLocked;
                        updated.RemoveAt(index);
                        continue;
                    }

                    var exclusive = operation == LockFlagExclusiveLock;
                    if (updated.Exists(range => range.Conflicts(owner, element.Offset, end, exclusive, acquiringLock: true)))
                        return failImmediately ? StatusLockNotGranted : StatusLockConflict;
                    updated.Add(new Range(owner, element.Offset, element.Length, exclusive));
                }

                _ranges = updated.Count > 0 ? updated : null;
                return StatusSuccess;
            }
        }

        public bool ConflictsWithIo(object owner, ulong offset, uint length, bool exclusive)
        {
            if (length == 0 || _ranges is null)
                return false;

            var end = (UInt128)offset + length;
            foreach (var range in _ranges)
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
                _ranges?.RemoveAll(range => ReferenceEquals(range.Owner, owner));
                if (_ranges?.Count == 0)
                    _ranges = null;
            }
        }
    }

    private readonly record struct Range
    {
        public object Owner { get; init; }
        public ulong Offset { get; init; }
        public ulong Length { get; init; }
        public bool Exclusive { get; init; }

        public Range(object Owner, ulong Offset, ulong Length, bool Exclusive)
        {
            this.Owner = Owner;
            this.Offset = Offset;
            this.Length = Length;
            this.Exclusive = Exclusive;
        }

        public void Deconstruct(out object Owner, out ulong Offset, out ulong Length, out bool Exclusive)
        {
            Owner = this.Owner;
            Offset = this.Offset;
            Length = this.Length;
            Exclusive = this.Exclusive;
        }

        public bool Conflicts(object requester, ulong offset, UInt128 end, bool exclusive, bool acquiringLock)
        {
            if (Offset >= end || offset >= (UInt128)Offset + Length)
                return false;

            return Exclusive ? !ReferenceEquals(Owner, requester) || (exclusive && acquiringLock) : exclusive;
        }
    }
}
