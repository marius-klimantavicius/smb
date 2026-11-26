// Adapted from the Go 1.26 runtime. See THIRD-PARTY-NOTICES.txt for the BSD license.
namespace Smb;

internal static class GoSliceGrowth
{
    // Capacity after appending one element to a full slice.
    internal static long AppendOne(int capacity, int elementSize, bool containsPointers = false)
    {
        long elements = capacity < 256
            ? Math.Max(1, 2 * capacity)
            : capacity + ((capacity + 3L * 256) >> 2);
        long bytes = elements * elementSize;
        const int maxSmallSize = 32768;
        const int mallocHeaderSize = 8;
        int minSizeForMallocHeader = IntPtr.Size * IntPtr.Size * 8;
        int headerSize = containsPointers && bytes > minSizeForMallocHeader && bytes <= maxSmallSize - mallocHeaderSize
            ? mallocHeaderSize
            : 0;
        ReadOnlySpan<ushort> sizeClasses =
        [
            8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256,
            288, 320, 352, 384, 416, 448, 480, 512, 576, 640, 704, 768, 896, 1024, 1152, 1280,
            1408, 1536, 1792, 2048, 2304, 2688, 3072, 3200, 3456, 4096, 4864, 5376, 6144, 6528,
            6784, 6912, 8192, 9472, 9728, 10240, 10880, 12288, 13568, 14336, 16384, 18432, 19072,
            20480, 21760, 24576, 27264, 28672, maxSmallSize,
        ];
        foreach (ushort size in sizeClasses)
        {
            if (size >= bytes + headerSize)
                return (size - headerSize) / elementSize;
        }

        const int pageSize = 8192;
        return ((bytes + pageSize - 1) & ~(pageSize - 1L)) / elementSize;
    }
}
