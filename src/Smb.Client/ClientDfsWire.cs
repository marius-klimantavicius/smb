using System.Text;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal static class ClientDfsWire
{
    internal const uint PathNotCovered = 0xC0000257;
    internal const uint DfsUnavailable = 0xC000026D;
    internal const uint NotFound = 0xC0000225;
    internal const uint NotSameDevice = 0xC00000D4;
    internal const uint NoSuchFile = 0xC000000F;

    private const string Format = "DFS referral response";
    private static readonly WireId NoFile = new WireId(Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));
    private static readonly Encoding Utf16Strict = new UnicodeEncoding(false, false, true);

    internal static byte[] EncodeRequest(string path, int maxOutput)
    {
        if (path.Contains('\0') || path.Length > (ushort.MaxValue - 4) / 2)
            throw new SmbInternalException("Invalid DFS referral request path.");

        var input = new byte[4 + path.Length * 2];
        Put16(input, 4);
        Utf16(path, input.AsSpan(2));
        return ClientRequestWire.EncodeIoctl(new ClientIoctlRequest(FSCTLDfsGetReferrals, NoFile,
            0, 0, 0, 0, 0, (uint)maxOutput, 1, input));
    }

    internal static DfsReferral DecodeResponse(ReadOnlySpan<byte> bytes, string requestPath)
    {
        if (bytes.Length < 8)
            throw Broken(Format);
        var count = U16(bytes[2..]);
        if (count == 0)
            throw new FileNotFoundException("file does not exist", new SmbResponseException(StatusObjectPathNotFound));

        var consumed = U16(bytes);
        var prefixLength = consumed / 2;
        if ((consumed & 1) != 0 || prefixLength == 0 || prefixLength > requestPath.Length ||
            (prefixLength < requestPath.Length && requestPath[prefixLength] != '\\' && requestPath[prefixLength - 1] != '\\'))
            throw Broken(Format);
        var prefix = requestPath[..prefixLength].TrimEnd('\\');
        _ = DfsPath.Parse(prefix);

        var version = bytes.Length >= 10 ? U16(bytes[8..]) : 0;
        var entrySize = version switch { 1 => 10, 2 => 22, 3 or 4 => 34, _ => throw Broken(Format) };
        if (count > (bytes.Length - 8) / entrySize)
            throw Broken(Format);

        var entriesEnd = 8;
        for (var i = 0; i < count; i++)
        {
            if (bytes.Length - entriesEnd < entrySize)
                throw Broken(Format);
            var entry = bytes[entriesEnd..];
            var size = U16(entry[2..]);
            if (U16(entry) != version || size < entrySize || size > entry.Length || (size & 1) != 0)
                throw Broken(Format);
            entriesEnd += size;
        }

        var targets = new DfsPath[count];
        var ttl = version == 1 ? 0u : uint.MaxValue;
        var position = 8;
        for (var i = 0; i < count; i++)
        {
            var entry = bytes[position..];
            var size = U16(entry[2..]);
            if (version >= 3 && (U16(entry[6..]) & 2) != 0)
                throw Broken(Format);

            var address = version switch
            {
                1 => ReadString(entry[8..size]),
                2 => ReadAddress(bytes, position, U16(entry[20..]), entrySize, size, entriesEnd),
                _ => ReadAddress(bytes, position, U16(entry[16..]), entrySize, size, entriesEnd),
            };
            targets[i] = DfsPath.Parse(address);
            if (version > 1)
                ttl = Math.Min(ttl, U32(entry[(version == 2 ? 12 : 8)..]));
            position += size;
        }

        var interlink = (U32(bytes[4..]) & 3) == 1;
        return new DfsReferral(prefix, targets, interlink, Environment.TickCount64 + ttl * 1000L);
    }

    private static string ReadAddress(ReadOnlySpan<byte> bytes, int position, int offset, int minimum, int size,
        int entriesEnd)
    {
        var start = position + offset;
        if ((offset & 1) != 0 || offset < minimum || start >= bytes.Length)
            throw Broken(Format);
        if (offset < size)
            return ReadString(bytes[start..(position + size)]);
        if (start < entriesEnd)
            throw Broken(Format);
        return ReadString(bytes[start..]);
    }

    private static string ReadString(ReadOnlySpan<byte> bytes)
    {
        for (var i = 0; i + 1 < bytes.Length; i += 2)
        {
            if (U16(bytes[i..]) != 0)
                continue;
            try
            {
                return Utf16Strict.GetString(bytes[..i]);
            }
            catch (DecoderFallbackException)
            {
                throw Broken(Format);
            }
        }
        throw Broken(Format);
    }
}

internal sealed class DfsPath
{
    internal string Host { get; }
    internal string TreePath { get; }
    internal string RelativePath { get; }

    private DfsPath(string host, string treePath, string relativePath)
    {
        Host = host;
        TreePath = treePath;
        RelativePath = relativePath;
    }

    internal static DfsPath Parse(string path)
    {
        var start = path.StartsWith(@"\\", StringComparison.Ordinal) ? 2 : 1;
        if (path.Length <= start || path[0] != '\\' || path.IndexOfAny(['/', '\0']) >= 0)
            throw Broken("DFS referral path");
        var separator = path.IndexOf('\\', start);
        if (separator <= start)
            throw Broken("DFS referral path");
        var end = path.IndexOf('\\', separator + 1);
        if (end < 0)
            end = path.Length;
        var host = path[start..separator];
        var share = path[(separator + 1)..end];
        if (share is "" or "." or ".." || Uri.CheckHostName(host) == UriHostNameType.Unknown)
            throw Broken("DFS referral path");

        return new DfsPath(host, @"\\" + path[start..end], path[end..].Trim('\\'));
    }
}

internal sealed class DfsReferral
{
    internal string Prefix { get; }
    internal IReadOnlyList<DfsPath> Targets { get; }
    internal bool IsInterlink { get; }
    internal long ExpiresAt { get; }

    internal DfsReferral(string prefix, IReadOnlyList<DfsPath> targets, bool isInterlink, long expiresAt)
    {
        Prefix = prefix;
        Targets = targets;
        IsInterlink = isInterlink;
        ExpiresAt = expiresAt;
    }
}
