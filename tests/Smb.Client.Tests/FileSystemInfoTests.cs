using System.Globalization;
using Smb.Client;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestFileSystemInfoAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "file-system-info.tsv")))
        {
            if (line.StartsWith('#'))
                continue;

            var row = line.Split('\t');
            var payload = Convert.FromHexString(row[1]);
            var values = Array.ConvertAll(row[2..], value => ulong.Parse(value, CultureInfo.InvariantCulture));
            var expected = new SmbFileSystemInfo(values[0], values[1], values[2], values[3], values[4]);

            var byPath = share.StatFileSystemAsync("directory", token);
            await peer.RespondCreateAsync(token, attributes: FileAttributes.Directory, expectedPath: "directory");
            await RespondFileSystemInfoAsync(peer, payload, token);
            await peer.RespondCloseAsync(token);
            CheckFileSystemInfo(await byPath, expected, $"share ({row[0]})");

            var opening = share.OpenAsync("remote.bin", token);
            await peer.RespondCreateAsync(token, expectedPath: "remote.bin");
            var file = await opening;
            var byHandle = file.StatFileSystemAsync(token);
            await RespondFileSystemInfoAsync(peer, payload, token);
            CheckFileSystemInfo(await byHandle, expected, $"open file ({row[0]})");
            var closing = file.CloseAsync(token);
            await peer.RespondCloseAsync(token);
            await closing;
        }
    }

    private static async Task RespondFileSystemInfoAsync(Peer peer, byte[] payload, CancellationToken token)
    {
        var query = await peer.ReceiveAsync(CmdQueryInfo, token);
        var request = ClientRequestWire.DecodeQueryInfo(query.Body);
        if (request.InfoType != InfoFilesystem || request.FileInfoClass != FileFsFullSizeInformation ||
            request.OutputBufferLength != 32)
            throw new InvalidOperationException("Expected a 32-byte FILE_FS_FULL_SIZE_INFORMATION query.");
        await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(payload), token);
    }

    private static void CheckFileSystemInfo(ISmbFileSystemInfo result, SmbFileSystemInfo expected, string operation)
    {
        var actual = new SmbFileSystemInfo(result.BlockSize, result.FragmentSize, result.TotalBlockCount,
            result.FreeBlockCount, result.AvailableBlockCount);
        if (actual != expected)
            throw new InvalidOperationException($"Unexpected filesystem info for {operation}. Expected {expected}, received {actual}.");
    }
}
