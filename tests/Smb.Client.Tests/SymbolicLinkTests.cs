using System.Globalization;
using Smb.Client;
using static Smb.Client.ClientFileWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestCreateSymbolicLinkAsync(CancellationToken token)
    {
        const string linkPath = "link";
        await using var peer = await Peer.CreateAsync(token);
        var share = await peer.MountAsync(token);
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "symlink-targets.tsv")))
        {
            if (line.StartsWith('#'))
                continue;

            var row = line.Split('\t');
            var target = row[0];
            var symlink = share.CreateSymbolicLinkAsync(target, linkPath, token);
            var create = await peer.ReceiveAsync(CmdCreate, token);
            var open = ClientRequestWire.DecodeCreate(create.Body);
            if (open.Name != linkPath || open.DesiredAccess != (FileWriteAttributes | DeleteAccess) ||
                open.FileAttributes != AttributeReparsePoint || open.ShareAccess != ShareReadWrite ||
                open.CreateDisposition != FileCreate || open.CreateOptions != OpenReparsePoint)
                throw new InvalidOperationException($"Unexpected symlink CREATE for target '{target}'.");
            await peer.RespondCreateAsync(create, token, size: 0, attributes: FileAttributes.ReparsePoint);

            var ioctl = await peer.ReceiveAsync(CmdIoctl, token);
            var request = ClientRequestWire.DecodeIoctl(ioctl.Body);
            if (request.ControlCode != SetReparsePoint || request.Flags != 1 || request.FileId != Peer.FileId ||
                request.MaxInputResponse != 0 || request.OutputCount != 0 || request.MaxOutputResponse != 0)
                throw new InvalidOperationException($"Unexpected symlink IOCTL for target '{target}'.");
            CheckSymlinkRecord(request.Input.Span, row);
            await peer.RespondAsync(ioctl,
                ClientResponseWire.EncodeIoctl(request.ControlCode, request.FileId, request.Flags, null, null), token);
            await peer.RespondCloseAsync(token);
            await symlink;
        }

        var invalid = share.CreateSymbolicLinkAsync("C:", linkPath, token);
        var disconnect = share.UnmountAsync(token);
        var tree = await peer.ReceiveAsync(CmdTreeDisconnect, token);
        await peer.RespondAsync(tree, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), token);
        await disconnect;
        try
        {
            await invalid;
        }
        catch (ArgumentException error) when (error.ParamName == "target" && error.Message == "invalid argument" && SmbFileErrors.IsInvalidArgument(error))
        {
            return;
        }
        throw new InvalidOperationException("Expected an argument error for the bare ASCII drive prefix.");
    }

    private static void CheckSymlinkRecord(ReadOnlySpan<byte> record, string[] row)
    {
        var length = record.Length - 8;
        if (record.Length < 20 || U32(record) != ClientErrorWire.SymlinkTag || U16(record[4..]) != length)
            throw new InvalidOperationException($"Expected a symbolic link reparse record for target '{row[0]}'.");

        var names = ClientErrorWire.ReadLinkNames(record[8..], length, "symbolic link reparse record");
        var flags = uint.Parse(row[3], CultureInfo.InvariantCulture);
        if (names.SubstituteName != row[1] || names.PrintName != row[2] || names.Flags != flags)
            throw new InvalidOperationException($"Target '{row[0]}' encoded substitute '{names.SubstituteName}', " +
                $"print name '{names.PrintName}', and flags {names.Flags}. Expected '{row[1]}', '{row[2]}', and {flags}.");
    }
}
