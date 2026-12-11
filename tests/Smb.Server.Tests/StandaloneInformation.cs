using System.Buffers;
using System.Net;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.WireConstants;

internal static class StandaloneInformation
{
    private const uint ReadOnly = 0x01, Hidden = 0x02, DirectoryAttribute = 0x10, Archive = 0x20, Normal = 0x80;
    private const uint FileNonDirectoryFile = 0x40;
    private const byte FileFsControlInformation = 6, FileFsObjectIdInformation = 8;
    private static readonly DateTime InitialWrite = new DateTime(2024, 1, 2, 3, 4, 5, DateTimeKind.Utc);
    private static readonly DateTime InitialAccess = InitialWrite.AddDays(-1);
    private static readonly DateTime UpdatedWrite = InitialWrite.AddDays(1);
    private static readonly DateTime UpdatedAccess = InitialWrite.AddDays(2);

    public static async Task RunAsync()
    {
        using var scratch = new Scratch();
        var accounts = new MemoryCredentials();
        accounts.Add("TEST", "alice", "secret");

        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(scratch.Path))],
            Authentication = NtlmServer.CreateFactory(accounts, "SRV"),
            RequireSigning = true,
        });
        var listening = server.ListenAndServeAsync();

        try
        {
            await CompareAsync(server.LocalEndPoint!, scratch.Path, pinnedGo: false);
        }
        finally
        {
            await server.DisposeAsync();
            await listening;
        }
    }

    public static async Task CompareAsync(EndPoint endpoint, string root, bool pinnedGo)
    {
        await using var peer = await Peer.ConnectAsync(endpoint);
        await peer.NegotiateAsync(DialectSMB302);
        await peer.AuthenticateNtlmAsync("alice", "secret", "TEST");
        await peer.TreeConnectAsync("share");

        var file = Path.Combine(root, "metadata.txt");
        var directory = Path.Combine(root, "metadata-dir");
        File.WriteAllBytes(file, "payload"u8.ToArray());
        Directory.CreateDirectory(directory);

        var (handle, _) = await OpenAsync(peer, "metadata.txt", FileNonDirectoryFile);
        var (dir, directorySize) = await OpenAsync(peer, "metadata-dir", FileDirectoryFile);
        await CheckAttributesAsync(peer, handle, file, pinnedGo);
        await SetAsync(peer, handle, InfoFile, FileEndOfFileInformation, Unsigned64(10));
        await CheckUnsupportedFileClassesAsync(peer, handle);
        if (!pinnedGo)
            await CheckLocalFileOperationsAsync(peer, root);

        if (pinnedGo)
        {
            await SetAsync(peer, handle, InfoFile, FileAllocationInformation, Unsigned64(4096), StatusNotSupported);
            foreach (var infoClass in new[] { FileAlternateNameInformation, FileStreamInformation, FileNormalizedNameInformation })
                CheckError(peer, await peer.QueryInfoAsync(handle, InfoFile, infoClass, 256, StatusInvalidParameter));
        }
        else
        {
            await CheckStreamInformationAsync(peer, handle, dir);
            CheckError(peer, await peer.QueryInfoAsync(handle, InfoFile, FileNormalizedNameInformation, 256, StatusNotSupported));
        }

        await CheckFilesystemClassesAsync(peer, handle, pinnedGo);
        await CheckFilesystemClassesAsync(peer, dir, pinnedGo);

        Directory.SetLastWriteTimeUtc(directory, InitialWrite);
        await CheckFileInformationAsync(peer, dir, InitialWrite, directorySize, DirectoryAttribute, pinnedGo);
        await peer.CloseAsync(dir);
        foreach (var pending in new byte[] { 1, 0 })
        {
            await SetAsync(peer, handle, InfoFile, FileDispositionInformation, [pending]);

            var reply = await peer.QueryInfoAsync(handle, InfoFile, FileStandardInfoClass, 24);
            var standard = GetQueryPayload(peer, reply, 24);
            Check(ReadUInt64LittleEndian(standard) == 10 && ReadUInt64LittleEndian(standard.AsSpan(8)) == 10 && standard[20] == pending, "standard information after end-of-file and disposition updates");
        }

        var read = await peer.ReadAsync(handle, 10);
        Check(read.Body[16..].SequenceEqual("payload\0\0\0"u8), "file contents after unsupported SET_INFO");
        await peer.CloseAsync(handle);
        Check(File.ReadAllBytes(file).AsSpan().SequenceEqual("payload\0\0\0"u8), "disk contents after unsupported SET_INFO");
        Check(!File.Exists(Path.Combine(root, "hardlink.txt")), "link destination after unsupported SET_INFO");

        await CheckMovedParentAsync(peer, root);
        Console.WriteLine("Standalone signed NTLMv2 file and filesystem information passed.");
    }

    private static async Task CheckAttributesAsync(Peer peer, WireId id, string path, bool pinnedGo)
    {
        const UnixFileMode initialMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, initialMode);

        var initialAttributes = File.GetAttributes(path);
        File.SetLastWriteTimeUtc(path, InitialWrite);
        File.SetLastAccessTimeUtc(path, InitialAccess);

        try
        {
            foreach (var mask in new[] { 0u, ReadOnly, Archive, Normal })
            {
                await SetAsync(peer, id, InfoFile, FileBasicInfoClass, Basic(mask));
                Check(File.GetLastWriteTimeUtc(path) == InitialWrite && File.GetLastAccessTimeUtc(path) == InitialAccess, $"disk timestamps after attribute mask 0x{mask:X}");
                Check(File.GetAttributes(path) == initialAttributes, $"disk attributes after mask 0x{mask:X}");
                if (!OperatingSystem.IsWindows())
                    Check(File.GetUnixFileMode(path) == initialMode, $"Unix permissions after mask 0x{mask:X}");
            }

            await SetAsync(peer, id, InfoFile, FileBasicInfoClass, Basic(change: UpdatedAccess));
            Check(File.GetLastWriteTimeUtc(path) == InitialWrite && File.GetLastAccessTimeUtc(path) == InitialAccess, "disk timestamps after setting change time alone");

            await SetAsync(peer, id, InfoFile, FileBasicInfoClass, Basic(Hidden | Archive, UpdatedAccess, UpdatedWrite));
            Check(File.GetLastWriteTimeUtc(path) == UpdatedWrite && File.GetLastAccessTimeUtc(path) == UpdatedAccess, "disk timestamps after setting access, write and hidden attributes together");
            if (OperatingSystem.IsWindows())
                Check(File.GetAttributes(path) == (initialAttributes | FileAttributes.ReadOnly), "Windows attributes after hidden");
            else
                Check(File.GetUnixFileMode(path) == UnixFileMode.UserRead, "Unix permissions after hidden");

            await SetAsync(peer, id, InfoFile, FileBasicInfoClass, Basic(Normal));
            Check(File.GetAttributes(path).HasFlag(FileAttributes.ReadOnly), "normal leaves the disk read-only bit set");
            await CheckFileInformationAsync(peer, id, UpdatedWrite, 7, Archive, pinnedGo);
        }
        finally
        {
            if (OperatingSystem.IsWindows())
                File.SetAttributes(path, initialAttributes);
            else
                File.SetUnixFileMode(path, initialMode);
        }
    }

    private static async Task CheckFileInformationAsync(Peer peer, WireId id, DateTime modified, ulong size, uint attributes, bool pinnedGo)
    {
        foreach (var (infoClass, length) in new (byte, int)[] { (FileBasicInfoClass, 40), (FileStandardInfoClass, 24), (FileAllInformation, pinnedGo ? 84 : 101), (FileNetworkOpenInformation, 56) })
        {
            var before = DateTime.UtcNow.AddMilliseconds(-1);
            var reply = await peer.QueryInfoAsync(id, InfoFile, infoClass, 256);
            var payload = GetQueryPayload(peer, reply, length);
            var expected = new byte[length];
            if (infoClass != FileStandardInfoClass)
            {
                var change = ReadUInt64LittleEndian(payload.AsSpan(24));
                Check(change >= (ulong)before.ToFileTimeUtc() && change <= (ulong)DateTime.UtcNow.AddMilliseconds(1).ToFileTimeUtc(), $"fresh change time in file information class {infoClass}");

                var stamp = (ulong)modified.ToFileTimeUtc();
                WriteUInt64LittleEndian(expected, stamp);
                WriteUInt64LittleEndian(expected.AsSpan(8), stamp);
                WriteUInt64LittleEndian(expected.AsSpan(16), stamp);
                WriteUInt64LittleEndian(expected.AsSpan(24), change);
                WriteUInt32LittleEndian(expected.AsSpan(infoClass == FileNetworkOpenInformation ? 48 : 32), attributes);
            }

            if (infoClass != FileBasicInfoClass)
            {
                var offset = infoClass switch { FileStandardInfoClass => 0, FileAllInformation => 40, _ => 32 };
                WriteUInt64LittleEndian(expected.AsSpan(offset), size);
                WriteUInt64LittleEndian(expected.AsSpan(offset + 8), size);
                if (infoClass != FileNetworkOpenInformation)
                {
                    expected[offset + 16] = 1;
                    expected[offset + 21] = attributes == DirectoryAttribute ? (byte)1 : (byte)0;
                }
            }

            Check(payload.AsSpan().SequenceEqual(expected), $"file information class {infoClass} payload {Convert.ToHexString(payload)}");
        }
    }

    private static async Task CheckStreamInformationAsync(Peer peer, WireId file, WireId directory)
    {
        CheckError(peer, await peer.QueryInfoAsync(file, InfoFile, FileAlternateNameInformation, 256, StatusNotSupported));
        CheckError(peer, await peer.QueryInfoAsync(file, InfoFile, FileAllInformation, 99, StatusInfoLengthMismatch));

        var all = GetQueryPayload(peer, await peer.QueryInfoAsync(file, InfoFile, FileAllInformation, 100), 100);
        Check(ReadUInt32LittleEndian(all.AsSpan(96)) == 0, "empty file name at the unpadded FileAllInformation limit");
        CheckError(peer, await peer.QueryInfoAsync(file, InfoFile, FileStreamInformation, 23, StatusInfoLengthMismatch));

        var overflow = await peer.QueryInfoAsync(file, InfoFile, FileStreamInformation, 37, StatusBufferOverflow);
        GetQueryPayload(peer, overflow, 0);
        GetQueryPayload(peer, await peer.QueryInfoAsync(directory, InfoFile, FileStreamInformation, 24), 0);

        var stream = GetQueryPayload(peer, await peer.QueryInfoAsync(file, InfoFile, FileStreamInformation, 38), 38);
        Check(ReadUInt32LittleEndian(stream) == 0 && ReadUInt32LittleEndian(stream.AsSpan(4)) == 14 && ReadUInt64LittleEndian(stream.AsSpan(8)) == 10 && ReadUInt64LittleEndian(stream.AsSpan(16)) == 10 &&
            Utf16FromBytes(stream.AsSpan(24)) == "::$DATA", "default stream record after setting end-of-file");
    }

    private static async Task CheckLocalFileOperationsAsync(Peer peer, string root)
    {
        var parent = Directory.CreateDirectory(Path.Combine(root, "allocation"));
        var source = Path.Combine(parent.FullName, "data");
        File.WriteAllBytes(source, "12345678"u8.ToArray());

        var (writer, _) = await OpenAsync(peer, @"allocation\data", FileNonDirectoryFile);
        var (reader, _) = await OpenAsync(peer, @"allocation\data", FileNonDirectoryFile);
        using (var backing = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 1))
        {
            if (OperatingSystem.IsLinux() || OperatingSystem.IsWindows())
            {
                await SetAsync(peer, writer, InfoFile, FileAllocationInformation, Unsigned64(65536));

                var standard = GetQueryPayload(peer, await peer.QueryInfoAsync(reader, InfoFile, FileStandardInfoClass, 24), 24);
                Check(ReadUInt64LittleEndian(standard) >= 65536 && ReadUInt64LittleEndian(standard.AsSpan(8)) == 8, "preallocation across handles");

                var original = new byte[8];
                backing.ReadExactly(original);
                Check(backing.Length == 8 && original.AsSpan().SequenceEqual("12345678"u8), "preallocation preserves disk contents");
            }

            await SetAsync(peer, writer, InfoFile, FileAllocationInformation, Unsigned64(3));

            var resized = GetQueryPayload(peer, await peer.QueryInfoAsync(reader, InfoFile, FileStandardInfoClass, 24), 24);
            Check(ReadUInt64LittleEndian(resized.AsSpan(8)) == 3, "allocation shrink updates EOF on the second SMB handle");
            backing.Position = 0;

            var truncated = new byte[3];
            backing.ReadExactly(truncated);
            Check(backing.Length == 3 && truncated.AsSpan().SequenceEqual("123"u8), "allocation shrink truncates the backing file");
        }

        await peer.CloseAsync(reader);

        var missing = Peer.CreateBody(@"allocation\renamed", FileOpen, FileDirectoryFile);
        await peer.SendAsync(CmdCreate, missing, expectedStatus: StatusObjectNameNotFound);
        Check(!Directory.Exists(Path.Combine(parent.FullName, "renamed")), "opening a missing directory leaves the destination available");
        await SetAsync(peer, writer, InfoFile, FileRenameInformation, NameInformation(@"allocation\renamed", 20));
        await peer.CloseAsync(writer);

        var (renamed, _) = await OpenAsync(peer, @"allocation\renamed", FileNonDirectoryFile);
        await SetAsync(peer, renamed, InfoFile, FileRenameInformation, NameInformation("moved-data", 20));
        await peer.CloseAsync(renamed);
        Check(File.ReadAllBytes(Path.Combine(root, "moved-data")).AsSpan().SequenceEqual("123"u8), "share-relative move to root");
        Check(!Directory.EnumerateFileSystemEntries(parent.FullName).Any(), "move removed the source name");
    }

    private static async Task CheckUnsupportedFileClassesAsync(Peer peer, WireId id)
    {
        // Internal, EA, Access, Position, Mode, Alignment, Compression, AttributeTag, Id.
        foreach (var infoClass in new byte[] { 6, 7, 8, 14, 16, 17, 28, 35, 59 })
            CheckError(peer, await peer.QueryInfoAsync(id, InfoFile, infoClass, 256, StatusInvalidParameter));

        CheckError(peer, await peer.QueryInfoAsync(id, InfoFile, 15, 256, StatusInvalidParameter, [0, 0, 0, 0, 4, (byte)'T', (byte)'E', (byte)'S', (byte)'T', 0])); // FileFullEaInformation, GET_EA for TEST.

        await SetAsync(peer, id, InfoFile, 14, Unsigned64(3), StatusNotSupported); // FilePositionInformation
        await SetAsync(peer, id, InfoFile, 16, [2, 0, 0, 0], StatusNotSupported); // FileModeInformation
        await SetAsync(peer, id, InfoFile, 15, [0, 0, 0, 0, 0, 4, 1, 0, (byte)'T', (byte)'E', (byte)'S', (byte)'T', 0, 1], StatusNotSupported); // FileFullEaInformation
        await SetAsync(peer, id, InfoFile, 11, NameInformation("hardlink.txt", 20), StatusNotSupported); // FileLinkInformation
        await SetAsync(peer, id, InfoFile, 39, Unsigned64(8), StatusNotSupported); // FileValidDataLengthInformation
        await SetAsync(peer, id, InfoFile, 40, NameInformation("METADATA.EXA", 4), StatusNotSupported); // FileShortNameInformation
    }

    private static async Task CheckFilesystemClassesAsync(Peer peer, WireId id, bool pinnedGo)
    {
        foreach (var (infoClass, bytes) in new (byte, string)[]
        {
            (FileFsVolumeInformation, "0000000000000000040000001000000053004D00420053006800610072006500"),
            (FileFsSizeInformation, "000000000001000000000000800000000100010000000000"),
            (FileFsAttributeInformation, pinnedGo ? "05000200060000000600000053004D004200" : "05000200FF0000000600000053004D004200"),
        })
        {
            var expected = Convert.FromHexString(bytes);
            var reply = await peer.QueryInfoAsync(id, InfoFilesystem, infoClass, 256);
            Check(GetQueryPayload(peer, reply, expected.Length).AsSpan().SequenceEqual(expected), $"filesystem information class {infoClass}");
        }

        foreach (var infoClass in new byte[] { FileFsDeviceInformation, FileFsControlInformation, FileFsFullSizeInformation, FileFsObjectIdInformation, FileFsSectorSizeInformation })
            CheckError(peer, await peer.QueryInfoAsync(id, InfoFilesystem, infoClass, 256, StatusInvalidParameter));

        await SetAsync(peer, id, InfoFilesystem, FileFsControlInformation, new byte[48], StatusNotSupported);

        var objectId = new byte[64];
        Guid.Parse("708093A6-D50E-4DBF-9602-098DACD9C9D1").TryWriteBytes(objectId);
        await SetAsync(peer, id, InfoFilesystem, FileFsObjectIdInformation, objectId, StatusNotSupported);
    }

    private static async Task CheckMovedParentAsync(Peer peer, string root)
    {
        if (OperatingSystem.IsWindows())
            return;

        var parent = Path.Combine(root, "parent");
        var moved = Path.Combine(root, "moved");
        Directory.CreateDirectory(parent);

        var source = Path.Combine(parent, "file");
        File.WriteAllBytes(source, "original"u8.ToArray());

        var originalMode = File.GetUnixFileMode(source);
        var originalWrite = File.GetLastWriteTimeUtc(source);
        var (id, _) = await OpenAsync(peer, "parent/file", FileNonDirectoryFile);
        var (parentId, _) = await OpenAsync(peer, "parent", FileDirectoryFile);
        await SetAsync(peer, parentId, InfoFile, FileRenameInformation, NameInformation("moved", 20));
        await peer.CloseAsync(parentId);

        await SetAsync(peer, id, InfoFile, FileBasicInfoClass, Basic(Hidden), StatusObjectNameNotFound);
        File.WriteAllBytes(parent, "replacement"u8.ToArray());
        await SetAsync(peer, id, InfoFile, FileBasicInfoClass, Basic(write: UpdatedWrite), StatusAccessDenied);
        await SetAsync(peer, id, InfoFile, FileBasicInfoClass, Basic(Hidden), StatusAccessDenied);

        var read = await peer.ReadAsync(id, 8);
        Check(read.Body[16..].SequenceEqual("original"u8), "original handle after the parent moves");
        await peer.CloseAsync(id);

        var movedFile = Path.Combine(moved, "file");
        Check(File.GetUnixFileMode(movedFile) == originalMode && File.GetLastWriteTimeUtc(movedFile) == originalWrite, "moved file metadata after rejected SET_INFO");
    }

    private static async Task<(WireId Id, ulong Size)> OpenAsync(Peer peer, string name, uint options)
    {
        var request = Peer.CreateBody(name, FileOpen, options);
        WriteUInt32LittleEndian(request.AsSpan(24), 0x0011019B); // Synchronize, delete, read/write data, EA and attributes.
        WriteUInt32LittleEndian(request.AsSpan(32), 7);

        var reply = await peer.SendAsync(CmdCreate, request);
        return (new WireId(reply.Body[64..80]), ReadUInt64LittleEndian(reply.Body[48..]));
    }

    private static byte[] Basic(uint attributes = 0, DateTime? access = null, DateTime? write = null, DateTime? change = null)
    {
        var buffer = new ArrayBufferWriter<byte>();
        new FileBasicInformation
        {
            LastAccessTime = (ulong)(access?.ToFileTimeUtc() ?? 0),
            LastWriteTime = (ulong)(write?.ToFileTimeUtc() ?? 0),
            ChangeTime = (ulong)(change?.ToFileTimeUtc() ?? 0),
            FileAttributes = attributes,
        }.Append(buffer);
        return buffer.WrittenSpan.ToArray();
    }

    private static byte[] Unsigned64(ulong value)
    {
        var buffer = new byte[8];
        WriteUInt64LittleEndian(buffer, value);
        return buffer;
    }

    private static byte[] NameInformation(string name, int nameOffset)
    {
        var characters = Utf16ToBytes(name);
        var buffer = new byte[nameOffset + characters.Length];
        WriteUInt32LittleEndian(buffer.AsSpan(nameOffset - 4), (uint)characters.Length);
        characters.CopyTo(buffer, nameOffset);
        return buffer;
    }

    private static async Task SetAsync(Peer peer, WireId id, byte type, byte infoClass, byte[] data, uint status = StatusSuccess)
    {
        var reply = await peer.SetInfoAsync(id, infoClass, data, type, status);
        CheckHeader(peer, reply);
        Check(reply.Body.SequenceEqual(status == StatusSuccess ? new byte[] { 2, 0 } : new byte[] { 9, 0, 0, 0, 0, 0, 0, 0 }), $"SET_INFO type {type} class {infoClass} response body");
    }

    private static byte[] GetQueryPayload(Peer peer, Peer.Reply reply, int length)
    {
        CheckHeader(peer, reply);
        Check(reply.Body.Length == 8 + length && ReadUInt16LittleEndian(reply.Body) == 9 && ReadUInt16LittleEndian(reply.Body[2..]) == HeaderSize + 8 && ReadUInt32LittleEndian(reply.Body[4..]) == length,
            "QUERY_INFO output header");
        return reply.Body[8..].ToArray();
    }

    private static void CheckError(Peer peer, Peer.Reply reply)
    {
        CheckHeader(peer, reply);
        Check(reply.Body.SequenceEqual(new byte[] { 9, 0, 0, 0, 0, 0, 0, 0 }), "QUERY_INFO error response body");
    }

    private static void CheckHeader(Peer peer, Peer.Reply reply)
    {
        Check(reply.Header.NextCommand == 0 && reply.Header.Flags == (FlagServerToRedir | FlagSigned) && reply.Header.TreeId == peer.TreeId && reply.Header.SessionId == peer.SessionId && peer.Signer!.Verify(reply.Packet),
            $"standalone signature and header for command 0x{reply.Header.Command:X4}, status 0x{reply.Header.Status:X8}");
    }

    private static void Check(bool condition, string field)
    {
        if (!condition)
            throw new InvalidDataException($"Standalone information mismatch in {field}.");
    }
}
