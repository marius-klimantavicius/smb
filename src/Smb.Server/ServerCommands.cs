using System.Buffers;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Smb.Authentication;
using Smb.Cryptography;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.Filetime;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireResponses;
using BackendFileInfo = Smb.Server.Vfs.FileInfo;

namespace Smb.Server;

internal sealed partial class ServerConnection
{
    private uint Dispatch(ReadOnlyMemory<byte> message, Header header, Session? session, ArrayBufferWriter<byte> output,
        ref WireId lastFileId, bool encrypted, bool signedRequest, List<Session> retired,
        CancellationToken cancellationToken)
    {
        if (header.Command == CmdNegotiate)
            return Negotiate(message, output);
        if (session?.Identity is null)
            return Error(output, StatusUserSessionDeleted);

        if (header.Command == CmdLogoff)
        {
            foreach (var tree in session.Trees.Values)
            {
                CancelTreeNotifications(tree);
                CloseTree(tree, cancellationToken);
            }
            session.Trees.Clear();
            sessions.Remove(header.SessionId);
            retired.Add(session);
            new LogoffResponse().Append(output);
            return StatusSuccess;
        }

        if (header.Command == CmdEcho)
        {
            FlushResponseAppend(output);
            return StatusSuccess;
        }

        if (header.Command == CmdTreeConnect)
            return ConnectTree(message, header, session, output);

        if (!session.Trees.TryGetValue(header.TreeId, out var connected))
            return Error(output, StatusNetworkNameDeleted);

        switch (header.Command)
        {
            case CmdTreeDisconnect:
                CancelTreeNotifications(connected);
                CloseTree(connected, cancellationToken);
                session.Trees.Remove(header.TreeId);
                new TreeDisconnectResponse().Append(output);
                return StatusSuccess;
            case CmdCreate:
                return Create(message, header, connected, output, ref lastFileId, cancellationToken);
            case CmdClose:
                return Close(message, connected, output, cancellationToken);
            case CmdRead:
                return Read(message, connected, output, cancellationToken);
            case CmdWrite:
                return Write(message, connected, output, cancellationToken);
            case CmdQueryDirectory:
                return QueryDirectory(message, connected, output, cancellationToken);
            case CmdQueryInfo:
                return QueryInfo(message, connected, output, cancellationToken);
            case CmdSetInfo:
                return SetInfo(message, connected, output, cancellationToken);
            case CmdFlush:
                return Flush(message, connected, output, cancellationToken);
            case CmdLock:
                return Lock(message, connected, output);
            case CmdIoctl:
                return Ioctl(message, connected, output, cancellationToken);
            case CmdChangeNotify:
                return ChangeNotify(message, header, connected, output, encrypted, signedRequest, cancellationToken);
            case CmdOplockBreak:
                return AcknowledgeOplockBreak(message, connected, output);
            default:
                return Error(output, StatusNotImplemented);
        }
    }

    private ushort NegotiateSecurityMode =>
        options.RequireSigning ? (ushort)(SigningEnabled | SigningRequired) : SigningEnabled;

    private bool MultiProtocolNegotiate(ReadOnlySpan<byte> request)
    {
        // SMB_COM_NEGOTIATE is the only SMB1-format request used here. Its parameter words are empty.
        if (request.Length < MultiProtocolDialectOffset || ReadUInt32LittleEndian(request) != 0x424d53ff ||
            request[4] != 0x72 || (request[9] & 0x80) != 0 || request[Smb1HeaderSize] != 0 ||
            ReadUInt16LittleEndian(request[(Smb1HeaderSize + 1)..]) != request.Length - MultiProtocolDialectOffset)
            return false;

        bool offersWildcard = false, offersSmb202 = false;
        var dialects = request[MultiProtocolDialectOffset..];
        while (!dialects.IsEmpty)
        {
            if (dialects[0] != 0x02)
                return false;
            int end = dialects.IndexOf((byte)0);
            if (end <= 1)
                return false;
            var name = dialects[1..end];
            offersWildcard |= name.SequenceEqual("SMB 2.???"u8);
            offersSmb202 |= name.SequenceEqual("SMB 2.002"u8);
            dialects = dialects[(end + 1)..];
        }

        if (offersWildcard && options.MaximumDialect >= (options.RequireEncryption ? DialectSMB30 : DialectSMB21))
            negotiateDialect = DialectWildcard;
        else if (offersSmb202 && !options.RequireEncryption && options.MaximumDialect >= DialectSMB202)
            negotiateDialect = DialectSMB202;
        else
            return false;

        negotiateCapabilities = negotiateDialect == DialectWildcard ? CapLargeMTU : 0;
        output.ResetWrittenCount();
        var header = Header.Create(CmdNegotiate);
        header.Flags = FlagServerToRedir;
        // Message ID 0 was consumed by the wrapper. Grant the sequence number for the next request.
        header.Credit = 1;
        header.Append(output);
        new NegotiateResponse
        {
            SecurityMode = NegotiateSecurityMode,
            DialectRevision = negotiateDialect,
            ServerGuid = server.ServerGuid,
            Capabilities = negotiateCapabilities,
            MaxTransactSize = MaximumTransactSize,
            MaxReadSize = negotiateDialect == DialectWildcard ? MaximumReadSize : MaximumTransactSize,
            MaxWriteSize = negotiateDialect == DialectWildcard ? MaximumWriteSize : MaximumTransactSize,
            SystemTime = TimeToFiletime(DateTimeOffset.UtcNow)
        }.Append(output);
        return true;
    }

    private uint Negotiate(ReadOnlyMemory<byte> message, ArrayBufferWriter<byte> output)
    {
        if (negotiateDialect is not (0 or DialectWildcard))
            return Error(output, StatusInvalidParameter);
        var request = new NegotiateRequest();
        var offers = request.ParseWithDialectView(message[HeaderSize..]);
        if (offers.IsEmpty)
            return Error(output, StatusInvalidParameter);
        ushort dialect = 0;
        foreach (ushort offer in offers.Span)
        {
            if (offer > dialect && offer <= options.MaximumDialect &&
                offer is DialectSMB202 or DialectSMB21 or DialectSMB30 or DialectSMB302 or DialectSMB311)
                dialect = offer;
        }
        if (dialect == 0)
            return Error(output, StatusNotSupported);

        var contexts = new List<NegotiateContext>();
        SmbCipherAlgorithm? cipher = null;
        if (dialect == DialectSMB311)
        {
            const uint noPreauthHashOverlap = 0xC05D0000;
            bool offeredPreauth = false, offeredEncryption = false, offeredSigning = false;
            foreach (var context in request.Contexts)
            {
                var data = context.Data.Span;
                switch (context.Type)
                {
                    case CtxPreauthIntegrity:
                        if (offeredPreauth || data.Length < 6)
                            return Error(output, StatusInvalidParameter);
                        offeredPreauth = true;
                        int hashCount = ReadUInt16LittleEndian(data);
                        int saltLength = ReadUInt16LittleEndian(data[2..]);
                        if (hashCount == 0 || data.Length < 4 + 2 * hashCount + saltLength)
                            return Error(output, StatusInvalidParameter);
                        if (!OffersAlgorithm(data.Slice(4, 2 * hashCount), 1)) // SHA-512
                            return Error(output, noPreauthHashOverlap);
                        break;
                    case CtxEncryption:
                        if (offeredEncryption)
                            return Error(output, StatusInvalidParameter);
                        offeredEncryption = true;
                        var ciphers = NegotiateAlgorithms(data);
                        if (options.RequireEncryption)
                        {
                            if (OffersAlgorithm(ciphers, (ushort)SmbCipherAlgorithm.Aes128Ccm))
                                cipher = SmbCipherAlgorithm.Aes128Ccm;
                            else if (AesGcm.IsSupported && OffersAlgorithm(ciphers, (ushort)SmbCipherAlgorithm.Aes128Gcm))
                                cipher = SmbCipherAlgorithm.Aes128Gcm;
                        }
                        break;
                    case CtxSigning:
                        if (offeredSigning)
                            return Error(output, StatusInvalidParameter);
                        _ = NegotiateAlgorithms(data);
                        offeredSigning = true;
                        break;
                }
            }
            if (!offeredPreauth)
                return Error(output, StatusInvalidParameter);
            contexts.Add(new NegotiateContext(CtxPreauthIntegrity, new byte[] { 1, 0, 0, 0, 1, 0 }));
            if (cipher is { } selected)
                contexts.Add(new NegotiateContext(CtxEncryption, new byte[] { 1, 0, (byte)selected, 0 }));
            if (offeredSigning)
                contexts.Add(new NegotiateContext(CtxSigning, new byte[] { 1, 0, 1, 0 })); // AES-CMAC
        }
        else if (options.RequireEncryption && dialect >= DialectSMB30 && (request.Capabilities & CapEncryption) != 0)
        {
            cipher = SmbCipherAlgorithm.Aes128Ccm;
        }
        if (options.RequireEncryption && cipher is null)
            return Error(output, StatusNotSupported);

        negotiateDialect = dialect;
        negotiateCipher = cipher;
        negotiateCapabilities = CapLargeMTU;
        if (dialect != DialectSMB311 && cipher is not null)
            negotiateCapabilities |= CapEncryption;
        clientDialects = offers;
        clientGuid = request.ClientGuid;
        clientCapabilities = request.Capabilities;
        clientSecurityMode = request.SecurityMode;
        if (dialect == DialectSMB311)
        {
            negotiateHash = SmbPreauthentication.CreateServerHash();
            SmbPreauthentication.Update(negotiateHash, message.Span);
        }

        new NegotiateResponse
        {
            SecurityMode = NegotiateSecurityMode,
            DialectRevision = dialect,
            ServerGuid = server.ServerGuid,
            Capabilities = negotiateCapabilities,
            MaxTransactSize = MaximumTransactSize,
            MaxReadSize = MaximumReadSize,
            MaxWriteSize = MaximumWriteSize,
            Contexts = contexts
        }.Append(output);
        return StatusSuccess;
    }

    private static ReadOnlySpan<byte> NegotiateAlgorithms(ReadOnlySpan<byte> data)
    {
        int count = data.Length >= 2 ? ReadUInt16LittleEndian(data) : 0;
        if (count == 0 || data.Length < 2 + 2 * count)
            throw new WireFormatException("Invalid SMB negotiate algorithm list.");
        return data.Slice(2, 2 * count);
    }

    private static bool OffersAlgorithm(ReadOnlySpan<byte> algorithms, ushort algorithm)
    {
        for (int offset = 0; offset < algorithms.Length; offset += 2)
        {
            if (ReadUInt16LittleEndian(algorithms[offset..]) == algorithm)
                return true;
        }
        return false;
    }

    private async ValueTask<uint> SessionSetupAsync(ReadOnlyMemory<byte> message, Header header,
        ArrayBufferWriter<byte> output, CancellationToken cancellationToken)
    {
        var request = new SessionSetupRequest();
        try
        {
            request.Parse(message);
        }
        catch (WireFormatException)
        {
            return Error(output, StatusInvalidParameter);
        }

        if ((request.Flags & 1) != 0)
            return Error(output, StatusNotSupported);
        if (negotiateDialect is 0 or DialectWildcard)
            return Error(output, StatusInvalidParameter);

        if (!sessions.TryGetValue(header.SessionId, out var session))
        {
            if (sessions.Count >= 1024)
                return Error(output, StatusInsufficientResources);
            session = new Session(options.Authentication(), negotiateHash?.ToArray());
            header.SessionId = ++nextSession;
            sessions.Add(header.SessionId, session);
        }
        else if (session.Identity is not null)
        {
            return Error(output, StatusAccessDenied);
        }

        session.RequireSigning |= ((clientSecurityMode | request.SecurityMode) & SigningRequired) != 0;
        if (session.PreauthenticationHash is { } hash)
            SmbPreauthentication.Update(hash, message.Span);
        AcceptResult result;
        try
        {
            result = await session.Authenticator.AcceptAsync(request.SecurityBuffer, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            sessions.Remove(header.SessionId);
            session.Dispose();
            return Error(output, error is LogonFailedException ? StatusLogonFailure : StatusAccessDenied);
        }

        if (result.OutputToken?.Length > ushort.MaxValue)
        {
            sessions.Remove(header.SessionId);
            session.Dispose();
            return Error(output, StatusInvalidParameter);
        }

        if (result.Identity is not null)
        {
            bool requireSigning = session.RequireSigning || options.RequireSigning;
            if ((options.RequireEncryption || requireSigning) && result.SessionKey is not { Length: > 0 })
            {
                sessions.Remove(header.SessionId);
                session.Dispose();
                return Error(output, StatusAccessDenied);
            }

            if (result.SessionKey is { Length: > 0 } key)
                InstallSessionKeys(session, key);
            session.Identity = result.Identity;
            session.RequireEncryption = negotiateCipher is not null;
            session.RequireSigning = requireSigning;
        }

        int responseStart = output.WrittenCount;
        new SessionSetupResponse
        {
            SessionFlags = session.RequireEncryption ? SessionFlagEncryptData : (ushort)0,
            SecurityBuffer = result.OutputToken
        }.Append(output);
        WriteUInt16LittleEndian(MemoryMarshal.AsMemory(output.WrittenMemory).Span[(responseStart + 4)..], HeaderSize + 8);
        return session.Identity is null ? StatusMoreProcessingRequired : StatusSuccess;
    }

    private void InstallSessionKeys(Session session, ReadOnlySpan<byte> key)
    {
        if (negotiateDialect is DialectSMB202 or DialectSMB21)
        {
            session.Signer = new SmbSigner(key, SmbSigningAlgorithm.HmacSha256);
            return;
        }

        byte[]? transcript = session.PreauthenticationHash;
        byte[] signing = transcript is null ? SmbKeyDerivation.DeriveSigningKey(key)
            : SmbKeyDerivation.DeriveSmb311SigningKey(key, transcript);
        try
        {
            session.Signer = new SmbSigner(signing);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signing);
        }

        if (negotiateCipher is not { } cipher)
            return;

        // The server sends with the same key the client uses to receive, and vice versa.
        byte[] encryption = transcript is null ? SmbKeyDerivation.DeriveServerEncryptionKey(key)
            : SmbKeyDerivation.DeriveSmb311ClientDecryptionKey(key, transcript);
        byte[] decryption = transcript is null ? SmbKeyDerivation.DeriveServerDecryptionKey(key)
            : SmbKeyDerivation.DeriveSmb311ClientEncryptionKey(key, transcript);
        try
        {
            session.Encryption = new SmbTransformCipher(encryption, cipher);
            session.Decryption = new SmbTransformCipher(decryption, cipher);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encryption);
            CryptographicOperations.ZeroMemory(decryption);
        }
    }

    private uint ConnectTree(ReadOnlyMemory<byte> message, Header header, Session session, ArrayBufferWriter<byte> output)
    {
        var request = new TreeConnectRequest();
        request.Parse(message);
        string name = Utf16FromBytes(request.Path.Span).TrimStart('\\');
        int separator = name.IndexOf('\\');
        if (separator >= 0)
            name = name[(separator + 1)..];
        separator = name.IndexOf('\\');
        if (separator >= 0)
            name = name[..separator];

        if (!server.Shares.TryGetValue(name, out var share))
            return Error(output, StatusBadNetworkName);

        header.TreeId = session.NextTree++;
        session.Trees.Add(header.TreeId, new Tree(share));
        new TreeConnectResponse
        {
            ShareType = share.Backend is PipeBackend ? ShareTypePipe : ShareTypeDisk,
            ShareFlags = 0x30,
            MaximalAccess = 0x001f01ff
        }.Append(output);
        return StatusSuccess;
    }

    private uint Create(ReadOnlyMemory<byte> message, Header header, Tree tree, ArrayBufferWriter<byte> output,
        ref WireId lastFileId, CancellationToken cancellationToken)
    {
        var request = new CreateRequest();
        request.Parse(message);
        bool translatePath;
        string name;
        IHandle handle;
        try
        {
            IBackend backend = tree.Share.Backend;
            translatePath = backend is LocalBackend && !OperatingSystem.IsWindows();
            name = DecodeBackendPath(request.Name.Span, translatePath);
            // FILE_WRITE_DATA, GENERIC_WRITE, or GENERIC_ALL.
            const uint writeDataAccess = 0x5000_0002;
            var options = new OpenOptions(name, request.CreateDisposition, (request.CreateOptions & FileDirectoryFile) != 0)
            {
                WriteDataRequested = (request.DesiredAccess & writeDataAccess) != 0
            };
            handle = backend.Open(options, cancellationToken);
        }
        catch (Exception error) when (IsBackendError(error, cancellationToken))
        {
            return Error(output, ToStatus(error));
        }

        BackendFileInfo info;
        try
        {
            info = handle.Stat(cancellationToken);
        }
        catch (Exception error)
        {
            try
            {
                try { handle.Close(cancellationToken); }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    // The open is not in the tree yet, so teardown cannot release it.
                    handle.Close(CancellationToken.None);
                }
            }
            catch (Exception closeError) when (IsBackendError(closeError, CancellationToken.None)) { }
            if (IsBackendError(error, cancellationToken))
                return Error(output, ToStatus(error));
            throw;
        }

        Span<byte> idBytes = stackalloc byte[16];
        WriteUInt64LittleEndian(idBytes, header.SessionId);
        WriteUInt32LittleEndian(idBytes[8..], header.TreeId);
        WriteUInt32LittleEndian(idBytes[12..], (uint)++tree.NextOpen);
        var fileId = new WireId(idBytes);
        var open = new Open(handle, name, (request.CreateOptions & FileDeleteOnClose) != 0, info.IsDir, translatePath);
        tree.Opens.Add(fileId, open);
        lastFileId = fileId;

        new CreateResponse
        {
            // The backend contract cannot coordinate cache breaks with conflicting file access.
            OplockLevel = 0, // SMB2_OPLOCK_LEVEL_NONE
            CreateAction = request.CreateDisposition switch
            {
                FileCreate => FileCreated,
                FileSupersede or FileOverwriteIf => FileOverwritten,
                _ => FileOpened
            },
            CreationTime = AsFiletime(info.CreationTimestamp, info.CreationTime),
            LastAccessTime = AsFiletime(info.LastAccessTimestamp, info.LastAccess),
            LastWriteTime = AsFiletime(info.LastWriteTimestamp, info.LastWrite),
            ChangeTime = AsFiletime(info.ChangeTimestamp, info.ChangeTime),
            AllocationSize = (ulong)info.Size,
            EndOfFile = (ulong)info.Size,
            FileAttributes = Attributes(info),
            FileId = fileId
        }.Append(output);
        return StatusSuccess;
    }

    private uint Close(ReadOnlyMemory<byte> message, Tree tree, ArrayBufferWriter<byte> output,
        CancellationToken cancellationToken)
    {
        var request = new CloseRequest();
        request.Parse(message);
        if (!tree.Opens.TryGetValue(request.FileId, out var open))
            return Error(output, StatusInvalidHandle);

        BackendFileInfo? info = null;
        try { info = open.Handle.Stat(cancellationToken); }
        catch (Exception error) when (IsBackendError(error, cancellationToken)) { }

        try { open.Handle.Close(cancellationToken); }
        catch (Exception error) when (IsBackendError(error, cancellationToken))
        {
            if (info is not null)
                return Error(output, ToStatus(error));
        }

        tree.Opens.Remove(request.FileId);
        if (tree.Locks.TryGetValue(open.Path, out var ranges))
        {
            ranges.RemoveAll(range => range.Owner == open);
            if (ranges.Count == 0)
                tree.Locks.Remove(open.Path);
        }
        open.ClearDirectoryScan();
        CancelOpenNotifications(open);
        if (open.DeletePending)
        {
            try
            {
                if (tree.Share.Backend is IRemover remover)
                    remover.Remove(open.Path, cancellationToken);
            }
            catch (Exception error) when (IsBackendError(error, cancellationToken))
            {
                return Error(output, ToStatus(error));
            }
        }

        var response = new CloseResponse { Flags = (ushort)(request.Flags & CloseFlagPostQueryAttrib) };
        if (info is not null)
        {
            response.CreationTime = AsFiletime(info.CreationTimestamp, info.CreationTime);
            response.LastAccessTime = AsFiletime(info.LastAccessTimestamp, info.LastAccess);
            response.LastWriteTime = AsFiletime(info.LastWriteTimestamp, info.LastWrite);
            response.ChangeTime = AsFiletime(info.ChangeTimestamp, info.ChangeTime);
            response.AllocationSize = (ulong)info.Size;
            response.EndOfFile = (ulong)info.Size;
            response.FileAttributes = Attributes(info);
        }
        response.Append(output);
        return StatusSuccess;
    }

    private static uint AcknowledgeOplockBreak(ReadOnlyMemory<byte> message, Tree tree, ArrayBufferWriter<byte> output)
    {
        const int acknowledgmentSize = 24;
        var body = message.Span[HeaderSize..];
        if (body.Length < acknowledgmentSize || ReadUInt16LittleEndian(body) != acknowledgmentSize)
            return Error(output, StatusInvalidParameter);

        var fileId = new WireId(body[8..24]);
        if (!tree.Opens.ContainsKey(fileId))
            return Error(output, StatusFileClosed);

        // Opens have no outstanding break because CREATE grants no client caching.
        return Error(output, StatusInvalidDeviceState);
    }

    private static uint Read(ReadOnlyMemory<byte> message, Tree tree, ArrayBufferWriter<byte> output,
        CancellationToken cancellationToken)
    {
        var request = new ReadRequest();
        request.Parse(message);
        if (!tree.Opens.TryGetValue(request.FileId, out var open))
            return Error(output, StatusInvalidHandle);
        if (request.Length > MaximumReadSize || request.Offset > long.MaxValue ||
            output.WrittenCount + 16 + (long)request.Length > MaximumFrameSize)
            return Error(output, StatusInvalidParameter);
        if (HasLockedIoRange(tree, open, request.Offset, request.Length, exclusive: false))
            return Error(output, StatusLockConflict);

        var response = ReadResponseAlloc(output, (int)request.Length);
        var data = ReadResponseData(response.Span);
        int length;
        long offset = (long)request.Offset;
        try
        {
            length = open.Handle is IReadResultHandle handle
                ? handle.ReadWithResult(offset, data, cancellationToken).BytesRead
                : open.Handle.Read(offset, data, cancellationToken);
        }
        catch (Exception error) when (IsBackendError(error, cancellationToken))
        {
            // READ handles EOF before translating other backend errors, even when several causes are present.
            if (!HasCause<EndOfStreamException>(error))
                return Error(output, ToStatus(error));
            length = BackendErrors.FindCause<HandleIoException>(error)?.BytesTransferred ?? 0;
            if (length > data.Length)
                return Error(output, StatusInvalidParameter);
        }
        if (length == 0)
            return Error(output, StatusEndOfFile);
        WriteUInt16LittleEndian(response.Span[2..], HeaderSize + 16);
        ReadResponseSetCount(output, response.Span, length);
        return StatusSuccess;
    }

    private static uint Flush(ReadOnlyMemory<byte> message, Tree tree, ArrayBufferWriter<byte> output,
        CancellationToken cancellationToken)
    {
        ReadOnlySpan<byte> body = message.Span[HeaderSize..];
        if (body.Length < 24 || ReadUInt16LittleEndian(body) != 24)
            return Error(output, StatusInvalidParameter);
        if (!tree.Opens.TryGetValue(new WireId(body[8..24]), out var open))
            return Error(output, StatusInvalidHandle);
        try { open.Handle.Flush(cancellationToken); }
        catch (Exception error) when (IsBackendError(error, cancellationToken))
        {
            return Error(output, ToStatus(error));
        }
        FlushResponseAppend(output);
        return StatusSuccess;
    }

    private static uint Write(ReadOnlyMemory<byte> message, Tree tree, ArrayBufferWriter<byte> output,
        CancellationToken cancellationToken)
    {
        var request = new WriteRequest();
        request.Parse(message);
        if (!tree.Opens.TryGetValue(request.FileId, out var open))
            return Error(output, StatusInvalidHandle);
        if (request.Length > MaximumWriteSize || request.Offset > long.MaxValue)
            return Error(output, StatusInvalidParameter);

        var data = request.Data.Span;
        if (HasLockedIoRange(tree, open, request.Offset, (uint)data.Length, exclusive: true))
            return Error(output, StatusLockConflict);
        int count;
        try { count = open.Handle.Write((long)request.Offset, data, cancellationToken); }
        catch (Exception error) when (IsBackendError(error, cancellationToken))
        {
            return Error(output, ToStatus(error));
        }
        WriteResponseAppend(output, (uint)count);
        return StatusSuccess;
    }

    private static uint QueryDirectory(ReadOnlyMemory<byte> message, Tree tree, ArrayBufferWriter<byte> output,
        CancellationToken cancellationToken)
    {
        var request = new QueryDirectoryRequest();
        request.Parse(message);
        if (!tree.Opens.TryGetValue(request.FileId, out var open))
            return Error(output, StatusInvalidHandle);

        byte infoClass = request.FileInformationClass;
        if (infoClass is not (FileDirectoryInformation or FileIdBothDirectoryInformation or FileNamesInformation))
        {
            // These QUERY_DIRECTORY classes have layouts this server does not implement.
            return Error(output, infoClass is 2 or 3 or 38 or 60 or 78 or 79 or 80 or 81
                ? StatusNotSupported : StatusInvalidInfoClass);
        }

        if (open.DirectoryScan is null || (request.Flags & (QueryDirRestartScans | QueryDirReopen)) != 0)
        {
            string pattern = Utf16FromBytes(request.FileName.Span);
            if (pattern.Length == 0)
                pattern = (request.Flags & QueryDirReopen) == 0 ? open.DirectoryScan?.Pattern ?? "*" : "*";
            open.ClearDirectoryScan();
            open.DirectoryScan = new DirectoryScan(pattern, EnumerateBackend(open.Handle, pattern, cancellationToken));
        }

        DirectoryScan scan = open.DirectoryScan;
        uint status = AppendDirectoryPage(output, scan, infoClass, request.OutputBufferLength,
            (request.Flags & QueryDirReturnSingle) != 0);
        // Keep the existing retry behavior for a search that found no entries or failed before producing any.
        if (!scan.HasReturnedEntries && status is not (StatusSuccess or StatusBufferTooSmall))
            open.ClearDirectoryScan();
        return status;
    }

    private const int FileNamesInfoMinSize = 12;

    internal static uint AppendDirectoryPage(ArrayBufferWriter<byte> output, DirectoryScan scan,
        byte infoClass, uint outputBufferLength, bool singleEntry = false)
    {
        const int responseHeaderSize = 8;
        int bodyStart = output.WrittenCount;
        int entriesStart = bodyStart + responseHeaderSize;
        int budget = (int)Math.Min(outputBufferLength, (long)MaximumFrameSize - entriesStart);
        bool namesOnly = infoClass == FileNamesInformation;
        int fixedSize = infoClass switch
        {
            FileNamesInformation => FileNamesInfoMinSize,
            FileIdBothDirectoryInformation => FileIdBothDirInfoMinSize,
            _ => FileDirInfoMinSize
        };
        int previous = -1;
        uint emptyStatus = StatusNoMoreFiles;
        ArrayBufferWriter<byte>? record = null;
        if (scan.DeferredStatus is uint deferredStatus)
        {
            scan.DeferredStatus = null;
            return Error(output, deferredStatus);
        }
        // Reserve the header before the records and fill it after any growth. Keep the
        // writer at bodyStart until an entry fits so an empty page can write its error body there.
        output.GetSpan(responseHeaderSize)[..responseHeaderSize].Clear();
        try
        {
            while (scan.Peek() is { } info)
            {
                if (budget < fixedSize)
                {
                    emptyStatus = StatusBufferTooSmall;
                    break;
                }
                record ??= new ArrayBufferWriter<byte>(256);
                record.ResetWrittenCount();
                if (namesOnly)
                    AppendFileNamesInfo(record, info.Name);
                else
                {
                    var entry = new Wire.FileInfo
                    {
                        Name = info.Name,
                        EndOfFile = (ulong)info.Size,
                        AllocationSize = (ulong)info.Size,
                        FileAttributes = Attributes(info),
                        CreationTime = AsFiletime(info.CreationTimestamp, info.CreationTime),
                        LastAccessTime = AsFiletime(info.LastAccessTimestamp, info.LastAccess),
                        LastWriteTime = AsFiletime(info.LastWriteTimestamp, info.LastWrite),
                        ChangeTime = AsFiletime(info.ChangeTimestamp, info.ChangeTime)
                    };
                    if (infoClass == FileIdBothDirectoryInformation)
                        AppendFileIdBothDirInfo(record, entry);
                    else
                        AppendFileDirInfo(record, entry);
                }
                int unpadded = fixedSize + (int)ReadUInt32LittleEndian(record.WrittenSpan[(namesOnly ? 8 : 60)..]);
                if (unpadded > budget)
                {
                    emptyStatus = StatusBufferTooSmall;
                    break;
                }

                if (previous == -1)
                    output.Advance(responseHeaderSize);
                int offset = output.WrittenCount;
                if (previous != -1)
                    SetNextEntryOffset(output, previous, offset);
                // Only an entry followed by another record requires alignment padding.
                int length = record.WrittenCount <= budget ? record.WrittenCount : unpadded;
                output.Write(record.WrittenSpan[..length]);
                previous = offset;
                budget -= length;
                scan.Advance();
                if (singleEntry || budget < fixedSize)
                    break;
            }
        }
        catch (BackendEnumerationException error)
        {
            if (previous == -1)
                return Error(output, error.Status);
            scan.DeferredStatus = error.Status;
        }

        if (previous == -1)
            return Error(output, emptyStatus);
        Span<byte> body = MemoryMarshal.AsMemory(output.WrittenMemory).Span[bodyStart..];
        WriteUInt16LittleEndian(body, 9);
        WriteUInt16LittleEndian(body[2..], HeaderSize + responseHeaderSize);
        WriteUInt32LittleEndian(body[4..], (uint)(output.WrittenCount - entriesStart));
        return StatusSuccess;
    }

    private static void AppendFileNamesInfo(ArrayBufferWriter<byte> output, string name)
    {
        int nameLength = Encoding.Unicode.GetByteCount(name);
        int size = (FileNamesInfoMinSize + nameLength + 7) & ~7;
        Span<byte> entry = output.GetSpan(size)[..size];
        entry.Clear();
        WriteUInt32LittleEndian(entry[8..], (uint)nameLength);
        Encoding.Unicode.GetBytes(name, entry[FileNamesInfoMinSize..]);
        output.Advance(size);
    }

    private uint QueryInfo(ReadOnlyMemory<byte> message, Tree tree, ArrayBufferWriter<byte> output,
        CancellationToken cancellationToken)
    {
        var request = new QueryInfoRequest();
        request.Parse(message);
        if (!tree.Opens.TryGetValue(request.FileId, out var open))
            return Error(output, StatusInvalidHandle);

        var info = new ArrayBufferWriter<byte>(128);
        uint status = StatusSuccess;
        if (request.InfoType == InfoFile)
        {
            BackendFileInfo stat;
            try { stat = open.Handle.Stat(cancellationToken); }
            catch (Exception error) when (IsBackendError(error, cancellationToken))
            {
                return Error(output, ToStatus(error));
            }
            var basic = new FileBasicInformation
            {
                CreationTime = AsFiletime(stat.CreationTimestamp, stat.CreationTime),
                LastAccessTime = AsFiletime(stat.LastAccessTimestamp, stat.LastAccess),
                LastWriteTime = AsFiletime(stat.LastWriteTimestamp, stat.LastWrite),
                ChangeTime = AsFiletime(stat.ChangeTimestamp, stat.ChangeTime),
                FileAttributes = Attributes(stat)
            };
            var standard = new FileStandardInformation
            {
                AllocationSize = (ulong)stat.Size,
                EndOfFile = (ulong)stat.Size,
                NumberOfLinks = 1,
                DeletePending = open.DeletePending ? (byte)1 : (byte)0,
                Directory = stat.IsDir ? (byte)1 : (byte)0
            };
            switch (request.FileInfoClass)
            {
                case FileBasicInfoClass:
                    basic.Append(info);
                    break;
                case FileStandardInfoClass:
                    standard.Append(info);
                    break;
                case FileAllInformation:
                    const int trailingSize = 36;
                    if (request.OutputBufferLength < 40 + 24 + trailingSize)
                        return QueryInfoLengthMismatch(output);
                    basic.Append(info);
                    standard.Append(info);
                    // Internal, EA, access, position, mode, alignment, and the empty file name length.
                    // Linux CIFS also requires room for the trailing byte of its packed filename buffer.
                    info.GetSpan(trailingSize + 1)[..(trailingSize + 1)].Clear();
                    info.Advance(trailingSize + 1);
                    break;
                case FileAlternateNameInformation:
                case FileNormalizedNameInformation:
                    // The backend does not supply 8.3 aliases or normalized paths for open handles.
                    return Error(output, StatusNotSupported);
                case FileStreamInformation:
                    const int streamHeaderSize = 24;
                    if (open.Handle is IPipeProcessor)
                        return Error(output, StatusNotSupported);
                    if (request.OutputBufferLength < streamHeaderSize)
                        return QueryInfoLengthMismatch(output);
                    if (stat.IsDir)
                        break;
                    byte[] streamName = Utf16ToBytes("::$DATA");
                    if (request.OutputBufferLength < streamHeaderSize + streamName.Length)
                    {
                        // Only complete stream records can be returned.
                        status = StatusBufferOverflow;
                        break;
                    }
                    Span<byte> stream = info.GetSpan(streamHeaderSize)[..streamHeaderSize];
                    WriteUInt32LittleEndian(stream, 0);
                    WriteUInt32LittleEndian(stream[4..], (uint)streamName.Length);
                    WriteUInt64LittleEndian(stream[8..], standard.EndOfFile);
                    WriteUInt64LittleEndian(stream[16..], standard.AllocationSize);
                    info.Advance(streamHeaderSize);
                    info.Write(streamName);
                    break;
                case FileNetworkOpenInformation:
                    Span<byte> networkOpen = info.GetSpan(56)[..56];
                    networkOpen.Clear();
                    WriteUInt64LittleEndian(networkOpen, basic.CreationTime);
                    WriteUInt64LittleEndian(networkOpen[8..], basic.LastAccessTime);
                    WriteUInt64LittleEndian(networkOpen[16..], basic.LastWriteTime);
                    WriteUInt64LittleEndian(networkOpen[24..], basic.ChangeTime);
                    WriteUInt64LittleEndian(networkOpen[32..], (ulong)stat.Size);
                    WriteUInt64LittleEndian(networkOpen[40..], (ulong)stat.Size);
                    WriteUInt32LittleEndian(networkOpen[48..], basic.FileAttributes);
                    info.Advance(56);
                    break;
                default:
                    return Error(output, StatusInvalidParameter);
            }
        }
        else if (request.InfoType == InfoFilesystem)
        {
            switch (request.FileInfoClass)
            {
                case FileFsAttributeInformation:
                    const int maximumComponentNameLength = 255;
                    byte[] name = Utf16ToBytes("SMB");
                    Span<byte> attributes = info.GetSpan(12)[..12];
                    WriteUInt32LittleEndian(attributes, 0x00020005);
                    WriteInt32LittleEndian(attributes[4..], maximumComponentNameLength);
                    WriteUInt32LittleEndian(attributes[8..], (uint)name.Length);
                    info.Advance(attributes.Length);
                    info.Write(name);
                    break;
                case FileFsSizeInformation:
                    Span<byte> size = info.GetSpan(24)[..24];
                    size.Clear();
                    WriteUInt64LittleEndian(size, 1UL << 40);
                    WriteUInt64LittleEndian(size[8..], 1UL << 39);
                    size[16] = 1;
                    size[18] = 1;
                    info.Advance(24);
                    break;
                case FileFsVolumeInformation:
                    byte[] label = Utf16ToBytes("SMBShare");
                    info.Write<byte>([0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, (byte)label.Length, 0, 0, 0]);
                    info.Write(label);
                    break;
                default:
                    return Error(output, StatusInvalidParameter);
            }
        }
        else
        {
            return Error(output, StatusNotSupported);
        }

        const int responseHeaderSize = 8;
        int length = (int)Math.Min(request.OutputBufferLength, (uint)info.WrittenCount);
        Span<byte> body = output.GetSpan(responseHeaderSize)[..responseHeaderSize];
        WriteUInt16LittleEndian(body, 9);
        WriteUInt16LittleEndian(body[2..], HeaderSize + responseHeaderSize);
        WriteUInt32LittleEndian(body[4..], (uint)length);
        output.Advance(responseHeaderSize);
        output.Write(info.WrittenSpan[..length]);
        return status;
    }

    private uint QueryInfoLengthMismatch(ArrayBufferWriter<byte> output)
    {
        if (negotiateDialect == DialectSMB311)
            new ErrorResponse { ErrorContextCount = 1, ErrorData = new byte[8] }.Append(output);
        else
            Error(output, StatusInfoLengthMismatch);
        return StatusInfoLengthMismatch;
    }

    private static uint SetInfo(ReadOnlyMemory<byte> message, Tree tree, ArrayBufferWriter<byte> output,
        CancellationToken cancellationToken)
    {
        var request = new Wire.SetInfoRequest();
        request.Parse(message);
        if (!tree.Opens.TryGetValue(request.FileId, out var open))
            return Error(output, StatusInvalidHandle);
        if (request.InfoType != InfoFile)
            return Error(output, StatusNotSupported);

        var buffer = request.Buffer.Span;
        var setInfo = open.Handle as ISetInfoer;
        Vfs.SetInfoRequest? update = null;
        switch (request.FileInfoClass)
        {
            case FileDispositionInformation:
                if (buffer.Length == 0)
                    return Error(output, StatusInvalidParameter);
                open.DeletePending = buffer[0] != 0;
                break;
            case FileBasicInfoClass:
                var basic = new FileBasicInformation();
                basic.Parse(buffer);
                if (IsInvalidSetInfoTime(basic.CreationTime) || IsInvalidSetInfoTime(basic.LastAccessTime) ||
                    IsInvalidSetInfoTime(basic.LastWriteTime) || IsInvalidSetInfoTime(basic.ChangeTime))
                    return Error(output, StatusInvalidParameter);

                if (setInfo is not null)
                {
                    update = new Vfs.SetInfoRequest
                    {
                        CreationTimestamp = AsTime(basic.CreationTime),
                        LastAccessTimestamp = AsTime(basic.LastAccessTime),
                        LastWriteTimestamp = AsTime(basic.LastWriteTime),
                        ChangeTimestamp = AsTime(basic.ChangeTime),
                        Attributes = basic.FileAttributes == 0 ? null : basic.FileAttributes
                    };
                }
                break;
            case FileEndOfFileInformation:
                if (buffer.Length < 8)
                    return Error(output, StatusInvalidParameter);
                if (setInfo is not null)
                    update = new Vfs.SetInfoRequest { EndOfFile = ReadInt64LittleEndian(buffer) };
                break;
            case FileRenameInformation:
                if (buffer.Length < 20)
                    return Error(output, StatusInvalidParameter);
                uint nameLength = ReadUInt32LittleEndian(buffer[16..]);
                if (nameLength > buffer.Length - 20)
                    return Error(output, StatusInvalidParameter);
                if (open.Handle is not IRenamer renamer)
                    return Error(output, StatusNotSupported);

                string name = DecodeBackendPath(buffer.Slice(20, (int)nameLength), open.TranslatePath);
                bool replace = buffer[0] != 0;
                try { renamer.Rename(name, replace, cancellationToken); }
                catch (Exception error) when (IsBackendError(error, cancellationToken))
                {
                    return Error(output, ToStatus(error));
                }
                break;
            default:
                return Error(output, StatusNotSupported);
        }

        if (update is not null)
        {
            try { setInfo!.SetInfo(update, cancellationToken); }
            catch (Exception error) when (IsBackendError(error, cancellationToken))
            {
                return Error(output, ToStatus(error));
            }
        }

        SetInfoResponseAppend(output);
        return StatusSuccess;
    }

    private static string DecodeBackendPath(ReadOnlySpan<byte> bytes, bool translatePath)
    {
        string path = Utf16FromBytes(bytes);
        // Unix local VFS paths use slashes. Custom backends and pipes receive the SMB spelling.
        return translatePath ? path.Replace('\\', '/') : path;
    }

    private static uint Lock(ReadOnlyMemory<byte> message, Tree tree, ArrayBufferWriter<byte> output)
    {
        var request = new LockRequest();
        request.Parse(message);
        if (!tree.Opens.TryGetValue(request.FileId, out var open))
            return Error(output, StatusInvalidHandle);
        if (open.IsDirectory)
            return Error(output, StatusInvalidParameter);

        tree.Locks.TryGetValue(open.Path, out var existing);
        bool batch = request.Locks.Length > 1;
        bool unlocking = (request.Locks[0].Flags & LockFlagUnlock) != 0;
        // A batch works on a private list so any failure leaves the tree's ranges intact.
        List<LockRange> ranges = batch && existing is not null ? new(existing) : existing ?? [];
        foreach (var element in request.Locks)
        {
            uint operation = element.Flags & ~LockFlagFailImmediately;
            bool failImmediately = (element.Flags & LockFlagFailImmediately) != 0;
            bool valid = unlocking
                ? operation == LockFlagUnlock
                : operation is (LockFlagSharedLock or LockFlagExclusiveLock) && (!batch || failImmediately);
            if (!valid)
                return Error(output, StatusInvalidParameter);

            // Allow an element ending at the largest byte offset without wrapping its exclusive end.
            UInt128 end = (UInt128)element.Offset + element.Length;
            if (end > (UInt128)ulong.MaxValue + 1)
                return Error(output, StatusInvalidLockRange);

            if (unlocking)
            {
                int index = ranges.FindIndex(range => range.Owner == open &&
                    range.Offset == element.Offset && range.Length == element.Length);
                if (index < 0)
                    return Error(output, StatusRangeNotLocked);
                ranges.RemoveAt(index);
                continue;
            }

            bool exclusive = operation == LockFlagExclusiveLock;
            if (ranges.Exists(range => range.Conflicts(open, element.Offset, end, exclusive, acquiringLock: true)))
                return Error(output, failImmediately ? StatusLockNotGranted : StatusLockConflict);
            ranges.Add(new LockRange(open, element.Offset, element.Length, exclusive));
        }

        if (ranges.Count == 0)
            tree.Locks.Remove(open.Path);
        else if (ranges != existing)
            tree.Locks[open.Path] = ranges;

        LockResponseAppend(output);
        return StatusSuccess;
    }

    private static bool HasLockedIoRange(Tree tree, Open open, ulong offset, uint length, bool exclusive)
    {
        if (length == 0 || !tree.Locks.TryGetValue(open.Path, out var ranges))
            return false;

        UInt128 end = (UInt128)offset + length;
        foreach (var range in ranges)
        {
            if (range.Conflicts(open, offset, end, exclusive, acquiringLock: false))
                return true;
        }
        return false;
    }

    private uint Ioctl(ReadOnlyMemory<byte> message, Tree tree, ArrayBufferWriter<byte> output,
        CancellationToken cancellationToken)
    {
        var request = new IoctlRequest();
        request.Parse(message);
        ReadOnlySpan<byte> result = [];
        switch (request.CtlCode)
        {
            case FSCTLDfsGetReferrals:
            case FSCTLDfsGetReferralsEx:
                return Error(output, StatusFsDriverRequired);
            case FSCTLValidateNegotiateInfo:
                // The shared IOCTL decoder exposes the pinned Go field offsets for these two values.
                uint maxOutput = ReadUInt32LittleEndian(message.Span[(HeaderSize + 44)..]);
                uint flags = ReadUInt32LittleEndian(message.Span[(HeaderSize + 48)..]);
                return ValidateNegotiateInfo(request, maxOutput, flags, output);
            case FSCTLQueryNetworkInterfaceInfo:
            case FSCTLPipeWait:
                break;
            case FSCTLPipeTransceive:
                if (!tree.Opens.TryGetValue(request.FileId, out var open) || open.Handle is not IPipeProcessor pipe)
                    return Error(output, StatusNotSupported);
                var input = request.Input.Span;
                try { result = pipe.ProcessPipe(input, cancellationToken); }
                catch (Exception error) when (IsBackendError(error, cancellationToken))
                {
                    return Error(output, ToStatus(error));
                }
                if (result.Length + (long)output.WrittenCount + 48 > MaximumFrameSize)
                    return Error(output, StatusInsufficientResources);
                break;
            default:
                return Error(output, tree.Opens.ContainsKey(request.FileId) ? StatusNotSupported : StatusInvalidHandle);
        }

        IoctlResponseAppend(output, request.CtlCode, request.FileId, [], result, request.Flags);
        return StatusSuccess;
    }

    private uint ValidateNegotiateInfo(IoctlRequest request, uint maxOutput, uint flags, ArrayBufferWriter<byte> output)
    {
        const int validationSize = 24;
        if (flags != 1) // SMB2_0_IOCTL_IS_FSCTL
            return Error(output, StatusNotSupported);
        var fileId = request.FileId;
        if (((ReadOnlySpan<byte>)fileId).IndexOfAnyExcept((byte)0xff) >= 0)
            return Error(output, StatusInvalidParameter);

        var input = request.Input.Span;
        if (negotiateDialect == DialectSMB311 || maxOutput < validationSize ||
            clientDialects.IsEmpty || input.Length != validationSize + 2 * clientDialects.Length ||
            ReadUInt32LittleEndian(input) != clientCapabilities || !input[4..20].SequenceEqual((ReadOnlySpan<byte>)clientGuid) ||
            ReadUInt16LittleEndian(input[20..]) != clientSecurityMode || ReadUInt16LittleEndian(input[22..]) != clientDialects.Length)
            throw new InvalidDataException("SMB negotiate validation does not match this connection.");
        for (int i = 0; i < clientDialects.Length; ++i)
        {
            if (ReadUInt16LittleEndian(input[(validationSize + 2 * i)..]) != clientDialects.Span[i])
                throw new InvalidDataException("SMB negotiate validation does not match this connection.");
        }

        Span<byte> validation = stackalloc byte[validationSize];
        WriteUInt32LittleEndian(validation, negotiateCapabilities);
        var guid = server.ServerGuid;
        ((ReadOnlySpan<byte>)guid).CopyTo(validation[4..]);
        WriteUInt16LittleEndian(validation[20..], NegotiateSecurityMode);
        WriteUInt16LittleEndian(validation[22..], negotiateDialect);
        int start = output.WrittenCount;
        IoctlResponseAppend(output, request.CtlCode, request.FileId, [], validation, 0);
        WriteUInt32LittleEndian(MemoryMarshal.AsMemory(output.WrittenMemory).Span[(start + 24)..], HeaderSize + 48);
        return StatusSuccess;
    }

    private static bool IsInvalidSetInfoTime(ulong value) => unchecked((long)value) < -2;

    // Zero and the two signed control values carry no explicit timestamp for this update.
    private static FiletimeTimestamp? AsTime(ulong value) =>
        value is 0 or ulong.MaxValue or (ulong.MaxValue - 1) ? null : FiletimeToTime(value);

    private static ulong AsFiletime(FiletimeTimestamp? exact, DateTimeOffset time) =>
        TryTimeToFiletime(exact ?? LocalFileTimes.FromDateTimeOffset(time), out ulong filetime) && filetime <= long.MaxValue
            ? filetime : 0;

    private static uint Attributes(BackendFileInfo info) => info.IsDir ? 0x10u : 0x20u;
}
