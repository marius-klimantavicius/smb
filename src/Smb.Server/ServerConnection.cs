using System.Buffers;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Smb.Authentication;
using Smb.Cryptography;
using Smb.Server.Vfs;
using Smb.Transport;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;

namespace Smb.Server;

internal sealed partial class ServerConnection
{
    private const uint MaximumTransactSize = 65_536;
    private const uint MaximumReadSize = 1 << 20;
    private const uint MaximumWriteSize = 1 << 20;
    private const int MaximumFrameSize = DirectTcpConnection.MaximumWirePayloadLength - SmbTransformCipher.TransformHeaderSize;
    private const int Smb1HeaderSize = 32;
    private const int MultiProtocolDialectOffset = Smb1HeaderSize + 3;

    private readonly SmbServer _server;
    private readonly SmbServerOptions _options;
    private readonly Socket _socket;
    private readonly Dictionary<ulong, Session> _sessions = [];
    private readonly Queue<ReadOnlyMemory<byte>> _deferred = [];
    private byte[]? _negotiateHash;
    private readonly List<ResponsePart> _parts = [];
    private readonly List<Session> _retired = [];
    private ArrayBufferWriter<byte> _output = new ArrayBufferWriter<byte>();
    private uint _creditBalance = 1;
    private ushort _negotiateDialect;
    private uint _negotiateCapabilities;
    private SmbCipherAlgorithm? _negotiateCipher;
    private ReadOnlyMemory<ushort> _clientDialects;
    private WireId _clientGuid;
    private uint _clientCapabilities;
    private ushort _clientSecurityMode;

    public ServerConnection(SmbServer server, SmbServerOptions options, Socket socket)
    {
        _server = server;
        _options = options;
        _socket = socket;
    }

    internal async Task RunAsync(CancellationToken cancellationToken)
    {
        await using var transport = new DirectTcpConnection(_socket, DirectTcpRole.Server);
        using var closing = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task<DirectTcpFrame?>? read = null;
        Task? notificationTick = null;
        (int Id, string Message)? transferError = null;

        var receivedMessage = false;
        try
        {
            while (!closing.IsCancellationRequested)
            {
                transferError = null;
                PollNotifications(closing.Token);
                transferError = (4, "write async error");
                while (_deferred.TryDequeue(out var deferredResponse))
                    await transport.WriteMessageAsync(deferredResponse, closing.Token).ConfigureAwait(false);

                transferError = (2, "read error");
#if SMB_LIFECYCLE_PROBES
                bool startingRead = read is null;
#endif
                read ??= transport.ReadMessageAsync(closing.Token).AsTask();
#if SMB_LIFECYCLE_PROBES
                if (startingRead && !read.IsCompleted)
                    _options.LifecycleProbe?.PendingRead(_socket, read);
#endif
                if (_pending.Count > 0 && !read.IsCompleted)
                {
                    notificationTick ??= Task.Delay(GetPollDelay(), closing.Token);
                    await Task.WhenAny(read, notificationTick).ConfigureAwait(false);
                    if (notificationTick.IsCompleted)
                        notificationTick = null;
                    if (!read.IsCompleted)
                        continue;
                }

                var frame = await read.ConfigureAwait(false);
                read = null;
                if (frame is null)
                {
                    if (_options.Logger?.Switch.ShouldTrace(TraceEventType.Verbose) == true && !closing.IsCancellationRequested)
                        _server.Trace(TraceEventType.Verbose, 2, "read error", error: new EndOfStreamException());

                    break;
                }

                transferError = null;
                ReadOnlyMemory<byte> response;
                using (frame)
                {
                    var payload = frame.Payload;
                    if (payload.IsEmpty)
                        continue;

                    var packetType = PeekPacketType(payload);
                    if (packetType == 0xff)
                    {
                        if (receivedMessage || payload.Length > MultiProtocolDialectOffset + ushort.MaxValue || !MultiProtocolNegotiate(payload.IsSingleSegment ? payload.FirstSpan : frame.GetWritablePayloadMemory().Span))
                            break;

                        response = _output.WrittenMemory;
                    }
                    else
                    {
                        response = await ProcessFrameAsync(frame, packetType == 0xfd, closing.Token).ConfigureAwait(false);
                    }

                    receivedMessage = true;
                }

                if (!response.IsEmpty)
                {
                    transferError = (3, "write error");
                    await transport.WriteMessageAsync(response, closing.Token).ConfigureAwait(false);
                }

                if (_output.Capacity > MaximumReadSize * 2)
                    _output = new ArrayBufferWriter<byte>();
            }
        }
        catch (Exception error) when (transferError.HasValue && !closing.IsCancellationRequested && error is IOException or SocketException or InvalidDataException)
        {
            var (id, message) = transferError.Value;
            _server.Trace(TraceEventType.Verbose, id, message, error: error);
            throw;
        }
        finally
        {
            await closing.CancelAsync().ConfigureAwait(false);
            if (read is not null)
            {
                try
                {
                    (await read.ConfigureAwait(false))?.Dispose();
                }
                catch (Exception error) when (error is OperationCanceledException or IOException or InvalidDataException or ObjectDisposedException)
                {
                }
            }

            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            foreach (var session in _sessions.Values)
                CloseSession(session, cleanup.Token);

            _sessions.Clear();
            _pending.Clear();
        }
    }

    private async ValueTask<ReadOnlyMemory<byte>> ProcessFrameAsync(DirectTcpFrame frame, bool encrypted, CancellationToken cancellationToken)
    {
        var payload = frame.Payload;
        if (payload.IsSingleSegment && !encrypted)
            return await HandleAsync(payload.First, null, cancellationToken).ConfigureAwait(false);

        var buffer = frame.GetWritablePayloadMemory();
        try
        {
            if (!encrypted)
                return await HandleAsync(buffer, null, cancellationToken).ConfigureAwait(false);

            ulong sessionId;
            Memory<byte> message;

            try
            {
                if (buffer.Length < SmbTransformCipher.TransformHeaderSize)
                    ThrowInvalidTransform("SMB transform is shorter than its header.");

                sessionId = ReadUInt64LittleEndian(buffer.Span[44..]);

                var decryption = _sessions.GetValueOrDefault(sessionId)?.Decryption;
                if (decryption is null)
                    ThrowInvalidTransform("SMB transform refers to an unknown key.");

                message = decryption.Open(buffer);
            }
            catch (Exception error) when (error is InvalidDataException or CryptographicException)
            {
                _server.Trace(TraceEventType.Verbose, 6, "decrypt error", error: error);
                throw;
            }

            return await HandleAsync(message, sessionId, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.Span);
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidTransform(string message) => throw new InvalidDataException(message);
    }

    private static byte PeekPacketType(ReadOnlySequence<byte> frame)
    {
        var reader = new SequenceReader<byte>(frame);
        reader.TryPeek(out var packetType);
        return packetType;
    }

    private async ValueTask<ReadOnlyMemory<byte>> HandleAsync(ReadOnlyMemory<byte> message, ulong? encryptedSession, CancellationToken cancellationToken)
    {
        _output.ResetWrittenCount();

        var status = StatusSuccess;
        WireId lastFileId = default;
        ulong previousSessionId = 0;
        uint previousTreeId = 0;
        Session? encryptWith = null;

        try
        {
            var offset = 0;
            while (offset <= message.Length - HeaderSize)
            {
                var header = Header.Create(0);
                try
                {
                    header.Parse(message.Span[offset..]);
                }
                catch (WireFormatException error)
                {
                    _server.Trace(TraceEventType.Verbose, 5, "bad header in compound", error: error);
                    break;
                }

                var next = header.NextCommand;
                ThrowIfInvalidWildcardNegotiate(_negotiateDialect, header, next);
                if (next != 0 && (next < HeaderSize || (next & 7) != 0 || next > message.Length - offset - HeaderSize))
                    break;
                if ((offset != 0 || next != 0) && (header.Command == CmdNegotiate || (header.Command == CmdSessionSetup && _negotiateDialect == DialectSMB311)))
                    ThrowInvalidFrame("SMB negotiate and SMB 3.1.1 session setup must be standalone.");

                var command = next == 0 ? message[offset..] : message.Slice(offset, (int)next);
                var related = offset != 0 && (header.Flags & FlagRelatedOps) != 0;
                var skippedRelated = related && status is not (StatusSuccess or StatusMoreProcessingRequired);
                var requestIds = (header.SessionId, header.TreeId);
                if (related && header.SessionId == ulong.MaxValue)
                    header.SessionId = previousSessionId;
                if (related && header.TreeId == uint.MaxValue)
                    header.TreeId = previousTreeId;

                var session = _sessions.GetValueOrDefault(header.SessionId);
                var encrypting = encryptedSession.HasValue || session?.RequireEncryption == true;
                if (encryptedSession is ulong encryptedId && header.SessionId != encryptedId)
                    ThrowInvalidFrame("SMB transform contains a command for another session.");

                if (session?.RequireEncryption == true && !encryptedSession.HasValue && header.Command != CmdSessionSetup)
                {
                    _server.Trace(TraceEventType.Verbose, 7, "plaintext on encrypted session, dropping");
                    ThrowInvalidFrame("Unencrypted SMB command on an encrypted session.");
                }

                var signedRequest = (header.Flags & FlagSigned) != 0;
                if ((signedRequest && (session?.Signer is not { } signer || !VerifySignature(command.Span, signer))) || (session is { Identity: not null, RequireSigning: true } && !encrypting && !signedRequest))
                    status = StatusAccessDenied;

                // These fixed-field Go parsers count one unused buffer byte in their minimum.
                // A nonfinal command has that byte in the frame. Signing still covers the command alone.
                if (next != 0 && (header.Command, command.Length) switch
                    {
                        (CmdRead, HeaderSize + 48) => true,
                        (CmdIoctl, HeaderSize + 56) => ReadUInt32LittleEndian(command.Span[(HeaderSize + 28)..]) == 0, // InputCount
                        _ => false,
                    })
                {
                    command = message.Slice(offset, command.Length + 1);
                }

                if (related && FileIdOffset(header.Command) is >= 0 and var fileIdOffset && command.Length >= fileIdOffset + 16)
                {
                    var substituted = command.ToArray();
                    ((ReadOnlySpan<byte>)lastFileId).CopyTo(substituted.AsSpan(fileIdOffset));
                    command = substituted;
                }

                // CANCEL reuses a message ID and has no reply of its own.
                if (header.Command == CmdCancel)
                {
                    if (status is StatusSuccess or StatusMoreProcessingRequired)
                        Cancel(header);
                    if (next == 0)
                        break;

                    offset += (int)next;
                    continue;
                }

                if (_parts.Count > 0)
                {
                    var padding = (-_output.WrittenCount) & 7;
                    _output.GetSpan(padding)[..padding].Clear();
                    _output.Advance(padding);
                }

                var start = _output.WrittenCount;
                header.NextCommand = 0;
                header.Flags |= FlagServerToRedir;
                if (_parts.Count > 0)
                    header.Flags |= FlagRelatedOps;

                header.Flags &= ~(FlagAsyncCommand | FlagSigned);
                header.Signature = default;
                header.Append(_output);

                var grant = GrantCredits(header);
                if (status is StatusSuccess or StatusMoreProcessingRequired)
                {
                    if (header.Command == CmdSessionSetup)
                    {
                        status = await SessionSetupAsync(command, header, _output, cancellationToken).ConfigureAwait(false);
                        session = _sessions.GetValueOrDefault(header.SessionId);
                    }
                    else
                    {
                        try
                        {
                            status = Dispatch(command, header, session, _output, ref lastFileId, encrypting, signedRequest, _retired, cancellationToken);
                        }
                        catch (WireFormatException)
                        {
                            status = Error(_output, StatusInvalidParameter);
                        }
                    }
                }
                else if (skippedRelated)
                {
                    Error(_output, status);
                }

                if (_output.WrittenCount > MaximumFrameSize)
                    ThrowInvalidFrame("The SMB reply exceeds the Direct-TCP frame limit.");

                header.Status = status;
                header.Credit = grant;
                previousSessionId = header.SessionId;
                previousTreeId = header.TreeId;

                // The skipped reply echoes the wire IDs. Its protection still uses the resolved session.
                if (skippedRelated)
                    (header.SessionId, header.TreeId) = requestIds;

                var responseSigner = !encrypting || header.Command is CmdNegotiate or CmdSessionSetup ? session?.Signer : null;
                _parts.Add(new ResponsePart(header, start, responseSigner));
                if (_parts.Count == 1 && encrypting && header.Command is not (CmdNegotiate or CmdSessionSetup))
                    encryptWith = session;
                if (next == 0)
                    break;

                offset += (int)next;
                if (status == StatusPending)
                    status = StatusSuccess;
            }

            if (_parts.Count == 0)
                return ReadOnlyMemory<byte>.Empty;

            var packet = MemoryMarshal.AsMemory(_output.WrittenMemory);
            for (var index = 0; index < _parts.Count; index++)
            {
                var part = _parts[index];
                var end = index + 1 < _parts.Count ? _parts[index + 1].Offset : packet.Length;
                var bytes = packet.Span[part.Offset..end];
                part.Header.NextCommand = index + 1 < _parts.Count ? (uint)bytes.Length : 0;
                if (part.Signer is not null && part.Header.Status != StatusPending)
                    part.Header.Flags |= FlagSigned;

                part.Header.EncodeAt(bytes);
                if ((part.Header.Flags & FlagSigned) != 0)
                {
                    try
                    {
                        part.Signer!.Sign(bytes);
                    }
                    catch (Exception error) when (error is CryptographicException or ArgumentException)
                    {
                        _server.Trace(TraceEventType.Verbose, 8, "sign response failed", error: error);
                        throw;
                    }
                }

                if (part.Header.Command == CmdNegotiate && part.Header.Status == StatusSuccess && _negotiateHash is { } hash)
                    SmbPreauthentication.Update(hash, bytes);
                else if (part.Header.Command == CmdSessionSetup && part.Header.Status == StatusMoreProcessingRequired && _sessions.GetValueOrDefault(part.Header.SessionId)?.PreauthenticationHash is { } sessionHash)
                    SmbPreauthentication.Update(sessionHash, bytes);
            }

            if (encryptWith?.Encryption is { } encryption)
            {
                try
                {
                    packet = encryption.Seal(packet.Span, _parts[0].Header.SessionId);
                }
                catch (Exception error) when (error is CryptographicException or ArgumentException)
                {
                    _server.Trace(TraceEventType.Verbose, 10, "seal response", error: error);
                    throw;
                }
            }

            return packet;
        }
        finally
        {
            _parts.Clear();
            if (_parts.Capacity > 1024)
                _parts.TrimExcess();

            foreach (var session in _retired)
                session.Dispose();

            _retired.Clear();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static void ThrowIfInvalidWildcardNegotiate(ushort dialect, Header header, uint next)
        {
            if (dialect == DialectWildcard && (header.Command != CmdNegotiate || header.MessageId != 1 || next != 0 || header.SessionId != 0 || header.TreeId != 0 || header.IsResponse))
                ThrowInvalidFrame("Expected the SMB2 NEGOTIATE following the multi-protocol response.");
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidFrame(string message) => throw new InvalidDataException(message);
    }

    private static bool VerifySignature(ReadOnlySpan<byte> command, SmbSigner signer)
    {
        var scratch = ArrayPool<byte>.Shared.Rent(command.Length);
        try
        {
            var copy = scratch.AsSpan(0, command.Length);
            command.CopyTo(copy);
            return signer.Verify(copy);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(scratch, clearArray: true);
        }
    }

    private void QueueResponse(Header header, byte[] packet, bool encrypted, bool signedRequest = false)
    {
        if (_sessions.GetValueOrDefault(header.SessionId) is { } session)
        {
            if (encrypted && session.Encryption is { } cipher)
            {
                _deferred.Enqueue(cipher.Seal(packet, header.SessionId));
                return;
            }

            if ((session.RequireSigning || signedRequest) && session.Signer is { } signer)
            {
                header.Flags |= FlagSigned;
                header.EncodeAt(packet);
                signer.Sign(packet);
            }
        }

        _deferred.Enqueue(packet);
    }

    private static int FileIdOffset(ushort command) => command switch
    {
        CmdClose or CmdFlush or CmdLock or CmdIoctl or CmdQueryDirectory or CmdChangeNotify => HeaderSize + 8,
        CmdRead or CmdWrite or CmdSetInfo => HeaderSize + 16,
        CmdQueryInfo => HeaderSize + 24,
        _ => -1,
    };

    private ushort GrantCredits(Header request)
    {
        var charge = Math.Max(1u, request.CreditCharge);
        _creditBalance -= Math.Min(_creditBalance, charge);
        uint requested = request.Credit;

        // Windows initially requests zero and asks for more credits before sending compounds.
        if (request.Command == CmdNegotiate || _creditBalance == 0)
            requested = Math.Max(1u, requested);

        var grant = Math.Min(_options.MaximumCredits - _creditBalance, requested);
        _creditBalance += grant;
        return (ushort)grant;
    }

    private static uint Error(ArrayBufferWriter<byte> output, uint status)
    {
        new ErrorResponse().Append(output);
        return status;
    }

    private static bool IsBackendError(Exception error, CancellationToken cancellationToken) =>
        error is not (OutOfMemoryException or StackOverflowException or AccessViolationException or SEHException) && (error is not OperationCanceledException || !cancellationToken.IsCancellationRequested);

    private static uint ToStatus(Exception error)
    {
        // Keep the Go sentinel precedence across the entire error chain.
        if (HasCause<Exception>(error, e => e is FileNotFoundException or DirectoryNotFoundException || NativeFileStatus(e) == StatusObjectNameNotFound))
            return StatusObjectNameNotFound;
        if (HasCause<Exception>(error, e => e is ObjectNameCollisionException || NativeFileStatus(e) == StatusObjectNameCollision))
            return StatusObjectNameCollision;
        if (HasCause<Exception>(error, e => e is UnauthorizedAccessException || NativeFileStatus(e) == StatusAccessDenied))
            return StatusAccessDenied;

        // Go's Windows closed-file Stat wraps a Win32 error rather than os.ErrClosed.
        if (HasCause<ObjectDisposedException>(error, e => e is not LocalHandleClosedException { NativeErrorCode: not null }))
            return StatusInvalidHandle;
        if (HasCause<Exception>(error, e => NativeFileStatus(e) == StatusDiskFull) || HasCause<Sqlite.SqliteException>(error, e => (e.Result & 0xff) == Managed.Database.Sqlite.SQLITE_FULL))
            return StatusDiskFull;
        if (HasCause<Exception>(error, e => NativeFileStatus(e) == StatusFileTooLarge))
            return StatusFileTooLarge;

        return HasCause<EndOfStreamException>(error) ? StatusEndOfFile : StatusAccessDenied;
    }

    // Native VFS implementations may forward errno or a Win32 error directly or through IOException.
    private static uint? NativeFileStatus(Exception error)
    {
        var windows = OperatingSystem.IsWindows();
        var code = error switch { Win32Exception native => native.NativeErrorCode, IOException io when !windows => io.HResult, IOException io when (uint)io.HResult >> 16 == 0x8007 => io.HResult & 0xffff, _ => 0 };

        if (windows)
        {
            return code switch
            {
                2 or 3 or 53 => StatusObjectNameNotFound, // file, path or network path not found
                80 or 145 or 183 => StatusObjectNameCollision, // file exists, nonempty directory or already exists
                5 => StatusAccessDenied,
                39 or 112 => StatusDiskFull, // ERROR_HANDLE_DISK_FULL or ERROR_DISK_FULL
                223 => StatusFileTooLarge, // ERROR_FILE_TOO_LARGE
                _ => null,
            };
        }

        return code switch
        {
            2 => StatusObjectNameNotFound, // ENOENT
            17 => StatusObjectNameCollision, // EEXIST
            39 when OperatingSystem.IsLinux() => StatusObjectNameCollision, // ENOTEMPTY
            66 when OperatingSystem.IsMacOS() => StatusObjectNameCollision, // ENOTEMPTY
            1 or 13 => StatusAccessDenied, // EPERM or EACCES
            28 => StatusDiskFull, // ENOSPC
            27 => StatusFileTooLarge, // EFBIG
            _ => null,
        };
    }

    private static bool HasCause<T>(Exception? error, Func<T, bool>? matches = null)
        where T : Exception
        => BackendErrors.FindCause(error, matches) is not null;

    private static IEnumerable<Vfs.FileInfo> EnumerateBackend(IHandle handle, string pattern, CancellationToken cancellationToken)
    {
        IEnumerator<Vfs.FileInfo> entries;
        try
        {
            entries = handle.Enumerate(pattern, cancellationToken).GetEnumerator();
        }
        catch (Exception error) when (IsBackendError(error, cancellationToken))
        {
            throw new BackendEnumerationException(error);
        }

        var faulted = false;
        try
        {
            while (true)
            {
                Vfs.FileInfo item;
                try
                {
                    if (!entries.MoveNext())
                        yield break;

                    item = entries.Current;
                }
                catch (Exception error)
                {
                    faulted = true;
                    if (IsBackendError(error, cancellationToken))
                        throw new BackendEnumerationException(error);

                    throw;
                }

                yield return item;
            }
        }
        finally
        {
            try
            {
                entries.Dispose();
            }
            catch (Exception error) when (IsBackendError(error, faulted ? CancellationToken.None : cancellationToken))
            {
                if (!faulted)
                    throw new BackendEnumerationException(error);
            }
        }
    }

    private void CloseSession(Session session, CancellationToken cancellationToken)
    {
        foreach (var tree in session.Trees.Values)
            CloseTree(tree, cancellationToken);

        session.Trees.Clear();
        session.Dispose();
    }

    private void CloseTree(Tree tree, CancellationToken cancellationToken)
    {
        foreach (var open in tree.Opens.Values)
        {
            open.ClearDirectoryScan();
            try
            {
                open.Handle.Close(cancellationToken);
            }
            catch (Exception error) when (IsBackendError(error, CancellationToken.None))
            {
                // Continue closing the remaining handles if a backend reports a close failure.
            }

            if (open.ByteRanges is { } ranges)
                tree.Share.ByteRanges.Detach(ranges, open);
        }

        foreach (var open in tree.Opens.Values)
        {
            if (!open.DeletePending || open.Handle is not IRemoveAfterClose entry)
                continue;

            try
            {
                entry.RemoveAfterClose(cancellationToken);
            }
            catch (Exception error) when (IsBackendError(error, CancellationToken.None))
            {
                // No caller remains to receive the status. Finish releasing the tree.
            }
        }

        tree.Opens.Clear();
    }

    private sealed class BackendEnumerationException : Exception
    {
        public uint Status { get; }

        public BackendEnumerationException(Exception cause) : base("The backend directory enumeration failed.", cause)
        {
            Status = ToStatus(cause);
        }
    }

    private sealed class Session : IDisposable
    {
        public IAuthenticator Authenticator { get; }
        public byte[]? PreauthenticationHash { get; }
        public Identity? Identity { get; set; }
        public Dictionary<uint, Tree> Trees { get; }
        public uint NextTree { get; set; }
        public SmbSigner? Signer { get; set; }
        public SmbTransformCipher? Encryption { get; set; }
        public SmbTransformCipher? Decryption { get; set; }
        public bool RequireSigning { get; set; }
        public bool RequireEncryption { get; set; }

        public Session(IAuthenticator authenticator, byte[]? preauthenticationHash)
        {
            Authenticator = authenticator;
            PreauthenticationHash = preauthenticationHash;
            Trees = [];
        }

        public void Dispose()
        {
            Signer?.Dispose();
            Encryption?.Dispose();
            Decryption?.Dispose();
            if (Authenticator is IDisposable disposable)
            {
                try
                {
                    disposable.Dispose();
                }
                catch (Exception)
                {
                    // The authentication implementation owns its own cleanup.
                }
            }
        }
    }

    private sealed class Tree
    {
        public SmbServer.RegisteredShare Share { get; }
        public Dictionary<WireId, Open> Opens { get; }
        public ulong NextOpen { get; set; }

        public Tree(SmbServer.RegisteredShare share)
        {
            Share = share;
            Opens = [];
        }
    }

    private sealed class Open
    {
        public IHandle Handle { get; }
        public string Path { get; }
        public bool TranslatePath { get; }
        public bool WriteDataRequested { get; }
        public bool IsDirectory { get; }
        public ByteRangeLocks.File? ByteRanges { get; }
        public bool DeletePending { get; set; }
        public DirectoryScan? DirectoryScan { get; set; }

        public Open(IHandle handle, string path, bool deletePending, ByteRangeLocks.File? byteRanges, bool translatePath, bool writeDataRequested, bool isDirectory)
        {
            Handle = handle;
            Path = path;
            TranslatePath = translatePath;
            WriteDataRequested = writeDataRequested;
            IsDirectory = isDirectory;
            ByteRanges = byteRanges;
            DeletePending = deletePending;
        }

        public void ClearDirectoryScan()
        {
            var scan = DirectoryScan;
            DirectoryScan = null;

            try
            {
                scan?.Dispose();
            }
            catch (Exception error) when (IsBackendError(error, CancellationToken.None))
            {
                // Releasing a scan must leave the handle available for close or a new scan.
            }
        }
    }

    internal sealed class DirectoryScan : IDisposable
    {
        private IEnumerator<Vfs.FileInfo>? _iterator;
        private Vfs.FileInfo? _pending;

        public string Pattern { get; }
        public bool HasReturnedEntries { get; private set; }
        public uint? DeferredStatus { get; set; }

        public DirectoryScan(string pattern, IEnumerable<Vfs.FileInfo> entries)
        {
            _iterator = entries.GetEnumerator();
            Pattern = pattern;
        }

        public Vfs.FileInfo? Peek()
        {
            if (_pending is not null || _iterator is null)
                return _pending;

            try
            {
                if (_iterator.MoveNext())
                    return _pending = _iterator.Current;
            }
            catch (BackendEnumerationException)
            {
                Dispose();
                throw;
            }

            Dispose();
            return null;
        }

        public void Advance()
        {
            _pending = null;
            HasReturnedEntries = true;
        }

        public void Dispose()
        {
            var active = _iterator;
            _iterator = null;
            _pending = null;
            active?.Dispose();
        }
    }

    private readonly record struct ResponsePart
    {
        public Header Header { get; init; }
        public int Offset { get; init; }
        public SmbSigner? Signer { get; init; }

        public ResponsePart(Header header, int offset, SmbSigner? signer)
        {
            Header = header;
            Offset = offset;
            Signer = signer;
        }
    }
}
