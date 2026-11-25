using System.Buffers;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Smb.Authentication;
using Smb.Cryptography;
using Smb.Transport;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal sealed class ClientConnection : IAsyncDisposable
{
    private readonly DirectTcpConnection transport;
    private readonly SemaphoreSlim writeGate = new(1);
    private readonly CancellationTokenSource ended = new();
    private readonly ConcurrentDictionary<ulong, OutstandingRequest> pending = new();
    private readonly CreditAccount credits;
    private readonly Task receiver;
    private readonly object disposeGate = new();
    private Task? disposeTask;
    private Exception? terminalError;
    private ulong nextMessageId;
    private SmbSigner? signer;
    private SmbTransformCipher? encrypter;
    private SmbTransformCipher? decrypter;
    private bool authenticated;
    private ushort sessionFlags;

    internal ClientConnection(DirectTcpConnection transport, ushort maxCredits)
    {
        this.transport = transport;
        credits = new CreditAccount(maxCredits);
        receiver = ReceiveAsync();
    }

    internal NegotiatedParameters Parameters { get; private set; }
    internal ulong SessionId { get; private set; }
    internal bool IsGuest => (sessionFlags & SessionFlagIsGuest) != 0;
    internal bool EncryptData => (sessionFlags & SessionFlagEncryptData) != 0;

    internal async Task EstablishAsync(Negotiator negotiator, IAuthenticationInitiator mechanism, CancellationToken token)
    {
        byte[] preauth = SmbPreauthentication.CreateClientHash();
        SmbDialect specified = negotiator.SpecifiedDialect;
        ClientResponse response;
        while (true)
        {
            byte[] packet = negotiator.CreateRequest(specified);
            response = await ExchangeAsync(CmdNegotiate, packet, token).ConfigureAwait(false);
            Parameters = negotiator.Decode(response.Accept(CmdNegotiate), specified);
            if ((ushort)Parameters.Dialect != DialectWildcard)
            {
                if (Parameters.UsePreauthentication)
                {
                    SmbPreauthentication.Update(preauth, packet);
                    SmbPreauthentication.Update(preauth, response.Packet.Span);
                }
                break;
            }

            if (specified == SmbDialect.Smb210)
                throw new SmbInvalidResponseException("unexpected dialect returned");
            specified = SmbDialect.Smb210;
        }

        var spnego = new SpnegoInitiator(mechanism);
        byte[] initial = AuthenticationToken(spnego.Negotiate);
        byte[] setup = CreateSetup(initial);
        response = await ExchangeAsync(CmdSessionSetup, setup, token, requestCredits: credits.InitialRequest)
            .ConfigureAwait(false);
        if (response.Header.Status != StatusMoreProcessingRequired)
            throw new SmbInvalidResponseException(
                $"expected status: {new SmbResponseException(StatusMoreProcessingRequired).Message}, got {new SmbResponseException(response.Header.Status).Message}");

        (ushort flags, ReadOnlyMemory<byte> challenge) = DecodeSetup(response.Accept(CmdSessionSetup));
        SessionId = response.Header.SessionId;
        CheckSigningFlags(flags);
        if (Parameters.UsePreauthentication)
        {
            SmbPreauthentication.Update(preauth, setup);
            SmbPreauthentication.Update(preauth, response.Packet.Span);
        }

        byte[] authenticate = AuthenticationToken(() => spnego.Authenticate(challenge.Span));
        setup = CreateSetup(authenticate);
        response = await ExchangeAsync(CmdSessionSetup, setup, token).ConfigureAwait(false);
        if (response.Header.SessionId != SessionId)
            throw new SmbInvalidResponseException($"expected session id: {SessionId}, got {response.Header.SessionId}");
        (sessionFlags, ReadOnlyMemory<byte> finalToken) = DecodeSetup(response.Accept(CmdSessionSetup));
        if (response.Header.Status != StatusSuccess)
            throw Broken("session setup response");

        CheckSigningFlags(sessionFlags);
        if (Parameters.UsePreauthentication)
            SmbPreauthentication.Update(preauth, setup);
        if ((sessionFlags & (SessionFlagIsGuest | SessionFlagIsNull)) == 0)
        {
            byte[] key = spnego.SessionKey ?? throw new SmbInvalidResponseException("missing session key");
            try
            {
                CreateSecurity(key, preauth);
            }
            finally
            {
                if (mechanism is NtlmInitiator)
                    CryptographicOperations.ZeroMemory(key);
            }
            if ((response.Header.Flags & FlagSigned) != 0 &&
                !signer!.Verify(MemoryMarshal.AsMemory(response.Packet).Span))
                throw new SmbInvalidResponseException("unverified packet returned");
        }

        AuthenticationToken(() =>
        {
            spnego.Complete(finalToken.Span);
            return [];
        });
        Volatile.Write(ref authenticated, true);
    }

    internal int MaximumPayload(uint serverLimit)
    {
        const int windowsMaximum = 1024 * 1024;
        const int creditMaximum = 64 * 1024;
        if ((Parameters.Capabilities & CapLargeMTU) == 0)
            return (int)Math.Min(serverLimit, creditMaximum);
        return (int)Math.Min(serverLimit, windowsMaximum);
    }

    internal async ValueTask<ClientResponse> ExchangeAsync(ushort command, byte[] packet, CancellationToken token,
        uint treeId = 0, uint shareFlags = 0, ushort requestCredits = 0, int payloadSize = 0,
        Memory<byte> readBuffer = default, ReadOnlyMemory<byte> writeBuffer = default)
    {
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(token, ended.Token);
        ushort charge = 0;
        OutstandingRequest? request = null;
        try
        {
            charge = await credits.LoanAsync(payloadSize, Parameters.Capabilities, operation.Token).ConfigureAwait(false);
            await writeGate.WaitAsync(operation.Token).ConfigureAwait(false);
            try
            {
                if (terminalError is { } error)
                    throw error;

                var header = Header.Create(command);
                header.MessageId = nextMessageId;
                header.SessionId = SessionId;
                header.TreeId = treeId;
                header.CreditCharge = charge;
                header.Credit = credits.Request(requestCredits == 0 ? charge : requestCredits);
                if (payloadSize > CreditAccount.PayloadPerCredit)
                    TrimPayload(command, packet, charge);

                header.EncodeAt(packet);
                byte[] toSend = writeBuffer.IsEmpty ? packet : AddWriteData(packet, writeBuffer.Span);

                if (Volatile.Read(ref authenticated))
                {
                    if (EncryptData || (shareFlags & ShareEncryptData) != 0)
                    {
                        if (encrypter is null)
                            throw new SmbInternalException("encryption was required, but no cipher was negotiated");
                        toSend = encrypter.Seal(toSend, SessionId);
                    }
                    else
                    {
                        signer?.SignClient(toSend);
                    }
                }

                request = new OutstandingRequest(command, treeId, header.Credit, charge, readBuffer,
                    readBuffer.IsEmpty ? 0 : U32(packet.Body()[4..]));
                pending[header.MessageId] = request;
                nextMessageId += charge;
                try
                {
                    await transport.WriteMessageAsync(toSend, operation.Token).ConfigureAwait(false);
                }
                catch (Exception writeError)
                {
                    Fail(ToTransportError(writeError));
                    throw;
                }
            }
            finally
            {
                writeGate.Release();
            }

            return await request.Completion.Task.WaitAsync(operation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error) when (token.IsCancellationRequested)
        {
            request?.Cancel(token);
            throw new SmbContextException(new OperationCanceledException(error.Message, error, token));
        }
        catch (OperationCanceledException) when (terminalError is { } error)
        {
            request?.Cancel(ended.Token);
            throw error;
        }
        catch (Exception error) when (terminalError is not null && error is not SmbTransportException)
        {
            request?.Cancel(ended.Token);
            throw terminalError;
        }
        finally
        {
            if (request is null && charge != 0)
                credits.Grant(charge, charge);
        }
    }

    public ValueTask DisposeAsync()
    {
        lock (disposeGate)
            return new ValueTask(disposeTask ??= DisposeCoreAsync());
    }

    private async Task DisposeCoreAsync()
    {
        Fail(new SmbTransportException(new ObjectDisposedException(nameof(SmbSession))));
        await transport.DisposeAsync().ConfigureAwait(false);
        await receiver.ConfigureAwait(false);
        await writeGate.WaitAsync().ConfigureAwait(false);
        try
        {
            signer?.Dispose();
            encrypter?.Dispose();
            decrypter?.Dispose();
        }
        finally
        {
            writeGate.Release();
        }
    }

    private byte[] CreateSetup(ReadOnlySpan<byte> token)
    {
        byte[] packet = Request(25, 24 + Math.Max(1, token.Length));
        Span<byte> body = packet.Body();
        body[3] = (byte)(Parameters.RequireSigning ? SigningRequired : SigningEnabled);
        Put32(body[4..], Parameters.Capabilities & CapDFS);
        Put16(body[12..], HeaderSize + 24);
        Put16(body[14..], checked((ushort)token.Length));
        token.CopyTo(body[24..]);
        return packet;
    }

    private static (ushort Flags, ReadOnlyMemory<byte> Token) DecodeSetup(ReadOnlyMemory<byte> body)
    {
        Check(body.Span, 8, 9, "session setup response");
        return (U16(body.Span[2..]), Buffer(body, U16(body.Span[4..]), U16(body.Span[6..]),
            8, "session setup response"));
    }

    private void CheckSigningFlags(ushort flags)
    {
        if (!Parameters.RequireSigning)
            return;
        if ((flags & SessionFlagIsGuest) != 0)
            throw new SmbInvalidResponseException("guest account doesn't support signing");
        if ((flags & SessionFlagIsNull) != 0)
            throw new SmbInvalidResponseException("anonymous account doesn't support signing");
    }

    private void CreateSecurity(ReadOnlySpan<byte> sessionKey, ReadOnlySpan<byte> preauth)
    {
        if (Parameters.Dialect is SmbDialect.Smb202 or SmbDialect.Smb210)
        {
            signer = new SmbSigner(sessionKey, SmbSigningAlgorithm.HmacSha256);
            return;
        }

        bool modern = Parameters.Dialect == SmbDialect.Smb311;
        byte[] signingKey = modern ? SmbKeyDerivation.DeriveSmb311SigningKey(sessionKey, preauth)
            : SmbKeyDerivation.DeriveSigningKey(sessionKey);
        try
        {
            signer = new SmbSigner(signingKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signingKey);
        }

        if (Parameters.Cipher is { } cipher)
        {
            byte[] clientKey = modern ? SmbKeyDerivation.DeriveSmb311ClientEncryptionKey(sessionKey, preauth)
                : SmbKeyDerivation.DeriveClientEncryptionKey(sessionKey);
            byte[] serverKey = modern ? SmbKeyDerivation.DeriveSmb311ClientDecryptionKey(sessionKey, preauth)
                : SmbKeyDerivation.DeriveClientDecryptionKey(sessionKey);
            try
            {
                encrypter = new SmbTransformCipher(clientKey, cipher);
                decrypter = new SmbTransformCipher(serverKey, cipher);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(clientKey);
                CryptographicOperations.ZeroMemory(serverKey);
            }
        }
    }

    private static byte[] AuthenticationToken(Func<byte[]> exchange)
    {
        try
        {
            return exchange();
        }
        catch (Exception error) when (error is AuthenticationException or FormatException or InvalidOperationException)
        {
            throw new SmbInvalidResponseException(error.Message, error);
        }
    }

    private static void TrimPayload(ushort command, byte[] packet, ushort charge)
    {
        Span<byte> body = packet.Body();
        int field = command switch
        {
            CmdRead or CmdWrite or CmdQueryInfo => 4,
            CmdQueryDirectory => 28,
            _ => -1
        };
        if (field < 0)
            return;

        Span<byte> length = body[field..];
        Put32(length, Math.Min(U32(length), (uint)charge * CreditAccount.PayloadPerCredit));
    }

    private static byte[] AddWriteData(byte[] packet, ReadOnlySpan<byte> data)
    {
        int size = (int)U32(packet.Body()[4..]);
        byte[] outgoing = new byte[packet.Length + size];
        packet.CopyTo(outgoing, 0);
        data[..size].CopyTo(outgoing.AsSpan(packet.Length));
        return outgoing;
    }

    private async Task ReceiveAsync()
    {
        try
        {
            while (!ended.IsCancellationRequested)
            {
                using DirectTcpFrame? frame = await transport.ReadMessageAsync(ended.Token).ConfigureAwait(false);
                if (frame is null)
                    throw new EndOfStreamException("EOF");

                ReadOnlySequence<byte> payload = frame.Payload;
                if (payload.IsSingleSegment)
                    ProcessFrame(payload.First, ownsPacket: false);
                else
                    ProcessFrame(payload.ToArray(), ownsPacket: true);
            }
        }
        catch (Exception error)
        {
            if (!ended.IsCancellationRequested)
                Fail(ToTransportError(error));
        }
    }

    private void ProcessFrame(ReadOnlyMemory<byte> bytes, bool ownsPacket)
    {
        bool encrypted = !bytes.IsEmpty && bytes.Span[0] == 0xFD;
        bool established = Volatile.Read(ref authenticated);
        if (encrypted)
        {
            if (!established || decrypter is null)
                return;

            try
            {
                bytes = decrypter.OpenClient(bytes.Span, SessionId);
                ownsPacket = true;
            }
            catch (Exception error) when (error is CryptographicException or InvalidDataException)
            {
                return;
            }
        }

        ReadOnlyMemory<byte> packet = bytes;
        while (!packet.IsEmpty)
        {
            var header = new Header();
            try
            {
                header.Parse(packet.Span);
            }
            catch (WireFormatException)
            {
                return;
            }

            if (header.StructureSize != HeaderSize ||
                (header.NextCommand != 0 && (header.NextCommand < HeaderSize ||
                    (header.NextCommand & 7) != 0 || header.NextCommand > packet.Length - HeaderSize)))
                return;

            int length = header.NextCommand == 0 ? packet.Length : (int)header.NextCommand;
            ReadOnlyMemory<byte> part = packet[..length];
            ProcessResponse(header, part, established, encrypted, ownsPacket);
            packet = packet[length..];
        }
    }

    private void ProcessResponse(Header header, ReadOnlyMemory<byte> packet, bool established, bool encrypted,
        bool ownsPacket)
    {
        if (!header.IsResponse || !pending.TryGetValue(header.MessageId, out OutstandingRequest? request))
            return;
        if (established && header.SessionId != SessionId)
            return;

        SmbInvalidResponseException? invalid = null;
        if (established)
        {
            if ((header.Flags & FlagSigned) != 0)
            {
                // DirectTcpConnection owns the writable stream buffers for this frame.
                if (signer is null || !signer.Verify(MemoryMarshal.AsMemory(packet).Span))
                    invalid = new("unverified packet returned");
            }
            else if (Parameters.RequireSigning && !encrypted && signer is not null)
            {
                invalid = new("signing required");
            }

            if (request.AsyncId != 0 && header.AsyncId != request.AsyncId)
                invalid ??= new($"expected async id: {request.AsyncId}, got {header.AsyncId}");
            else if (request.TreeId != 0 && (header.Flags & FlagAsyncCommand) == 0 && header.TreeId != request.TreeId)
                invalid ??= new($"expected tree id: {request.TreeId}, got {header.TreeId}");
        }

        if (invalid is not null)
        {
            if (pending.TryRemove(header.MessageId, out _))
            {
                credits.Grant(request.Charge, request.RequestedCredits);
                request.Fail(invalid);
            }
        }
        else if (header.Status == StatusPending)
        {
            request.AsyncId = header.AsyncId;
            credits.Grant(header.Credit, request.RequestedCredits);
        }
        else if (pending.TryRemove(header.MessageId, out _))
        {
            credits.Grant(header.Credit, request.RequestedCredits);
            request.Complete(header, packet, ownsPacket);
        }
    }

    private void Fail(Exception error)
    {
        if (Interlocked.CompareExchange(ref terminalError, error, null) is not null)
            return;

        foreach (var entry in pending)
        {
            if (pending.TryRemove(entry.Key, out OutstandingRequest? request))
                request.Fail(error);
        }
        ended.Cancel();
    }

    private static Exception ToTransportError(Exception error) =>
        error is SmbTransportException ? error : new SmbTransportException(error);

    private sealed class OutstandingRequest(
        ushort command, uint treeId, ushort requested, ushort charge, Memory<byte> readBuffer, uint readLength)
    {
        private readonly object gate = new();

        internal uint TreeId { get; } = treeId;
        internal ushort RequestedCredits { get; } = requested;
        internal ushort Charge { get; } = charge;
        internal TaskCompletionSource<ClientResponse> Completion { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal ulong AsyncId { get; set; }

        internal void Cancel(CancellationToken cancellationToken)
        {
            // Synchronize cancellation with the receive loop before returning the caller's memory.
            lock (gate)
            {
                Completion.TrySetCanceled(cancellationToken);
                readBuffer = default;
                _ = Completion.Task.Exception;
            }
        }

        internal void Fail(Exception error)
        {
            lock (gate)
            {
                Completion.TrySetException(error);
                readBuffer = default;
            }
        }

        internal void Complete(Header header, ReadOnlyMemory<byte> packet, bool ownsPacket)
        {
            lock (gate)
            {
                if (Completion.Task.IsCompleted)
                    return;
                if (!readBuffer.IsEmpty && header.Command == command && header.Status == StatusSuccess)
                {
                    try
                    {
                        ReadOnlyMemory<byte> body = packet[HeaderSize..];
                        Check(body.Span, 16, 17, "read response");
                        ReadOnlyMemory<byte> data = Buffer(body, body.Span[2], U32(body.Span[4..]), 16, "read response");
                        if (data.Length > readLength)
                            throw Broken("read response");

                        data.CopyTo(readBuffer);
                        Completion.TrySetResult(new ClientResponse(header, default, data.Length));
                    }
                    catch (SmbInvalidResponseException error)
                    {
                        Completion.TrySetException(error);
                    }
                    finally
                    {
                        readBuffer = default;
                    }
                }
                else
                {
                    // The pipe frame can be released as soon as this method returns.
                    Completion.TrySetResult(new ClientResponse(header, ownsPacket ? packet : packet.ToArray()));
                }
            }
        }
    }
}

internal sealed class CreditAccount(ushort maximum)
{
    internal const int PayloadPerCredit = 64 * 1024;
    private readonly object gate = new();
    private readonly SemaphoreSlim available = new(1, maximum);
    private ushort opening;

    internal ushort InitialRequest => (ushort)(maximum - available.CurrentCount);

    internal async ValueTask<ushort> LoanAsync(int payloadSize, uint capabilities, CancellationToken token)
    {
        int demand = (capabilities & CapLargeMTU) == 0
            ? 1 : Math.Max(1, (payloadSize + PayloadPerCredit - 1) / PayloadPerCredit);

        await available.WaitAsync(token).ConfigureAwait(false);
        ushort charge = 1;
        while (charge < demand && available.Wait(0))
            charge++;
        return charge;
    }

    internal ushort Request(ushort charge)
    {
        lock (gate)
        {
            ushort requested = (ushort)Math.Min(ushort.MaxValue, charge + opening);
            opening = 0;
            return requested;
        }
    }

    internal void Grant(ushort granted, ushort requested)
    {
        lock (gate)
        {
            if (granted < requested)
                opening = (ushort)Math.Min(ushort.MaxValue, opening + requested - granted);

            int count = Math.Min(granted, maximum - available.CurrentCount);
            if (count != 0)
                available.Release(count);
        }
    }
}
