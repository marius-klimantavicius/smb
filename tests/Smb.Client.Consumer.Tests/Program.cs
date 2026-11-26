using System.Buffers;
using System.Net;
using System.Net.Sockets;
using Smb.Authentication;
using Smb.Client;
using Smb.Cryptography;
using Smb.Transport;
using Smb.Wire;
using static Smb.Wire.WireConstants;

using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
CancellationToken token = timeout.Token;
using var deadline = new SmbDeadline(DateTimeOffset.UtcNow.AddSeconds(15), token);
using var firstUser = new NtlmInitiator("first", "first-password", "FIXTURE");
using var secondUser = new NtlmInitiator("second", "second-password", "FIXTURE");

var template = new Negotiator { SpecifiedDialect = SmbDialect.Smb210, RequireMessageSigning = true };
var dialer = new Dialer { Negotiator = template, Initiator = firstUser };
var explicitGuid = new Guid(Convert.FromHexString("00112233445566778899AABBCCDDEEFF"));
template.ClientGuid = explicitGuid;
template.SpecifiedDialect = SmbDialect.Smb202;
template.RequireMessageSigning = false;
Require(dialer.Negotiator.ClientGuid == Guid.Empty, "assigning a negotiator copies its settings");

var first = new ExpectedDial(SmbDialect.Smb210, true, Guid.Empty, 127, "first", "first-password");
var second = new ExpectedDial(SmbDialect.Smb202, false, explicitGuid, 6, "second", "second-password");
Guid generated = await CheckDialAsync(first, listener => dialer.ConnectAsync("127.0.0.1", Port(listener), token),
    duringNegotiation: () =>
    {
        Require(dialer.Negotiator.ClientGuid == Guid.Empty, "generated GUID stays on the wire");
        dialer.MaxCreditBalance = 7;
        dialer.Negotiator.RequireMessageSigning = false;
        dialer.Negotiator.ClientGuid = explicitGuid;
        dialer.Negotiator.SpecifiedDialect = SmbDialect.Smb202;
        dialer.Initiator = secondUser;
    });

await CheckDialAsync(second, async listener =>
    await dialer.DialWithDeadlineAsync(await OpenSocketAsync(listener), deadline));

var replacement = new Negotiator { ClientGuid = explicitGuid, SpecifiedDialect = SmbDialect.Smb202 };
dialer.Negotiator = replacement;
replacement.ClientGuid = Guid.Empty;
await CheckDialAsync(second, async listener =>
    await dialer.DialAsync(new NetworkStream(await OpenSocketAsync(listener), ownsSocket: true), "loopback",
        cancellationToken: token));

dialer.MaxCreditBalance = 0;
dialer.Negotiator.ClientGuid = Guid.Empty;
dialer.Negotiator.SpecifiedDialect = SmbDialect.Smb210;
dialer.Negotiator.RequireMessageSigning = true;
dialer.Initiator = firstUser;
Task<SmbSession> ConnectWithDeadlineAsync(TcpListener listener) =>
    dialer.ConnectWithDeadlineAsync("127.0.0.1", deadline, Port(listener));
Guid regenerated = await CheckDialAsync(first, ConnectWithDeadlineAsync);
Require(regenerated != generated && dialer.Negotiator.ClientGuid == Guid.Empty, "fresh GUID when the setting is cleared");
Guid nextGenerated = await CheckDialAsync(first, ConnectWithDeadlineAsync, corruptSignature: true);
Require(nextGenerated != regenerated, "fresh GUID on the next dial with the same options");
Console.WriteLine("SMB dialer consumer checks passed");

async Task<Guid> CheckDialAsync(ExpectedDial expected, Func<TcpListener, Task<SmbSession>> start,
    Action? duringNegotiation = null, bool corruptSignature = false)
{
    const ulong sessionId = 13;
    const uint maxIo = 64 * 1024;
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    Task<SmbSession> dialing = start(listener);
    using Socket peer = await listener.AcceptSocketAsync(token);
    await using var transport = new DirectTcpConnection(peer, DirectTcpRole.Server);

    var (negotiate, packet) = await ReceiveAsync(transport, CmdNegotiate, token);
    var request = new NegotiateRequest();
    request.Parse(packet.AsMemory(HeaderSize));
    ushort securityMode = expected.SigningRequired ? SigningRequired : SigningEnabled;
    Require(request.Dialects is [var dialect] && dialect == (ushort)expected.Dialect, "offered dialect");
    Require(request.SecurityMode == securityMode, "NEGOTIATE signing mode");
    WireId clientGuid = request.ClientGuid;
    Guid wireGuid = new((ReadOnlySpan<byte>)clientGuid);
    Require(wireGuid != Guid.Empty && (expected.ClientGuid == Guid.Empty || wireGuid == expected.ClientGuid), "wire GUID");
    duringNegotiation?.Invoke();

    var response = new NegotiateResponse
    {
        DialectRevision = (ushort)expected.Dialect,
        SecurityMode = SigningEnabled,
        MaxReadSize = maxIo,
        MaxWriteSize = maxIo,
        MaxTransactSize = maxIo
    };
    await RespondAsync(negotiate, response.Append);

    var credentials = new MemoryCredentials();
    credentials.Add("FIXTURE", expected.User, expected.Password);
    var acceptor = new NtlmServer(credentials, "FIXTURE");
    var (setup, initial) = await ReceiveAsync(transport, CmdSessionSetup, token);
    Require(setup.Credit == expected.InitialCredits, $"initial credit request ({setup.Credit})");
    var setupRequest = new SessionSetupRequest();
    setupRequest.Parse(initial);
    Require(setupRequest.SecurityMode == securityMode, "SESSION_SETUP signing mode");
    AcceptResult challenge = await acceptor.AcceptAsync(setupRequest.SecurityBuffer, token);
    await RespondAsync(setup, new SessionSetupResponse { SecurityBuffer = challenge.OutputToken! }.Append,
        StatusMoreProcessingRequired, sessionId);

    var (authenticate, final) = await ReceiveAsync(transport, CmdSessionSetup, token);
    setupRequest.Parse(final);
    Require(setupRequest.SecurityMode == securityMode, "final SESSION_SETUP signing mode");
    AcceptResult completed = await acceptor.AcceptAsync(setupRequest.SecurityBuffer, token);
    Require(completed.Identity?.Username == expected.User && completed.SessionKey is not null, "authenticated account");
    using var signer = new SmbSigner(completed.SessionKey, SmbSigningAlgorithm.HmacSha256);
    await RespondAsync(authenticate, new SessionSetupResponse { SecurityBuffer = completed.OutputToken! }.Append,
        session: sessionId, signer: signer);

    if (corruptSignature)
    {
        try
        {
            await using SmbSession rejected = await dialing;
        }
        catch (SmbInvalidResponseException error) when (error.RawMessage == "unverified packet returned")
        {
            return wireGuid;
        }
        throw new InvalidOperationException("Expected rejection of a bad SESSION_SETUP signature.");
    }

    await using SmbSession session = await dialing;
    Require(session.Dialect == expected.Dialect && session.RequiresSigning == expected.SigningRequired, "session settings");
    Task logoff = session.LogoffAsync(token);
    var (logoffHeader, logoffPacket) = await ReceiveAsync(transport, CmdLogoff, token);
    Require((logoffHeader.Flags & FlagSigned) != 0 && signer.Verify(logoffPacket), "signed LOGOFF");
    await RespondAsync(logoffHeader, new LogoffResponse().Append, session: sessionId, signer: signer);
    await logoff;
    return wireGuid;

    async Task RespondAsync(Header sent, Action<ArrayBufferWriter<byte>> append, uint status = 0,
        ulong session = 0, SmbSigner? signer = null)
    {
        Header header = Header.Create(sent.Command);
        header.Flags = FlagServerToRedir;
        header.MessageId = sent.MessageId;
        header.Credit = 1;
        header.Status = status;
        header.SessionId = session;
        var writer = new ArrayBufferWriter<byte>();
        header.Append(writer);
        append(writer);
        byte[] reply = writer.WrittenSpan.ToArray();
        signer?.SignClient(reply);
        if (corruptSignature && signer is not null)
            reply[48] ^= 1;
        await transport.WriteMessageAsync(reply, token);
    }
}

async Task<Socket> OpenSocketAsync(TcpListener listener)
{
    var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
    try
    {
        await socket.ConnectAsync(listener.LocalEndpoint, token);
        return socket;
    }
    catch
    {
        socket.Dispose();
        throw;
    }
}

static int Port(TcpListener listener) => ((IPEndPoint)listener.LocalEndpoint).Port;

static async Task<(Header Header, byte[] Packet)> ReceiveAsync(DirectTcpConnection transport, ushort command,
    CancellationToken token)
{
    using DirectTcpFrame frame = await transport.ReadMessageAsync(token) ?? throw new EndOfStreamException();
    byte[] packet = frame.GetPayloadMemory().ToArray();
    var header = new Header();
    header.Parse(packet);
    Require(header.Command == command, $"expected command {command}, received {header.Command}");
    return (header, packet);
}

static void Require(bool condition, string description)
{
    if (!condition)
        throw new InvalidOperationException(description);
}

internal sealed record ExpectedDial(SmbDialect Dialect, bool SigningRequired, Guid ClientGuid, ushort InitialCredits,
    string User, string Password);
