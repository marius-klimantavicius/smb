using System.Security.Cryptography;
using Smb.Authentication;

public static class ProtectionTests
{
    private const string User = "fixture";
    private const string Password = "lab-protection-only";
    private const string Domain = "FIXTURE";
    private const string TargetName = "SERV📄";

    private static readonly NtlmTargetInfo TargetInfo = new NtlmTargetInfo("NODE", "DOMAIN", "node.fixture.invalid", "fixture.invalid", "tree.fixture.invalid");

    private static readonly Dictionary<string, byte[]> Vectors = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "ntlm-protection-vectors.txt")).Select(static line => line.Split(' ', 2))
        .ToDictionary(static pair => pair[0], static pair => Convert.FromHexString(pair[1]), StringComparer.Ordinal);

    [Fact]
    public static void SignedMessagesMatchGoVectors()
    {
        ReadOnlySpan<byte> message = Vector("message");

        using var client = MakeSession(true, NtlmMessages.ClientFlags);
        using var server = MakeSession(false, NtlmMessages.ClientFlags);
        uint sequence = 7;

        var tag = client.Sum(message, ref sequence)!;
        Same(Vector("client-sign"), tag, "client signature");
        Require(sequence == 8, "client signature sequence");
        sequence = 7;
        Require(server.CheckSum(tag, message, ref sequence) && sequence == 8, "server verifies client signature");

        sequence = 8;
        tag = server.Sum(message, ref sequence)!;
        Same(Vector("server-sign"), tag, "server signature");
        Require(sequence == 9, "server signature sequence");
        sequence = 8;
        Require(client.CheckSum(tag, message, ref sequence) && sequence == 9, "client verifies server signature");

        sequence = 9;

        var sealedMessage = client.Seal([9, 8], message, ref sequence);
        Same(Vector("client-signed-message"), sealedMessage, "client sign-only seal");
        Require(sequence == 10, "client seal sequence");
        sequence = 9;

        var received = server.Unseal([7], sealedMessage.AsSpan(2), ref sequence);
        Require(received[0] == 7 && sequence == 10, "unseal retains prefix and advances sequence");
        Same(message, received.AsSpan(1), "server unseals client message");

        sequence = 10;
        sealedMessage = server.Seal(message, ref sequence);
        Same(Vector("server-signed-message"), sealedMessage, "server sign-only seal");
        sequence = 10;
        Same(message, client.Unseal(sealedMessage, ref sequence), "client unseals server message");
        Require(client.User == User && client.Overhead == 16 && client.InfoMap == TargetInfo, "session metadata");
    }

    [Fact]
    public static void SealedMessagesMatchGoVectorsAndRejectCorruption()
    {
        ReadOnlySpan<byte> message = Vector("message");

        var sealingFlags = NtlmMessages.ClientFlags | NtlmFlags.Seal;
        using var sealClient = MakeSession(true, sealingFlags);
        using var sealServer = MakeSession(false, sealingFlags);
        uint sequence = 11;

        var sealedMessage = sealClient.Seal(message, ref sequence);
        Same(Vector("sealed-client"), sealedMessage, "client ciphertext");
        sequence = 11;
        Same(message, sealServer.Unseal(sealedMessage, ref sequence), "server authenticates encrypted client data");
        Require(sequence == 12, "encrypted sequence");
        sequence = 0;
        sealedMessage = sealServer.Seal(message, ref sequence);
        sequence = 0;
        Same(message, sealClient.Unseal(sealedMessage, ref sequence), "client authenticates encrypted server data");

        sequence = 12;
        sealedMessage = sealClient.Seal(message, ref sequence);
        sealedMessage[4] ^= 1;
        sequence = 12;
        Assert.ThrowsAny<AuthenticationException>(() => sealServer.Unseal(sealedMessage, ref sequence));
        Require(sequence == 0, "sequence after failed decryption");
    }

    [Fact]
    public static void LegacyDatagramSignatureMatchesGoVector()
    {
        ReadOnlySpan<byte> message = Vector("message");

        using var legacy = MakeSession(true, NtlmFlags.Sign | NtlmFlags.Datagram | NtlmFlags.LanManagerKey);
        uint sequence = 0x11223344;
        Same(Vector("legacy-datagram-sign"), legacy.Sign(message, ref sequence)!, "legacy datagram signature");
        Require(sequence == 0x11223344, "datagram sequence unchanged");
    }

    [Fact]
    public static void SealWithoutNegotiatedFlagsMatchesGoVector()
    {
        ReadOnlySpan<byte> message = Vector("message");

        using var unprotected = MakeSession(true, NtlmFlags.None);
        uint sequence = 12;
        Same(Vector("no-flags"), unprotected.Seal(message, ref sequence), "seal with no flags");
        Require(sequence == 12, "unprotected sequence unchanged");
    }

    [Fact]
    public static void SpnegoInitialTokensMatchGoVectors()
    {
        string[] mechanisms = [SpnegoToken.NtlmOid, SpnegoToken.KerberosOid];

        var initial = SpnegoToken.EncodeNegTokenInit(mechanisms, [1, 2, 3]);
        Same(Vector("spnego-initial"), initial, "typed NegTokenInit");

        var decoded = SpnegoToken.DecodeNegTokenInit(initial);
        Same(new byte[] { 1, 2, 3 }, decoded.MechanismToken!, "initial mechanism token");
        Require(decoded.Mechanisms.SequenceEqual(mechanisms), "mechanism order");

        var initial2 = SpnegoToken.EncodeNegTokenInit2(mechanisms);
        Same(Vector("spnego-initial2"), initial2, "typed NegTokenInit2");
        decoded = SpnegoToken.DecodeNegTokenInit2(initial2);
        Require(decoded.Mechanisms.SequenceEqual(mechanisms), "NegTokenInit2 mechanism order");
        Require(decoded.NegotiationHints is { Length: 42 }, "NegTokenInit2 encoded hints");
        Same(initial2, SpnegoToken.EncodeNegTokenInit2(decoded), "NegTokenInit2 hint roundtrip");

        decoded = decoded with { RequestFlags = [0x80], RequestFlagsUnusedBits = 7, MechanismListMic = [4, 5, 6] };

        var decodedFull = SpnegoToken.DecodeNegTokenInit2(SpnegoToken.EncodeNegTokenInit2(decoded));
        Same(decoded.RequestFlags, decodedFull.RequestFlags!, "SPNEGO request flags");
        Require(decodedFull.RequestFlagsUnusedBits == 7, "SPNEGO unused request flag bits");
        Same(decoded.MechanismListMic, decodedFull.MechanismListMic!, "SPNEGO Init2 MIC");
    }

    [Fact]
    public static void SpnegoResponseTokensMatchGoVectors()
    {
        var completion = SpnegoToken.EncodeNegTokenResp(SpnegoState.AcceptCompleted, SpnegoToken.NtlmOid);
        Same(Vector("spnego-completion"), completion, "pinned optional success state response");
        Require(SpnegoToken.DecodeNegTokenResp(completion).State is null, "optional state decoding");

        var challenge = SpnegoToken.EncodeNegTokenResp(SpnegoState.AcceptIncomplete, SpnegoToken.NtlmOid, [4, 5], [6, 7]);
        Same(Vector("spnego-challenge"), challenge, "SPNEGO token and MIC response");

        var parsed = SpnegoToken.DecodeNegTokenResp(challenge);
        Require(parsed.State == SpnegoState.AcceptIncomplete && parsed.Mechanism == SpnegoToken.NtlmOid, "SPNEGO response state and mechanism");
        Same(new byte[] { 4, 5 }, parsed.Token!, "SPNEGO response token");
        Same(new byte[] { 6, 7 }, parsed.MechanismListMic!, "SPNEGO response MIC");
    }

    [Fact]
    public static async Task StandaloneClientAuthenticationMatchesGoVectorAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var timed = MakeClient();
        await timed.NegotiateAsync(cancellationToken);

        var token = await timed.AuthenticateAsync(Vector("timed-challenge"), cancellationToken);
        Same(Vector("raw-authenticate"), token, "raw Go authentication message");
        Same(Vector("exported-session-key"), timed.SessionKey!, "raw Go key agreement");
    }

    [Fact]
    public static async Task StandaloneServerHandshakeMatchesGoVectorAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var server = new NtlmStandaloneServer(TargetName, FillEntropy);
        using var client = MakeClient();
        server.AddAccount(User, Password);

        var challenge = await server.ChallengeAsync(await client.NegotiateAsync(cancellationToken), cancellationToken);
        Same(Vector("raw-challenge"), challenge, "standalone Go challenge bytes");

        var serverSession = await server.AuthenticateAsync(await client.AuthenticateAsync(challenge, cancellationToken), cancellationToken);
        await client.CompleteAsync(default, cancellationToken);
        Require(serverSession.User == User && serverSession.InfoMap == new NtlmTargetInfo("", "", "", "", ""), "standalone server session metadata");
        Same(client.SessionKey!, serverSession.SessionKey, "standalone raw session key");

        uint clientSequence = 2;
        uint serverSequence = 2;

        var protectedBytes = client.Session!.Seal("raw message"u8, ref clientSequence);
        Same("raw message"u8, serverSession.Unseal(protectedBytes, ref serverSequence), "standalone protected message");
    }

    [Fact]
    public static async Task StandaloneServerPreservesOriginalUsernameAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var unicodeServer = new NtlmStandaloneServer(TargetName, FillEntropy);
        using var unicodeClient = MakeClient(user: "ıpek");
        unicodeServer.AddAccount("ıpek", Password);

        var unicodeChallenge = await unicodeServer.ChallengeAsync(await unicodeClient.NegotiateAsync(cancellationToken), cancellationToken);
        var unicodeSession = await unicodeServer.AuthenticateAsync(await unicodeClient.AuthenticateAsync(unicodeChallenge, cancellationToken), cancellationToken);
        Require(unicodeSession.User == "ıpek", "standalone session preserves the original username");
    }

    [Fact]
    public static async Task StandaloneServerRejectsUnknownUserAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var rejectingServer = new NtlmStandaloneServer(TargetName, FillEntropy);
        using var missing = MakeClient(user: "missing");
        var missingChallenge = await rejectingServer.ChallengeAsync(await missing.NegotiateAsync(cancellationToken), cancellationToken);
        var authenticate = await missing.AuthenticateAsync(missingChallenge, cancellationToken);
        await Assert.ThrowsAnyAsync<LogonFailedException>(() => rejectingServer.AuthenticateAsync(authenticate, cancellationToken));
        Assert.Null(rejectingServer.Session);
    }

    [Fact]
    public static async Task VerifiedIdentityCallbackPreservesMessageProtectionAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var credentials = new MemoryCredentials();
        credentials.Add(Domain, User, Password);
        NtlmServer? server = null;

        var callbacks = 0;
        var factory = AuthenticationCallbacks.WithVerifiedIdentity(
            () => server = new NtlmServer(credentials, "FIXTURE", FillEntropy) { CaptureSession = true },
            (identity, token) =>
            {
                token.ThrowIfCancellationRequested();
                Require(identity.Username == User && identity.Domain == Domain, "callback identity");
                callbacks++;
                return ValueTask.FromResult(identity with { Groups = ["verified"] });
            });
        var wrapper = factory();
        using var client = new NtlmInitiator(User, Password, Domain) { RequestMessageSealing = true };
        var spnego = new SpnegoInitiator(client);
        var response = await wrapper.AcceptAsync(await spnego.NegotiateAsync(cancellationToken), cancellationToken);
        Require(callbacks == 0, "callback ran on challenge");

        var auth = await spnego.AuthenticateAsync(response.OutputToken!, cancellationToken);
        var result = await wrapper.AcceptAsync(auth, cancellationToken);
        Require(callbacks == 1 && result.Identity!.Groups!.SequenceEqual(new[] { "verified" }), "verified identity callback");
        await spnego.CompleteAsync(result.OutputToken!, cancellationToken);
        Same(client.SessionKey!, result.SessionKey!, "callback preserves key");

        using var inbound = server!.Session!;
        uint sequence = 1;

        var protectedBytes = client.Session!.Seal("protected message"u8, ref sequence);
        Require((client.Session.NegotiatedFlags & NtlmFlags.Seal) != 0, "negotiated message encryption");
        sequence = 1;
        Same("protected message"u8, inbound.Unseal(protectedBytes, ref sequence), "negotiated message protection");
        CryptographicOperations.ZeroMemory(result.SessionKey!);
    }

    [Fact]
    public static async Task GuestAuthenticationBypassesVerifiedIdentityCallbackAsync()
    {
        var guest = AuthenticationCallbacks.WithVerifiedIdentity(GuestAuthentication.CreateFactory(), (_, _) => throw new InvalidOperationException("Guest identity called the verified callback."))();
        var guestResult = await guest.AcceptAsync(ReadOnlyMemory<byte>.Empty, TestContext.Current.CancellationToken);
        Require(guestResult.Identity?.Username == "guest", "guest handshake remains separate");
    }

    private static NtlmInitiator MakeClient(string user = User) => new NtlmInitiator(user, Password, Domain, "", "", null, TimeProvider.System, FillEntropy);

    private static NtlmSession MakeSession(bool client, NtlmFlags flags) => new NtlmSession(User, flags, Vector("key").ToArray(), TargetInfo, client);

    private static void FillEntropy(Span<byte> bytes)
    {
        ReadOnlySpan<byte> entropy = [0xA1, 0xB2, 0xC3, 0xD4];
        for (var i = 0; i < bytes.Length; i++)
            bytes[i] = entropy[i % entropy.Length];
    }

    private static byte[] Vector(string key) => Vectors["protection-" + key];

    private static void Same(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string description) =>
        Assert.True(expected.SequenceEqual(actual), $"{description} expected {Convert.ToHexString(expected)}, got {Convert.ToHexString(actual)}");

    private static void Require(bool condition, string description) => Assert.True(condition, description);
}
