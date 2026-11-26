using System.Security.Cryptography;
using Smb.Authentication;

internal static class ProtectionTests
{
    private const string User = "fixture";
    private const string Password = "lab-protection-only";
    private const string Domain = "FIXTURE";
    private const string TargetName = "SERV📄";

    private static readonly NtlmTargetInfo TargetInfo = new(
        "NODE", "DOMAIN", "node.fixture.invalid", "fixture.invalid", "tree.fixture.invalid");

    private static readonly Dictionary<string, byte[]> Vectors = File.ReadLines(Path.Combine(
        AppContext.BaseDirectory, "Reference", "ntlm-protection-vectors.txt"))
        .Select(line => line.Split(' ', 2))
        .ToDictionary(static pair => pair[0], static pair => Convert.FromHexString(pair[1]), StringComparer.Ordinal);

    internal static async Task RunAsync()
    {
        CheckProtectedMessages();
        CheckSpnego();
        await CheckStandaloneServerAsync();
        await CheckVerifiedIdentityAsync();
    }

    private static void CheckProtectedMessages()
    {
        ReadOnlySpan<byte> message = Vector("message");
        using var client = MakeSession(true, NtlmMessages.ClientFlags);
        using var server = MakeSession(false, NtlmMessages.ClientFlags);
        uint sequence = 7;
        byte[] tag = client.Sum(message, ref sequence)!;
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
        byte[] sealedMessage = client.Seal([9, 8], message, ref sequence);
        Same(Vector("client-signed-message"), sealedMessage, "client sign-only seal");
        Require(sequence == 10, "client seal sequence");
        sequence = 9;
        byte[] received = server.Unseal([7], sealedMessage.AsSpan(2), ref sequence);
        Require(received[0] == 7 && sequence == 10, "unseal retains prefix and advances sequence");
        Same(message, received.AsSpan(1), "server unseals client message");

        sequence = 10;
        sealedMessage = server.Seal(message, ref sequence);
        Same(Vector("server-signed-message"), sealedMessage, "server sign-only seal");
        sequence = 10;
        Same(message, client.Unseal(sealedMessage, ref sequence), "client unseals server message");
        Require(client.User == User && client.Overhead == 16 && client.InfoMap == TargetInfo, "session metadata");

        NtlmFlags sealingFlags = NtlmMessages.ClientFlags | NtlmFlags.Seal;
        using var sealClient = MakeSession(true, sealingFlags);
        using var sealServer = MakeSession(false, sealingFlags);
        sequence = 11;
        sealedMessage = sealClient.Seal(message, ref sequence);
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
        RequireThrows<AuthenticationException>(() => sealServer.Unseal(sealedMessage, ref sequence),
            "corrupted protected message");
        Require(sequence == 0, "sequence after failed decryption");

        using var legacy = MakeSession(true, NtlmFlags.Sign | NtlmFlags.Datagram | NtlmFlags.LanManagerKey);
        sequence = 0x11223344;
        Same(Vector("legacy-datagram-sign"), legacy.Sign(message, ref sequence)!, "legacy datagram signature");
        Require(sequence == 0x11223344, "datagram sequence unchanged");

        using var unprotected = MakeSession(true, NtlmFlags.None);
        sequence = 12;
        Same(Vector("no-flags"), unprotected.Seal(message, ref sequence), "seal with no flags");
        Require(sequence == 12, "unprotected sequence unchanged");
    }

    private static void CheckSpnego()
    {
        string[] mechanisms = [SpnegoToken.NtlmOid, SpnegoToken.KerberosOid];
        byte[] initial = SpnegoToken.EncodeNegTokenInit(mechanisms, [1, 2, 3]);
        Same(Vector("spnego-initial"), initial, "typed NegTokenInit");
        SpnegoInitialToken decoded = SpnegoToken.DecodeNegTokenInit(initial);
        Same(new byte[] { 1, 2, 3 }, decoded.MechanismToken!, "initial mechanism token");
        Require(decoded.Mechanisms.SequenceEqual(mechanisms), "mechanism order");

        byte[] initial2 = SpnegoToken.EncodeNegTokenInit2(mechanisms);
        Same(Vector("spnego-initial2"), initial2, "typed NegTokenInit2");
        decoded = SpnegoToken.DecodeNegTokenInit2(initial2);
        Require(decoded.Mechanisms.SequenceEqual(mechanisms), "NegTokenInit2 mechanism order");
        Require(decoded.NegotiationHints is { Length: 42 }, "NegTokenInit2 encoded hints");
        Same(initial2, SpnegoToken.EncodeNegTokenInit2(decoded), "NegTokenInit2 hint roundtrip");

        decoded = decoded with { RequestFlags = [0x80], RequestFlagsUnusedBits = 7, MechanismListMic = [4, 5, 6] };
        SpnegoInitialToken decodedFull = SpnegoToken.DecodeNegTokenInit2(SpnegoToken.EncodeNegTokenInit2(decoded));
        Same(decoded.RequestFlags, decodedFull.RequestFlags!, "SPNEGO request flags");
        Require(decodedFull.RequestFlagsUnusedBits == 7, "SPNEGO unused request flag bits");
        Same(decoded.MechanismListMic, decodedFull.MechanismListMic!, "SPNEGO Init2 MIC");

        byte[] completion = SpnegoToken.EncodeNegTokenResp(SpnegoState.AcceptCompleted, SpnegoToken.NtlmOid);
        Same(Vector("spnego-completion"), completion, "pinned optional success state response");
        Require(SpnegoToken.DecodeNegTokenResp(completion).State is null, "optional state decoding");
        byte[] challenge = SpnegoToken.EncodeNegTokenResp(SpnegoState.AcceptIncomplete, SpnegoToken.NtlmOid,
            [4, 5], [6, 7]);
        Same(Vector("spnego-challenge"), challenge, "SPNEGO token and MIC response");
        SpnegoResponse parsed = SpnegoToken.DecodeNegTokenResp(challenge);
        Require(parsed.State == SpnegoState.AcceptIncomplete && parsed.Mechanism == SpnegoToken.NtlmOid,
            "SPNEGO response state and mechanism");
        Same(new byte[] { 4, 5 }, parsed.Token!, "SPNEGO response token");
        Same(new byte[] { 6, 7 }, parsed.MechanismListMic!, "SPNEGO response MIC");
    }

    private static async Task CheckStandaloneServerAsync()
    {
        using (NtlmInitiator timed = MakeClient())
        {
            _ = timed.Negotiate();
            byte[] token = timed.Authenticate(Vector("timed-challenge"));
            Same(Vector("raw-authenticate"), token, "raw Go authentication message");
            Same(Vector("exported-session-key"), timed.SessionKey!, "raw Go key agreement");
        }

        using var server = new NtlmStandaloneServer(TargetName, FillEntropy);
        using NtlmInitiator client = MakeClient();
        server.AddAccount(User, Password);
        byte[] challenge = await server.ChallengeAsync(client.Negotiate());
        Same(Vector("raw-challenge"), challenge, "standalone Go challenge bytes");
        NtlmSession serverSession = await server.AuthenticateAsync(client.Authenticate(challenge));
        client.Complete([]);
        Require(serverSession.User == User && serverSession.InfoMap == new NtlmTargetInfo("", "", "", "", ""),
            "standalone server session metadata");
        Same(client.SessionKey!, serverSession.SessionKey, "standalone raw session key");

        uint clientSequence = 2;
        uint serverSequence = 2;
        byte[] protectedBytes = client.Session!.Seal("raw message"u8, ref clientSequence);
        Same("raw message"u8, serverSession.Unseal(protectedBytes, ref serverSequence), "standalone protected message");

        using var unicodeServer = new NtlmStandaloneServer(TargetName, FillEntropy);
        using NtlmInitiator unicodeClient = MakeClient(user: "ıpek");
        unicodeServer.AddAccount("ıpek", Password);
        byte[] unicodeChallenge = await unicodeServer.ChallengeAsync(unicodeClient.Negotiate());
        NtlmSession unicodeSession = await unicodeServer.AuthenticateAsync(unicodeClient.Authenticate(unicodeChallenge));
        Require(unicodeSession.User == "ıpek", "standalone session preserves the original username");

        using var rejectingServer = new NtlmStandaloneServer(TargetName, FillEntropy);
        using NtlmInitiator missing = MakeClient(user: "missing");
        byte[] missingChallenge = await rejectingServer.ChallengeAsync(missing.Negotiate());
        try
        {
            await rejectingServer.AuthenticateAsync(missing.Authenticate(missingChallenge));
            throw new InvalidOperationException("Standalone server did not reject the missing identity.");
        }
        catch (LogonFailedException)
        {
            Require(rejectingServer.Session is null, "failed exchange produced a session");
        }
    }

    private static async Task CheckVerifiedIdentityAsync()
    {
        var credentials = new MemoryCredentials();
        credentials.Add(Domain, User, Password);
        NtlmServer? server = null;
        int callbacks = 0;
        AuthenticatorFactory factory = AuthenticationCallbacks.WithVerifiedIdentity(
            () => server = new NtlmServer(credentials, "FIXTURE", FillEntropy) { CaptureSession = true },
            (identity, token) =>
            {
                token.ThrowIfCancellationRequested();
                Require(identity.Username == User && identity.Domain == Domain, "callback identity");
                callbacks++;
                return ValueTask.FromResult(identity with { Groups = ["verified"] });
            });
        IAuthenticator wrapper = factory();
        using var client = new NtlmInitiator(User, Password, Domain) { RequestMessageSealing = true };
        var spnego = new SpnegoInitiator(client);
        AcceptResult response = await wrapper.AcceptAsync(spnego.Negotiate());
        Require(callbacks == 0, "callback ran on challenge");
        byte[] auth = spnego.Authenticate(response.OutputToken!);
        AcceptResult result = await wrapper.AcceptAsync(auth);
        Require(callbacks == 1 && result.Identity!.Groups!.SequenceEqual(new[] { "verified" }), "verified identity callback");
        spnego.Complete(result.OutputToken!);
        Same(client.SessionKey!, result.SessionKey!, "callback preserves key");

        using NtlmSession inbound = server!.Session!;
        uint sequence = 1;
        byte[] protectedBytes = client.Session!.Seal("protected message"u8, ref sequence);
        Require((client.Session.NegotiatedFlags & NtlmFlags.Seal) != 0, "negotiated message encryption");
        sequence = 1;
        Same("protected message"u8, inbound.Unseal(protectedBytes, ref sequence), "negotiated message protection");

        IAuthenticator guest = AuthenticationCallbacks.WithVerifiedIdentity(GuestAuthentication.CreateFactory(),
            (_, _) => throw new InvalidOperationException("Guest identity called the verified callback."))();
        AcceptResult guestResult = await guest.AcceptAsync(ReadOnlyMemory<byte>.Empty);
        Require(guestResult.Identity?.Username == "guest", "guest handshake remains separate");
        CryptographicOperations.ZeroMemory(result.SessionKey!);
    }

    private static NtlmInitiator MakeClient(string user = User) =>
        new(user, Password, Domain, "", "", null, TimeProvider.System, FillEntropy);

    private static NtlmSession MakeSession(bool client, NtlmFlags flags) =>
        new(User, flags, Vector("key").ToArray(), TargetInfo, client);

    private static void FillEntropy(Span<byte> bytes)
    {
        ReadOnlySpan<byte> entropy = [0xA1, 0xB2, 0xC3, 0xD4];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = entropy[i % entropy.Length];
    }

    private static byte[] Vector(string key) => Vectors["protection-" + key];

    private static void Same(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string description)
    {
        if (!expected.SequenceEqual(actual))
            throw new InvalidOperationException($"{description} differs from the reference fixture.");
    }

    private static void RequireThrows<T>(Action action, string description) where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }
        throw new InvalidOperationException($"Expected {typeof(T).Name} for {description}.");
    }

    private static void Require(bool condition, string description)
    {
        if (!condition)
            throw new InvalidOperationException(description);
    }
}
