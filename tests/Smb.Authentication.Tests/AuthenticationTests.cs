using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Smb.Authentication;

public static class AuthenticationTests
{
    private const string User = "alice";
    private const string Password = "lab-SMBv2-password";
    private const string Domain = "TEST-LOCAL";
    private const string ServerName = "TEST";
    private const string Workstation = "SYNTHETIC";
    private const string TargetSpn = "cifs/test.invalid";

    private static readonly Dictionary<string, byte[]> Vectors = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "port-auth-vectors.txt")).Select(static line => line.Split(' ', 2))
        .ToDictionary(static values => values[0], static values => Convert.FromHexString(values[1]), StringComparer.Ordinal);

    [Theory]
    [InlineData("", "31d6cfe0d16ae931b73c59d7e0c089c0")]
    [InlineData("abc", "a448017aaf21d8525fc10ae87aa6729d")]
    [InlineData("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4")]
    [InlineData("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "e33b4ddc9c38f2199c3e7b164fcc0536")]
    public static void NtHashMatchesMd4Vector(string input, string expected) => Assert.Equal(expected, Convert.ToHexStringLower(NtlmCrypto.ComputeNtHash(Encoding.UTF8.GetBytes(input))));

    [Theory]
    [InlineData("alice")]
    [InlineData("alıce")]
    public static void ResponseKeyMatchesGoVector(string user) => Assert.Equal(Vectors["response-key"], NtlmServer.ComputeResponseKey(Password, user, Domain));

    [Fact]
    public static void ResponseKeyNormalizesUsername() => Assert.Equal(NtlmServer.ComputeResponseKey(Password, "Ipek", Domain), NtlmServer.ComputeResponseKey(Password, "ıpek", Domain));

    [Fact]
    public static void ResponseKeyDependsOnPassword()
    {
        var responseKey = NtlmServer.ComputeResponseKey("pw", "u", "D");
        Assert.Equal(16, responseKey.Length);
        Assert.Equal(responseKey, NtlmServer.ComputeResponseKey("pw", "u", "D"));
        Assert.NotEqual(responseKey, NtlmServer.ComputeResponseKey("other", "u", "D"));
    }

    [Fact]
    public static void UppercaseMatchesGoUnicodeMapping()
    {
        var scalars = new StringBuilder();
        var encodedScalar = new char[2];
        for (var codePoint = 0; codePoint <= 0x10FFFF; codePoint++)
        {
            if (Rune.TryCreate(codePoint, out var scalar))
                scalars.Append(encodedScalar, 0, scalar.EncodeToUtf16(encodedScalar));
        }

        var upperBytes = Encoding.UTF8.GetBytes(GoUppercase.ToUpper(scalars.ToString()));
        Assert.Equal("E53032F7945C39D39DF0F06015707FCF9F669DC42B5B7CAA31F07080E176A017", Convert.ToHexString(SHA256.HashData(upperBytes)));
    }

    [Fact]
    public static async Task SpnegoServerHandshakeMatchesGoVectorsAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var server = CreateServer();
        using var client = CreateClient();
        var spnego = new SpnegoInitiator(client);
        var initial = await spnego.NegotiateAsync(cancellationToken);
        var challenge = await server.AcceptAsync(initial, cancellationToken);
        Assert.Null(challenge.Identity);
        Assert.Null(challenge.SessionKey);
        Assert.Equal(Vectors["server-challenge"], challenge.OutputToken);

        var authenticate = await spnego.AuthenticateAsync(challenge.OutputToken!, cancellationToken);
        var result = await server.AcceptAsync(authenticate, cancellationToken);
        Assert.Equal(new Identity(User, Domain), result.Identity);
        Assert.Equal(client.SessionKey, result.SessionKey);
        Assert.Equal(Vectors["server-final"], result.OutputToken);
        Assert.Equal(ServerName, client.Session!.TargetInfo.NetBiosComputerName);
        await spnego.CompleteAsync(result.OutputToken, cancellationToken);
        await Assert.ThrowsAnyAsync<AuthenticationException>(() => server.AcceptAsync(authenticate, cancellationToken).AsTask());

        var clonedChallenge = await server.Clone().AcceptAsync(initial, cancellationToken);
        Assert.Equal(Vectors["server-challenge"], clonedChallenge.OutputToken);
    }

    [Theory]
    [InlineData("key-exchange")]
    [InlineData("base-key")]
    public static async Task SpnegoClientHandshakeMatchesGoVectorsAsync(string prefix)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = CreateClient();
        var spnego = new SpnegoInitiator(client);
        Assert.Equal(Vectors[prefix + "-negotiate"], await spnego.NegotiateAsync(cancellationToken));
        Assert.Equal(Vectors[prefix + "-authenticate"], await spnego.AuthenticateAsync(Vectors[prefix + "-challenge"], cancellationToken));
        Assert.Equal(Vectors[prefix + "-session"], spnego.SessionKey);
        uint sequence = 1;
        Assert.Equal(Vectors[prefix + "-signature"], client.Session!.Sign("signed-message"u8, ref sequence));
        Assert.Equal(2u, sequence);
        await spnego.CompleteAsync(Vectors["server-final"], cancellationToken);
    }

    [Fact]
    public static async Task RawNtlmAcceptsNtHashCredentialsAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = CreateClient(ntHash: NtlmCrypto.ComputeNtHash(Encoding.Unicode.GetBytes(Password)));
        var server = CreateServer().Clone();
        var challenge = await server.AcceptAsync(await client.NegotiateAsync(cancellationToken), cancellationToken);
        var authenticate = await client.AuthenticateAsync(challenge.OutputToken!, cancellationToken);
        Assert.True(client.Session!.TargetInfo is { NetBiosComputerName: ServerName, NetBiosDomainName: ServerName }, "raw NTLM target info includes both NetBIOS names");

        var result = await server.AcceptAsync(authenticate, cancellationToken);
        Assert.Equal(client.SessionKey, result.SessionKey);
        Assert.Null(result.OutputToken);
        await client.CompleteAsync(default, cancellationToken);
    }

    [Fact]
    public static async Task RawNtlmPreservesSupplementaryAccountAndHostCharactersAsync()
    {
        // Account fields, challenge names and password text all use UTF-16LE code units.
        const string unicodeUser = "user𐐨";
        const string unicodeDomain = "domain📁";
        const string unicodePassword = "test-key🙂";
        const string unicodeHost = "host𐀀";

        var cancellationToken = TestContext.Current.CancellationToken;
        var credentials = new MemoryCredentials();
        credentials.Add(unicodeDomain, unicodeUser, unicodePassword);

        var server = new NtlmServer(credentials, unicodeHost);
        using var client = new NtlmInitiator(unicodeUser, unicodePassword, unicodeDomain);
        var challenge = await server.AcceptAsync(await client.NegotiateAsync(cancellationToken), cancellationToken);
        var result = await server.AcceptAsync(await client.AuthenticateAsync(challenge.OutputToken!, cancellationToken), cancellationToken);
        Assert.Equal(new Identity(unicodeUser, unicodeDomain), result.Identity);
        Assert.Equal(unicodeHost, client.Session!.TargetInfo.NetBiosComputerName);
        Assert.Equal(client.SessionKey, result.SessionKey);
    }

    [Theory]
    [InlineData(User, "incorrect")]
    [InlineData("unknown", Password)]
    public static async Task SpnegoRejectsInvalidCredentialsAsync(string user, string password)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var server = CreateServer();
        using var client = CreateClient(password, user);
        var spnego = new SpnegoInitiator(client);
        var challenge = await server.AcceptAsync(await spnego.NegotiateAsync(cancellationToken), cancellationToken);
        var authenticate = await spnego.AuthenticateAsync(challenge.OutputToken!, cancellationToken);
        await Assert.ThrowsAnyAsync<LogonFailedException>(() => server.AcceptAsync(authenticate, cancellationToken).AsTask());
    }

    [Fact]
    public static async Task ServerCanRetryAfterInvalidAuthenticationMessagesAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var server = CreateServer();
        using var client = CreateClient();
        var challenge = await server.AcceptAsync(await client.NegotiateAsync(cancellationToken), cancellationToken);
        var authenticate = await client.AuthenticateAsync(challenge.OutputToken!, cancellationToken);
        var tamperedAuthenticate = authenticate.ToArray();
        tamperedAuthenticate[72] ^= 0x80;
        await Assert.ThrowsAnyAsync<LogonFailedException>(() => server.AcceptAsync(tamperedAuthenticate, cancellationToken).AsTask());
        tamperedAuthenticate = authenticate.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(tamperedAuthenticate.AsSpan(40), uint.MaxValue);
        await Assert.ThrowsAnyAsync<AuthenticationException>(() => server.AcceptAsync(tamperedAuthenticate, cancellationToken).AsTask());

        var retry = await server.AcceptAsync(authenticate, cancellationToken);
        Assert.Equal(client.SessionKey, retry.SessionKey);
    }

    [Fact]
    public static async Task SpnegoRejectsMalformedAndUnsupportedInitialTokensAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var server = CreateServer();
        await Assert.ThrowsAnyAsync<AuthenticationException>(() => server.AcceptAsync(new byte[] { 0x60, 0x89, 0xFF, 0xFF }, cancellationToken).AsTask());

        using var client = CreateClient();
        var wrongMechanism = SpnegoToken.EncodeInitial([SpnegoToken.KerberosOid, SpnegoToken.NtlmOid], await client.NegotiateAsync(cancellationToken));
        await Assert.ThrowsAnyAsync<AuthenticationException>(() => server.AcceptAsync(wrongMechanism, cancellationToken).AsTask());
    }

    [Fact]
    public static async Task CredentialsCopyKeysAndMatchUsernameCaseAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var credentials = new MemoryCredentials();
        var suppliedKey = Vectors["response-key"].ToArray();
        credentials.AddKey(Domain, User, suppliedKey);
        Array.Clear(suppliedKey);

        var storedKey = await credentials.LookupNtOwfV2Async(Domain, User, cancellationToken);
        Assert.NotNull(storedKey);
        Assert.Equal(Vectors["response-key"].AsSpan(), storedKey.GetValueOrDefault().Span);
        Assert.Null(await credentials.LookupNtOwfV2Async(Domain, User.ToUpperInvariant(), cancellationToken));
    }

    [Fact]
    public static async Task ServerHonorsCancellationBeforeHandshakeAsync()
    {
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        var server = CreateServer();
        using var client = CreateClient();
        var spnego = new SpnegoInitiator(client);
        var initial = await spnego.NegotiateAsync(TestContext.Current.CancellationToken);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => server.AcceptAsync(initial, cancellation.Token).AsTask());
    }

    [Fact]
    public static async Task GuestAuthenticationReturnsIdentityWithoutSessionKeyAsync()
    {
        var guest = await GuestAuthentication.CreateFactory()().AcceptAsync(ReadOnlyMemory<byte>.Empty, TestContext.Current.CancellationToken);
        Assert.Equal(new AcceptResult(identity: new Identity("guest")), guest);
    }

    private static NtlmServer CreateServer()
    {
        var credentials = new MemoryCredentials();
        credentials.Add(Domain, User, Password);
        return new NtlmServer(credentials, ServerName, FillServerEntropy);
    }

    private static NtlmInitiator CreateClient(string password = Password, string user = User, byte[]? ntHash = null)
    {
        var entropy = Convert.FromHexString("11223344556677880102030405060708090a0b0c0d0e0f10");
        var offset = 0;
        return new NtlmInitiator(user, password, Domain, Workstation, TargetSpn, ntHash, new FixedClock(), destination =>
        {
            entropy.AsSpan(offset, destination.Length).CopyTo(destination);
            offset += destination.Length;
        });
    }

    private static void FillServerEntropy(Span<byte> destination) => Convert.FromHexString("0123456789abcdef").CopyTo(destination);

    private sealed class FixedClock : TimeProvider
    {
        public FixedClock()
        {
        }

        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromFileTime(133485408000000000);
    }
}
