using System.Buffers.Binary;
using System.Text;
using Smb.Authentication;

const string User = "alice";
const string Password = "lab-SMBv2-password";
const string Domain = "TEST-LOCAL";
const string ServerName = "TEST";
const string Workstation = "SYNTHETIC";
const string TargetSpn = "cifs/test.invalid";

var vectors = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "port-auth-vectors.txt"))
    .Select(line => line.Split(' ', 2))
    .ToDictionary(values => values[0], values => Convert.FromHexString(values[1]), StringComparer.Ordinal);

Equal(Convert.FromHexString("31d6cfe0d16ae931b73c59d7e0c089c0"), NtlmCrypto.ComputeNtHash([]), "MD4 of empty string");
Equal(Convert.FromHexString("a448017aaf21d8525fc10ae87aa6729d"), NtlmCrypto.ComputeNtHash("abc"u8), "MD4 of abc");
Equal(Convert.FromHexString("043f8582f241db351ce627e153e7f0e4"),
    NtlmCrypto.ComputeNtHash("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"u8), "MD4 two-block padding");
Equal(Convert.FromHexString("e33b4ddc9c38f2199c3e7b164fcc0536"),
    NtlmCrypto.ComputeNtHash("12345678901234567890123456789012345678901234567890123456789012345678901234567890"u8),
    "MD4 multiple blocks");
Equal(vectors["response-key"], NtlmServer.ComputeResponseKey(Password, User, Domain), "Go server response key");
Require(NtlmServer.ComputeResponseKey(Password, "alıce", Domain).AsSpan().SequenceEqual(vectors["response-key"]),
    "public response key for dotless i must match the pinned Go alice fixture");
Require(NtlmServer.ComputeResponseKey(Password, "ıpek", Domain)
    .AsSpan().SequenceEqual(NtlmServer.ComputeResponseKey(Password, "Ipek", Domain)),
    "Go uppercases both usernames to IPEK for derivation");

var scalars = new StringBuilder();
char[] encodedScalar = new char[2];
for (int codePoint = 0; codePoint <= 0x10FFFF; codePoint++)
{
    if (Rune.TryCreate(codePoint, out Rune scalar))
        scalars.Append(encodedScalar, 0, scalar.EncodeToUtf16(encodedScalar));
}
byte[] upperBytes = Encoding.UTF8.GetBytes(GoUppercase.ToUpper(scalars.ToString()));
Require(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(upperBytes)) ==
    "E53032F7945C39D39DF0F06015707FCF9F669DC42B5B7CAA31F07080E176A017",
    "Go Unicode 15 uppercase mapping");

var credentials = new MemoryCredentials();
credentials.Add(Domain, User, Password);
var server = new NtlmServer(credentials, ServerName, FillServerEntropy);
using var client = CreateClient();
var spnego = new SpnegoInitiator(client);
byte[] initial = spnego.Negotiate();
AcceptResult challenge = await server.AcceptAsync(initial);
Require(challenge.Identity is null && challenge.SessionKey is null, "challenge is not an authenticated result");
Equal(vectors["server-challenge"], challenge.OutputToken!, "Go server challenge");
byte[] authenticate = spnego.Authenticate(challenge.OutputToken!);
AcceptResult result = await server.AcceptAsync(authenticate);
Require(result.Identity == new Identity(User, Domain), "authenticated identity mismatch");
Equal(client.SessionKey!, result.SessionKey!, "round-trip session key");
Equal(vectors["server-final"], result.OutputToken!, "Go server completion");
Require(client.Session!.TargetInfo.NetBiosComputerName == ServerName, "target info not surfaced");
spnego.Complete(result.OutputToken);
await ThrowsAsync<AuthenticationException>(() => server.AcceptAsync(authenticate), "third handshake leg");

foreach (string prefix in new[] { "key-exchange", "base-key" })
{
    using var fixtureClient = CreateClient();
    var fixtureSpnego = new SpnegoInitiator(fixtureClient);
    Equal(vectors[prefix + "-negotiate"], fixtureSpnego.Negotiate(), prefix + " Go client negotiate");
    Equal(vectors[prefix + "-authenticate"], fixtureSpnego.Authenticate(vectors[prefix + "-challenge"]), prefix + " Go client authenticate");
    Equal(vectors[prefix + "-session"], fixtureSpnego.SessionKey!, prefix + " Go client session key");
    uint sequence = 1;
    Equal(vectors[prefix + "-signature"], fixtureClient.Session!.Sign("signed-message"u8, ref sequence)!,
        prefix + " Go NTLM session signature");
    Require(sequence == 2, "NTLM signature sequence did not advance");
    fixtureSpnego.Complete(vectors["server-final"]);
}

using (NtlmInitiator rawClient = CreateClient(ntHash: NtlmCrypto.ComputeNtHash(Encoding.Unicode.GetBytes(Password))))
{
    NtlmServer rawServer = server.Clone();
    AcceptResult rawChallenge = await rawServer.AcceptAsync(rawClient.Negotiate());
    byte[] rawAuthenticate = rawClient.Authenticate(rawChallenge.OutputToken!);
    Require(rawClient.Session!.TargetInfo is { NetBiosComputerName: ServerName, NetBiosDomainName: ServerName },
        "raw NTLM target info includes both NetBIOS names");
    AcceptResult rawResult = await rawServer.AcceptAsync(rawAuthenticate);
    Equal(rawClient.SessionKey!, rawResult.SessionKey!, "raw NTLM key agreement using NT hash credentials");
    Require(rawResult.OutputToken is null, "raw NTLM has no final token");
    rawClient.Complete([]);
}

// Account fields, challenge names and password text all use UTF-16LE code units.
const string unicodeUser = "user𐐨";
const string unicodeDomain = "domain📁";
const string unicodePassword = "test-key🙂";
const string unicodeHost = "host𐀀";
var unicodeCredentials = new MemoryCredentials();
unicodeCredentials.Add(unicodeDomain, unicodeUser, unicodePassword);
var unicodeServer = new NtlmServer(unicodeCredentials, unicodeHost);
using (var unicodeClient = new NtlmInitiator(unicodeUser, unicodePassword, unicodeDomain))
{
    var unicodeChallenge = await unicodeServer.AcceptAsync(unicodeClient.Negotiate());
    var unicodeResult = await unicodeServer.AcceptAsync(unicodeClient.Authenticate(unicodeChallenge.OutputToken!));
    Require(unicodeResult.Identity == new Identity(unicodeUser, unicodeDomain), "supplementary account identity");
    Require(unicodeClient.Session!.TargetInfo.NetBiosComputerName == unicodeHost, "supplementary challenge name");
    Equal(unicodeClient.SessionKey!, unicodeResult.SessionKey!, "supplementary account session");
}

var badServer = server.Clone();
using var badClient = CreateClient("incorrect");
var badSpnego = new SpnegoInitiator(badClient);
AcceptResult badChallenge = await badServer.AcceptAsync(badSpnego.Negotiate());
await ThrowsAsync<LogonFailedException>(
    () => badServer.AcceptAsync(badSpnego.Authenticate(badChallenge.OutputToken!)), "wrong password");

var unknownServer = server.Clone();
using var unknownClient = CreateClient(user: "unknown");
var unknownSpnego = new SpnegoInitiator(unknownClient);
AcceptResult unknownChallenge = await unknownServer.AcceptAsync(unknownSpnego.Negotiate());
await ThrowsAsync<LogonFailedException>(
    () => unknownServer.AcceptAsync(unknownSpnego.Authenticate(unknownChallenge.OutputToken!)), "unknown user");

var tamperedServer = server.Clone();
using var tamperedClient = CreateClient();
AcceptResult tamperChallenge = await tamperedServer.AcceptAsync(tamperedClient.Negotiate());
byte[] tamperAuthenticate = tamperedClient.Authenticate(tamperChallenge.OutputToken!);
byte[] originalAuthenticate = tamperAuthenticate.ToArray();
tamperAuthenticate[72] ^= 0x80;
await ThrowsAsync<LogonFailedException>(() => tamperedServer.AcceptAsync(tamperAuthenticate), "tampered transcript MIC");
tamperAuthenticate = originalAuthenticate.ToArray();
BinaryPrimitives.WriteUInt32LittleEndian(tamperAuthenticate.AsSpan(40), uint.MaxValue);
await ThrowsAsync<AuthenticationException>(() => tamperedServer.AcceptAsync(tamperAuthenticate), "invalid account offset");
AcceptResult retry = await tamperedServer.AcceptAsync(originalAuthenticate);
Equal(retry.SessionKey!, tamperedClient.SessionKey!, "valid retry from the same stage after error");

var malformedServer = server.Clone();
await ThrowsAsync<AuthenticationException>(
    () => malformedServer.AcceptAsync(new byte[] { 0x60, 0x89, 0xFF, 0xFF }), "malformed ASN.1 length");
byte[] wrongMech = SpnegoToken.EncodeInitial([SpnegoToken.KerberosOid, SpnegoToken.NtlmOid],
    SpnegoToken.DecodeInitial(initial).Token);
await ThrowsAsync<AuthenticationException>(() => malformedServer.AcceptAsync(wrongMech), "unsupported optimistic mechanism");

var noCredentials = new MemoryCredentials();
byte[] suppliedKey = vectors["response-key"].ToArray();
noCredentials.AddKey(Domain, User, suppliedKey);
Array.Clear(suppliedKey);
ReadOnlyMemory<byte>? storedKey = await noCredentials.LookupNtOwfV2Async(Domain, User);
Require(storedKey.HasValue, "stored credentials unavailable");
Equal(vectors["response-key"], storedKey.GetValueOrDefault().Span, "credential memory isolation");
Require(await noCredentials.LookupNtOwfV2Async(Domain, User.ToUpperInvariant()) is null, "Go lookup case sensitivity");

using var cancellation = new CancellationTokenSource();
cancellation.Cancel();
await ThrowsAsync<OperationCanceledException>(
    () => malformedServer.AcceptAsync(initial, cancellation.Token), "cancelled before handshake");
AcceptResult guest = await GuestAuthentication.CreateFactory()().AcceptAsync(ReadOnlyMemory<byte>.Empty);
Require(guest == new AcceptResult(Identity: new Identity("guest")), "explicit guest accepts with no session key");

byte[] responseKey = NtlmServer.ComputeResponseKey("pw", "u", "D");
Require(responseKey.Length == 16, "NTLMv2 response key length");
Equal(responseKey, NtlmServer.ComputeResponseKey("pw", "u", "D"), "NTLMv2 response key repeatability");
Require(!responseKey.AsSpan().SequenceEqual(NtlmServer.ComputeResponseKey("other", "u", "D")),
    "NTLMv2 response key must change with the password");

await ProtectionTests.RunAsync();
Console.WriteLine("NTLMv2 and SPNEGO checks passed.");

NtlmInitiator CreateClient(string password = Password, string user = User, byte[]? ntHash = null)
{
    byte[] entropy = Convert.FromHexString("11223344556677880102030405060708090a0b0c0d0e0f10");
    int offset = 0;
    return new NtlmInitiator(user, password, Domain, Workstation, TargetSpn, ntHash, new FixedClock(), destination =>
    {
        entropy.AsSpan(offset, destination.Length).CopyTo(destination);
        offset += destination.Length;
    });
}

static void FillServerEntropy(Span<byte> destination) =>
    Convert.FromHexString("0123456789abcdef").CopyTo(destination);

static void Require(bool condition, string label)
{
    if (!condition)
        throw new Exception(label);
}

static void Equal(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string label)
{
    if (!expected.SequenceEqual(actual))
        throw new Exception($"{label}\nexpected {Convert.ToHexString(expected)}\nactual   {Convert.ToHexString(actual)}");
}

static async ValueTask ThrowsAsync<TException>(Func<ValueTask<AcceptResult>> operation, string label)
    where TException : Exception
{
    try
    {
        await operation();
    }
    catch (TException)
    {
        return;
    }

    throw new Exception($"{label} did not throw {typeof(TException).Name}");
}

sealed class FixedClock : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromFileTime(133485408000000000);
}
