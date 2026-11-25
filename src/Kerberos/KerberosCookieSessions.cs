using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Smb.Kerberos;

public sealed record KerberosCookieOptions
{
    public string Path { get; init; } = "/";
    public string? Domain { get; init; }
    public TimeSpan MaxAge { get; init; } = TimeSpan.FromDays(30);
    public TimeSpan MinAge { get; init; }
    public bool Secure { get; init; } = true;
    public bool HttpOnly { get; init; } = true;
    public string? SameSite { get; init; } = "Lax";
    public int MaxLength { get; init; } = 4096;
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>Stores verified HTTP Kerberos sessions in cookies compatible with Gorilla sessions.</summary>
public sealed class KerberosCookieSessions : IKerberosHttpSessions
{
    private readonly string name;
    private readonly KerberosCookieOptions options;
    private readonly KeyPair[] keys;
    private readonly long maxAge;
    private readonly long minAge;

    /// <summary>Keys are supplied as authentication and optional AES encryption pairs, current keys first.</summary>
    /// <remarks>Use a random authentication key of at least 32 bytes. Use a separate encryption key to keep identity attributes confidential.</remarks>
    public KerberosCookieSessions(string name, params byte[]?[] keyPairs)
        : this(name, new KerberosCookieOptions(), keyPairs) { }

    public KerberosCookieSessions(string name, KerberosCookieOptions options, params byte[]?[] keyPairs)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keyPairs);
        if (name.Any(c => !char.IsAsciiLetterOrDigit(c) && !"!#$%&'*+-.^_`~".Contains(c)))
            throw new ArgumentException("Invalid Kerberos session cookie name.", nameof(name));
        ArgumentNullException.ThrowIfNull(options.Path);
        if (options.Path.Length > 0 && (options.Path[0] != '/' || options.Path.Any(c => c is < ' ' or >= '\u007f' or ';' or ',')))
            throw new ArgumentException("Invalid Kerberos session cookie path.", nameof(options));
        if (options.Domain is { } domain &&
            (domain.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-')) ||
             Uri.CheckHostName(domain.TrimStart('.')) is not (UriHostNameType.Dns or UriHostNameType.IPv4)))
            throw new ArgumentException("Invalid Kerberos session cookie domain.", nameof(options));
        if (options.SameSite is not (null or "Lax" or "Strict" or "None") || options.SameSite == "None" && !options.Secure)
            throw new ArgumentException("Invalid Kerberos session SameSite setting.", nameof(options));
        if (options.MaxLength < 0 || options.MinAge < TimeSpan.Zero || options.MaxAge < TimeSpan.Zero ||
            options.MaxAge > TimeSpan.Zero && options.MinAge > options.MaxAge)
            throw new ArgumentOutOfRangeException(nameof(options));
        ArgumentNullException.ThrowIfNull(options.TimeProvider);
        if (keyPairs.Length == 0)
            throw new ArgumentException("At least one session authentication key is required.", nameof(keyPairs));

        keys = new KeyPair[(keyPairs.Length + 1) / 2];
        for (int i = 0; i < keys.Length; i++)
        {
            byte[]? authentication = keyPairs[i * 2];
            byte[]? encryption = i * 2 + 1 < keyPairs.Length ? keyPairs[i * 2 + 1] : null;
            if (authentication is null or { Length: 0 })
                throw new ArgumentException("Each Kerberos session key pair requires an authentication key.", nameof(keyPairs));
            if (encryption is not (null or { Length: 16 or 24 or 32 }))
                throw new ArgumentException("Kerberos session encryption keys must be 16, 24 or 32 bytes.", nameof(keyPairs));
            keys[i] = new(authentication.ToArray(), encryption?.ToArray());
        }

        this.name = name;
        this.options = options;
        maxAge = options.MaxAge.Ticks / TimeSpan.TicksPerSecond;
        minAge = options.MinAge.Ticks / TimeSpan.TicksPerSecond;
    }

    public ValueTask<KerberosIdentity?> FindAsync(HttpListenerRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string? cookie = request.Cookies[name]?.Value;
        if (cookie is null)
            return ValueTask.FromResult<KerberosIdentity?>(null);

        DateTimeOffset now = options.TimeProvider.GetUtcNow();
        try
        {
            byte[]? encoded = DecodeCookie(cookie, now);
            if (encoded is not { Length: > 0 })
                return ValueTask.FromResult<KerberosIdentity?>(null);
            try
            {
                KerberosCredentials credentials = KerberosCredentials.DecodeGoGob(encoded);
                return ValueTask.FromResult(credentials.Authenticated && credentials.ValidUntil > now
                    ? KerberosIdentity.FromCredentials(credentials)
                    : null);
            }
            finally { CryptographicOperations.ZeroMemory(encoded); }
        }
        catch (Exception exception) when (exception is FormatException or CryptographicException or OverflowException
            or JsonException or ArgumentOutOfRangeException)
        {
            return ValueTask.FromResult<KerberosIdentity?>(null);
        }
    }

    public ValueTask StoreAsync(HttpListenerContext context, KerberosIdentity identity, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(identity);
        DateTimeOffset now = options.TimeProvider.GetUtcNow();
        if (identity.Credentials is not { Authenticated: true, HasPassword: false, HasKeytab: false } credentials)
            throw new InvalidOperationException("A verified Kerberos identity is required to create a session cookie.");

        // Gorilla's CookieStore.New checks the incoming cookie before saving the new session.
        if (context.Request.Cookies[name]?.Value is { } existing &&
            DecodeCookie(existing, now) is { } previous)
            CryptographicOperations.ZeroMemory(previous);

        byte[] encoded = credentials.EncodeGoGob();
        string value;
        try { value = EncodeCookie(encoded, now); }
        finally { CryptographicOperations.ZeroMemory(encoded); }
        var header = new StringBuilder(name).Append('=').Append(value);
        if (options.Path.Length > 0)
            header.Append("; Path=").Append(options.Path);
        if (options.Domain is not null)
            header.Append("; Domain=").Append(options.Domain.TrimStart('.'));
        if (maxAge > 0)
        {
            header.Append("; Expires=").Append(now.AddSeconds(maxAge).ToString("R", CultureInfo.InvariantCulture));
            header.Append("; Max-Age=").Append(maxAge.ToString(CultureInfo.InvariantCulture));
        }
        if (options.HttpOnly)
            header.Append("; HttpOnly");
        if (options.Secure)
            header.Append("; Secure");
        if (options.SameSite is not null)
            header.Append("; SameSite=").Append(options.SameSite);
        context.Response.AppendHeader("Set-Cookie", header.ToString());
        return ValueTask.CompletedTask;
    }

    private string EncodeCookie(ReadOnlySpan<byte> credentials, DateTimeOffset now)
    {
        byte[] data = GoCredentialGob.EncodeSessionCredentials(credentials);
        try
        {
            KeyPair key = keys[0];
            string payload;
            if (key.Encryption is not null)
            {
                byte[] encrypted = new byte[16 + data.Length];
                RandomNumberGenerator.Fill(encrypted.AsSpan(0, 16));
                data.CopyTo(encrypted.AsSpan(16));
                ApplyCtr(key.Encryption, encrypted);
                payload = EncodeBase64(encrypted);
            }
            else
            {
                payload = EncodeBase64(data);
            }

            string timestamp = now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
            byte[] signed = Encoding.ASCII.GetBytes(name + "|" + timestamp + "|" + payload);
            int nameLength = name.Length + 1;
            int messageLength = signed.Length - nameLength;
            byte[] message = new byte[messageLength + 1 + 32];
            signed.AsSpan(nameLength).CopyTo(message);
            message[messageLength] = (byte)'|';
            HMACSHA256.HashData(key.Authentication, signed, message.AsSpan(messageLength + 1));
            string value = EncodeBase64(message);
            CheckLength(value);
            return value;
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    private byte[]? DecodeCookie(string value, DateTimeOffset now)
    {
        CheckLength(value);
        byte[] message = DecodeBase64(value);
        int separator = message.AsSpan().IndexOf((byte)'|');
        int macOffset = message.Length - 32;
        if (separator <= 0 || macOffset <= separator + 1 || message[macOffset - 1] != (byte)'|')
            throw new FormatException("Invalid Kerberos session cookie envelope.");

        byte[] signed = new byte[name.Length + macOffset];
        Encoding.ASCII.GetBytes(name, signed);
        signed[name.Length] = (byte)'|';
        message.AsSpan(0, macOffset - 1).CopyTo(signed.AsSpan(name.Length + 1));
        Span<byte> expected = stackalloc byte[32];
        foreach (KeyPair key in keys)
        {
            HMACSHA256.HashData(key.Authentication, signed, expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, message.AsSpan(macOffset)))
                continue;
            try { return DecodePayload(message, separator, macOffset, key, now); }
            catch (Exception exception) when (exception is FormatException or OverflowException or ArgumentOutOfRangeException)
            {
                // The same authentication key can be used with multiple encryption keys during rotation.
            }
        }
        throw new FormatException("Invalid Kerberos session cookie.");
    }

    private byte[]? DecodePayload(byte[] message, int separator, int macOffset, KeyPair key, DateTimeOffset now)
    {
        long current = now.ToUnixTimeSeconds();
        if (!long.TryParse(Encoding.ASCII.GetString(message, 0, separator), NumberStyles.AllowLeadingSign,
                CultureInfo.InvariantCulture, out long timestamp) ||
            minAge != 0 && timestamp > current - minAge || maxAge != 0 && timestamp < current - maxAge)
            throw new FormatException("Invalid Kerberos session cookie timestamp.");
        byte[] data = DecodeBase64(Encoding.ASCII.GetString(message, separator + 1, macOffset - separator - 2));
        try
        {
            if (key.Encryption is null)
                return GoCredentialGob.DecodeSessionCredentials(data);
            if (data.Length <= 16)
                throw new FormatException("Invalid Kerberos session cookie ciphertext.");
            ApplyCtr(key.Encryption, data);
            return GoCredentialGob.DecodeSessionCredentials(data.AsMemory(16));
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    private void CheckLength(string value)
    {
        if (options.MaxLength != 0 && value.Length > options.MaxLength)
            throw new FormatException("Kerberos session cookie exceeds the configured size.");
    }

    private static string EncodeBase64(ReadOnlySpan<byte> value)
        => Convert.ToBase64String(value).Replace('+', '-').Replace('/', '_');

    private static byte[] DecodeBase64(string value)
    {
        if (value.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '=' or '\n' or '\r')))
            throw new FormatException("Invalid URL-safe Base64 in Kerberos session cookie.");
        return Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/'));
    }

    private static void ApplyCtr(byte[] encryptionKey, Span<byte> value)
    {
        using Aes aes = Aes.Create();
        aes.Key = encryptionKey;
        Span<byte> counter = stackalloc byte[16];
        value[..16].CopyTo(counter);
        Span<byte> keyStream = stackalloc byte[16];
        Span<byte> remaining = value[16..];
        while (!remaining.IsEmpty)
        {
            aes.EncryptEcb(counter, keyStream, PaddingMode.None);
            int count = Math.Min(remaining.Length, keyStream.Length);
            for (int i = 0; i < count; i++)
                remaining[i] ^= keyStream[i];
            remaining = remaining[count..];
            for (int i = counter.Length - 1; i >= 0 && ++counter[i] == 0; i--) { }
        }
        CryptographicOperations.ZeroMemory(keyStream);
    }

    private sealed record KeyPair(byte[] Authentication, byte[]? Encryption);
}
