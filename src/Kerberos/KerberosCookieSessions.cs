using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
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

/// <summary>Stores Kerberos credentials and application byte values in cookies compatible with Gorilla sessions.</summary>
public sealed class KerberosCookieSessions : IKerberosHttpSessionStore
{
    private readonly string _name;
    private readonly KerberosCookieOptions _options;
    private readonly KeyPair[] _keys;
    private readonly long _maxAge;
    private readonly long _minAge;
    private readonly ConditionalWeakTable<HttpListenerContext, PendingCookie> _pendingCookies = new ConditionalWeakTable<HttpListenerContext, PendingCookie>();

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

        _keys = new KeyPair[(keyPairs.Length + 1) / 2];
        for (var i = 0; i < _keys.Length; i++)
        {
            var authentication = keyPairs[i * 2];
            var encryption = i * 2 + 1 < keyPairs.Length ? keyPairs[i * 2 + 1] : null;
            if (authentication is null or { Length: 0 })
                throw new ArgumentException("Each Kerberos session key pair requires an authentication key.", nameof(keyPairs));
            if (encryption is not (null or { Length: 16 or 24 or 32 }))
                throw new ArgumentException("Kerberos session encryption keys must be 16, 24 or 32 bytes.", nameof(keyPairs));
            _keys[i] = new KeyPair(authentication.ToArray(), encryption?.ToArray());
        }

        _name = name;
        _options = options;
        _maxAge = options.MaxAge.Ticks / TimeSpan.TicksPerSecond;
        _minAge = options.MinAge.Ticks / TimeSpan.TicksPerSecond;
    }

    public async ValueTask<KerberosIdentity?> FindAsync(HttpListenerRequest request, CancellationToken cancellationToken)
    {
        try
        {
            var identity = await KerberosHttpSessionIdentity.FindAsync(this, request, cancellationToken)
                .ConfigureAwait(false);
            return identity is not null && identity.ValidUntil > _options.TimeProvider.GetUtcNow() ? identity : null;
        }
        catch (Exception exception) when (exception is FormatException or CryptographicException or OverflowException
            or JsonException or ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    public ValueTask StoreAsync(HttpListenerContext context, KerberosIdentity identity, CancellationToken cancellationToken)
        => KerberosHttpSessionIdentity.StoreAsync(this, context, identity, cancellationToken);

    /// <inheritdoc />
    /// <remarks>Reads the cookie supplied with the current request.</remarks>
    /// <exception cref="FormatException">The incoming cookie is invalid or outside its configured age limits.</exception>
    public ValueTask<byte[]?> GetAsync(HttpListenerRequest request, string key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(key);
        if (request.Cookies[_name]?.Value is not { } cookie)
            return ValueTask.FromResult<byte[]?>(null);

        var values = DecodeCookie(cookie, _options.TimeProvider.GetUtcNow());
        values.Remove(key, out var value);
        ClearValues(values);
        return ValueTask.FromResult(value);
    }

    /// <inheritdoc />
    /// <remarks>Call before sending the response headers. Multiple writes accumulate in the response cookie.</remarks>
    /// <exception cref="FormatException">The incoming cookie is invalid or the updated cookie exceeds the configured size.</exception>
    public ValueTask SetAsync(HttpListenerContext context, string key, ReadOnlyMemory<byte> value,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(key);

        var pending = _pendingCookies.GetValue(context, static _ => new PendingCookie());
        lock (pending)
        {
            var now = _options.TimeProvider.GetUtcNow();
            var previous = pending.Value ?? context.Request.Cookies[_name]?.Value;
            var values = previous is null
                ? new Dictionary<string, byte[]>(StringComparer.Ordinal)
                : DecodeCookie(previous, now, validateAge: pending.Value is null);
            try
            {
                if (values.Remove(key, out var replaced))
                    CryptographicOperations.ZeroMemory(replaced);
                values.Add(key, value.ToArray());
                var encoded = EncodeCookie(values, now);
                var header = CreateHeader(encoded, now);
                UpdateHeader(context.Response, pending.Header, header);
                pending.Value = encoded;
                pending.Header = header;
            }
            finally { ClearValues(values); }
        }
        return ValueTask.CompletedTask;
    }

    private string CreateHeader(string value, DateTimeOffset now)
    {
        var header = new StringBuilder(_name).Append('=').Append(value);
        if (_options.Path.Length > 0)
            header.Append("; Path=").Append(_options.Path);
        if (_options.Domain is not null)
            header.Append("; Domain=").Append(_options.Domain.TrimStart('.'));
        if (_maxAge > 0)
        {
            header.Append("; Expires=").Append(now.AddSeconds(_maxAge).ToString("R", CultureInfo.InvariantCulture));
            header.Append("; Max-Age=").Append(_maxAge.ToString(CultureInfo.InvariantCulture));
        }
        if (_options.HttpOnly)
            header.Append("; HttpOnly");
        if (_options.Secure)
            header.Append("; Secure");
        if (_options.SameSite is not null)
            header.Append("; SameSite=").Append(_options.SameSite);
        return header.ToString();
    }

    private static void UpdateHeader(HttpListenerResponse response, string? previous, string header)
    {
        // Successive writes in one response replace this store's header and preserve other cookies.
        const string setCookie = "Set-Cookie";
        if (previous is not null && response.Headers.GetValues(setCookie) is { } headers)
        {
            var index = Array.IndexOf(headers, previous);
            if (index >= 0)
            {
                headers[index] = header;
                response.Headers.Remove(setCookie);
                foreach (var value in headers)
                    response.AppendHeader(setCookie, value);
                return;
            }
        }
        response.AppendHeader(setCookie, header);
    }

    private static void ClearValues(Dictionary<string, byte[]> values)
    {
        foreach (var value in values.Values)
            CryptographicOperations.ZeroMemory(value);
    }

    private string EncodeCookie(Dictionary<string, byte[]> values, DateTimeOffset now)
    {
        var data = GoCredentialGob.EncodeSessionValues(values);
        try
        {
            var key = _keys[0];
            string payload;
            if (key.Encryption is not null)
            {
                var encrypted = new byte[16 + data.Length];
                RandomNumberGenerator.Fill(encrypted.AsSpan(0, 16));
                data.CopyTo(encrypted.AsSpan(16));
                ApplyCtr(key.Encryption, encrypted);
                payload = EncodeBase64(encrypted);
            }
            else
            {
                payload = EncodeBase64(data);
            }

            var timestamp = now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
            var signed = Encoding.ASCII.GetBytes(_name + "|" + timestamp + "|" + payload);
            var nameLength = _name.Length + 1;
            var messageLength = signed.Length - nameLength;
            var message = new byte[messageLength + 1 + 32];
            signed.AsSpan(nameLength).CopyTo(message);
            message[messageLength] = (byte)'|';
            HMACSHA256.HashData(key.Authentication, signed, message.AsSpan(messageLength + 1));
            var value = EncodeBase64(message);
            CheckLength(value);
            return value;
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    private Dictionary<string, byte[]> DecodeCookie(string value, DateTimeOffset now, bool validateAge = true)
    {
        CheckLength(value);
        var message = DecodeBase64(value);
        var separator = message.AsSpan().IndexOf((byte)'|');
        var macOffset = message.Length - 32;
        if (separator <= 0 || macOffset <= separator + 1 || message[macOffset - 1] != (byte)'|')
            throw new FormatException("Invalid Kerberos session cookie envelope.");

        var signed = new byte[_name.Length + macOffset];
        Encoding.ASCII.GetBytes(_name, signed);
        signed[_name.Length] = (byte)'|';
        message.AsSpan(0, macOffset - 1).CopyTo(signed.AsSpan(_name.Length + 1));
        Span<byte> expected = stackalloc byte[32];
        foreach (var key in _keys)
        {
            HMACSHA256.HashData(key.Authentication, signed, expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, message.AsSpan(macOffset)))
                continue;
            try { return DecodePayload(message, separator, macOffset, key, now, validateAge); }
            catch (Exception exception) when (exception is FormatException or OverflowException or ArgumentOutOfRangeException)
            {
                // The same authentication key can be used with multiple encryption keys during rotation.
            }
        }
        throw new FormatException("Invalid Kerberos session cookie.");
    }

    private Dictionary<string, byte[]> DecodePayload(byte[] message, int separator, int macOffset,
        KeyPair key, DateTimeOffset now, bool validateAge)
    {
        var current = now.ToUnixTimeSeconds();
        if (!long.TryParse(Encoding.ASCII.GetString(message, 0, separator), NumberStyles.AllowLeadingSign,
                CultureInfo.InvariantCulture, out var timestamp) ||
            validateAge && (_minAge != 0 && timestamp > current - _minAge || _maxAge != 0 && timestamp < current - _maxAge))
            throw new FormatException("Invalid Kerberos session cookie timestamp.");
        var data = DecodeBase64(Encoding.ASCII.GetString(message, separator + 1, macOffset - separator - 2));
        try
        {
            if (key.Encryption is null)
                return GoCredentialGob.DecodeSessionValues(data);
            if (data.Length <= 16)
                throw new FormatException("Invalid Kerberos session cookie ciphertext.");
            ApplyCtr(key.Encryption, data);
            return GoCredentialGob.DecodeSessionValues(data.AsMemory(16));
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    private void CheckLength(string value)
    {
        if (_options.MaxLength != 0 && value.Length > _options.MaxLength)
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
        using var aes = Aes.Create();
        aes.Key = encryptionKey;
        Span<byte> counter = stackalloc byte[16];
        value[..16].CopyTo(counter);
        Span<byte> keyStream = stackalloc byte[16];
        var remaining = value[16..];
        while (!remaining.IsEmpty)
        {
            aes.EncryptEcb(counter, keyStream, PaddingMode.None);
            var count = Math.Min(remaining.Length, keyStream.Length);
            for (var i = 0; i < count; i++)
                remaining[i] ^= keyStream[i];
            remaining = remaining[count..];
            for (var i = counter.Length - 1; i >= 0 && ++counter[i] == 0; i--) { }
        }
        CryptographicOperations.ZeroMemory(keyStream);
    }

    private sealed record KeyPair
    {
        public byte[] Authentication { get; init; }
        public byte[]? Encryption { get; init; }

        public KeyPair(byte[] Authentication, byte[]? Encryption)
        {
            this.Authentication = Authentication;
            this.Encryption = Encryption;
        }

        public void Deconstruct(out byte[] Authentication, out byte[]? Encryption)
        {
            Authentication = this.Authentication;
            Encryption = this.Encryption;
        }
    }

    private sealed class PendingCookie
    {
        public string? Value { get; set; }
        public string? Header { get; set; }
    }
}
