using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Smb.Kerberos;

public sealed record ActiveDirectoryCredentials
{
    public string EffectiveName { get; init; } = string.Empty;
    public string FullName { get; init; } = string.Empty;
    public long UserID { get; init; }
    public long PrimaryGroupID { get; init; }
    public DateTimeOffset LogOnTime { get; init; }
    public DateTimeOffset LogOffTime { get; init; }
    public DateTimeOffset PasswordLastSet { get; init; }
    public IReadOnlyList<string> GroupMembershipSIDs { get; init; } = [];
    public string LogonDomainName { get; init; } = string.Empty;
    public string LogonDomainID { get; init; } = string.Empty;
    public string LogonServer { get; init; } = string.Empty;
}

public sealed class KerberosCredentials : IKerberosIdentity
{
    public const string ActiveDirectoryAttribute = "gokrb5AttributeKeyADCredentials";
    private Dictionary<string, GoCredentialAttribute> _goAttributes = new Dictionary<string, GoCredentialAttribute>(StringComparer.Ordinal);
    private Dictionary<string, JsonElement> _attributes = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
    private Dictionary<string, bool> _authorization = new Dictionary<string, bool>(StringComparer.Ordinal);
    private DateTimeOffset _authTime;
    private DateTimeOffset _validUntil;
    private Keytab? _keytab;
    private string? _password;

    public string Username { get; set; }
    public string DisplayName { get; set; } = string.Empty;
    public string Realm { get; set; }
    public PrincipalName Principal { get; set; }
    public bool Authenticated { get; set; }
    public bool Human { get; set; }

    public DateTimeOffset AuthTime
    {
        get => GoAuthTime?.Timestamp ?? _authTime;
        set
        {
            _authTime = value;
            GoAuthTime = null;
        }
    }

    public DateTimeOffset ValidUntil
    {
        get => GoValidUntil?.Timestamp ?? _validUntil;
        set
        {
            _validUntil = value;
            GoValidUntil = null;
        }
    }

    /// <summary>The session ID as a GUID, or <see cref="Guid.Empty"/> if the text cannot be parsed.</summary>
    public Guid SessionId { get; private set; }

    /// <summary>The exact session ID text stored in the identity metadata.</summary>
    public string SessionIdText { get; private set; }

    public bool HasPassword => !string.IsNullOrEmpty(_password);
    public bool HasKeytab => _keytab?.Entries.Count > 0;
    public IReadOnlyDictionary<string, JsonElement> Attributes => new ReadOnlyDictionary<string, JsonElement>(_attributes);

    /// <summary>The concrete Go values set explicitly or read from a gob snapshot.</summary>
    public IReadOnlyDictionary<string, GoCredentialAttribute> GoAttributes => new ReadOnlyDictionary<string, GoCredentialAttribute>(_goAttributes);

    public IReadOnlyCollection<string> AuthorizationAttributes => _authorization.Keys;
    public IReadOnlyDictionary<string, bool> AuthorizationState => new ReadOnlyDictionary<string, bool>(_authorization);
    internal bool HasAttributeMap { get; private set; }
    internal bool HasGroupMembershipMap { get; private set; }
    internal GoCredentialTime? GoAuthTime { get; private set; }
    internal GoCredentialTime? GoValidUntil { get; private set; }

    internal (string? Password, Keytab? Keytab) Secret => (HasPassword ? _password : null, HasKeytab ? _keytab : null);

    public KerberosCredentials(string username, string realm)
        : this(new PrincipalName(PrincipalNameType.Principal, username), realm) { }

    public KerberosCredentials(PrincipalName principal, string realm)
        : this(principal, realm, new Guid(RandomNumberGenerator.GetBytes(16), bigEndian: true).ToString("D"), hasAttributeMap: true, hasGroupMembershipMap: true)
    {
        DisplayName = Username;
        Human = true;
    }

    internal KerberosCredentials(PrincipalName principal, string realm, string sessionIdText, bool hasAttributeMap, bool hasGroupMembershipMap)
    {
        Username = principal.ToString();
        Realm = realm;
        Principal = principal;
        SessionIdText = sessionIdText;
        SessionId = Guid.TryParse(sessionIdText, out var sessionId) ? sessionId : Guid.Empty;
        HasAttributeMap = hasAttributeMap;
        HasGroupMembershipMap = hasGroupMembershipMap;
    }

    public KerberosCredentials WithPassword(string secret)
    {
        _password = secret;
        _keytab = null;
        return this;
    }

    public KerberosCredentials WithKeytab(Keytab value)
    {
        _keytab = value;
        _password = null;
        return this;
    }

    /// <inheritdoc />
    [RequiresDynamicCode("Use the SetAttribute overload accepting JsonTypeInfo<T> for Native AOT.")]
    [RequiresUnreferencedCode("Use the SetAttribute overload accepting JsonTypeInfo<T> when trimming.")]
    public void SetAttribute<T>(string name, T value)
    {
        var element = JsonSerializer.IsReflectionEnabledByDefault
            ? JsonSerializer.SerializeToElement(value)
            : JsonSerializer.SerializeToElement(value, typeof(T), KerberosJsonContext.Default);
        SetJsonAttribute(name, element);
    }

    /// <summary>Stores an application attribute using the caller's JSON serialization metadata.</summary>
    public void SetAttribute<T>(string name, T value, JsonTypeInfo<T> typeInfo) => SetJsonAttribute(name, JsonSerializer.SerializeToElement(value, typeInfo));

    /// <summary>Sets an application value whose Go interface type must be preserved in gob snapshots.</summary>
    public void SetGoAttribute(string name, GoCredentialAttribute value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (name == ActiveDirectoryAttribute)
            throw new ArgumentException("Use ApplyActiveDirectory for the AD identity attribute.", nameof(name));

        var (snapshot, projection) = GoCredentialGob.SnapshotAttribute(value);
        _attributes[name] = projection;
        _goAttributes[name] = snapshot;
        HasAttributeMap = true;
    }

    /// <summary>Replaces the attributes map. Passing null represents a nil map in snapshots.</summary>
    public void SetAttributes(IReadOnlyDictionary<string, JsonElement>? values)
    {
        var snapshot = values?.Select(pair => new KeyValuePair<string, JsonElement>(pair.Key, pair.Value.Clone())).ToArray() ?? [];
        _attributes.Clear();
        _goAttributes.Clear();
        HasAttributeMap = values is not null;
        foreach (var (name, value) in snapshot)
            _attributes[name] = value;
    }

    public bool RemoveAttribute(string name)
    {
        _goAttributes.Remove(name);
        return _attributes.Remove(name);
    }
    public void AddAuthorizationAttribute(string name)
    {
        _authorization[name] = true;
        HasGroupMembershipMap = true;
    }
    public bool RemoveAuthorizationAttribute(string name) => _authorization.Remove(name);
    public bool IsAuthorized(string name) => _authorization.GetValueOrDefault(name);

    public void SetAuthorizationEnabled(string name, bool enabled)
    {
        if (_authorization.ContainsKey(name))
            _authorization[name] = enabled;
    }

    public bool IsExpired(TimeProvider? clock = null) => ValidUntil != default && (clock ?? TimeProvider.System).GetUtcNow() > ValidUntil;

    public void ApplyActiveDirectory(PacLogonInfo logon)
        => ApplyActiveDirectory(new ActiveDirectoryCredentials
        {
            EffectiveName = logon.EffectiveName,
            FullName = logon.FullName,
            UserID = logon.UserId,
            PrimaryGroupID = logon.PrimaryGroupId,
            LogOnTime = FileTime(logon.LogOnTime),
            LogOffTime = FileTime(logon.LogOffTime),
            PasswordLastSet = FileTime(logon.PasswordLastSet),
            GroupMembershipSIDs = logon.GetGroupSids(),
            LogonDomainName = logon.LogonDomainName,
            LogonDomainID = logon.LogonDomainSid,
            LogonServer = logon.LogonServer,
        });

    public void ApplyActiveDirectory(ActiveDirectoryCredentials logon)
    {
        SetAttribute(ActiveDirectoryAttribute, logon, KerberosJsonContext.Default.ActiveDirectoryCredentials);
        if (logon.FullName.Length != 0)
            DisplayName = logon.FullName;
        if (logon.EffectiveName.Length != 0)
            Username = logon.EffectiveName;

        foreach (var sid in logon.GroupMembershipSIDs)
            AddAuthorizationAttribute(sid);
    }

    public ActiveDirectoryCredentials? GetActiveDirectory() => _attributes.TryGetValue(ActiveDirectoryAttribute, out var value) ? value.Deserialize(KerberosJsonContext.Default.ActiveDirectoryCredentials) : null;

    public byte[] EncodeGoGob() => GoCredentialGob.Encode(this);

    public static KerberosCredentials DecodeGoGob(ReadOnlyMemory<byte> encoded) => GoCredentialGob.Decode(encoded);

    /// <inheritdoc />
    public void LoadGoGob(ReadOnlyMemory<byte> encoded)
    {
        var snapshot = DecodeGoGob(encoded);
        Username = snapshot.Username;
        DisplayName = snapshot.DisplayName;
        Realm = snapshot.Realm;
        Principal = snapshot.Principal;
        Authenticated = snapshot.Authenticated;
        Human = snapshot.Human;
        _authTime = snapshot._authTime;
        _validUntil = snapshot._validUntil;
        SetGoTimes(snapshot.GoAuthTime, snapshot.GoValidUntil);
        SessionId = snapshot.SessionId;
        SessionIdText = snapshot.SessionIdText;
        _attributes = snapshot._attributes;
        _goAttributes = snapshot._goAttributes;
        _authorization = snapshot._authorization;
        HasAttributeMap = snapshot.HasAttributeMap;
        HasGroupMembershipMap = snapshot.HasGroupMembershipMap;
    }

    // Keep the legacy GUID and timestamp fields alongside optional exact metadata.
    public byte[] Encode() => JsonSerializer.SerializeToUtf8Bytes(new CredentialSnapshot(
        Username, DisplayName, Realm, Principal.Type, Principal.Components.ToArray(),
        ValidUntil, Authenticated, Human, AuthTime, SessionId,
        HasAttributeMap ? _attributes : null, HasGroupMembershipMap ? _authorization : null,
        SessionIdText == FormatSessionId(SessionId) ? null : SessionIdText,
        GoAuthTime?.Payload, GoValidUntil?.Payload), KerberosJsonContext.Default.CredentialSnapshot);

    public static KerberosCredentials Decode(ReadOnlySpan<byte> encoded)
    {
        var snapshot = JsonSerializer.Deserialize(encoded, KerberosJsonContext.Default.CredentialSnapshot) ?? throw new FormatException("Kerberos credentials payload is empty.");
        var credentials = new KerberosCredentials(new PrincipalName(snapshot.PrincipalType, snapshot.PrincipalComponents),
            snapshot.Realm, snapshot.SessionIdText ?? FormatSessionId(snapshot.SessionId),
            hasAttributeMap: snapshot.Attributes is not null, hasGroupMembershipMap: snapshot.Authorization is not null)
        {
            Username = snapshot.Username,
            DisplayName = snapshot.DisplayName,
            Authenticated = snapshot.Authenticated,
            Human = snapshot.Human,
            AuthTime = snapshot.AuthTime,
            ValidUntil = snapshot.ValidUntil,
        };
        credentials.SetGoTimes(RestoreGoTime(snapshot.GoAuthTime, snapshot.AuthTime), RestoreGoTime(snapshot.GoValidUntil, snapshot.ValidUntil));
        credentials.SetAttributes(snapshot.Attributes);
        if (snapshot.Authorization is { } groups)
        {
            foreach (var (key, value) in groups)
                credentials._authorization[key] = value;
        }

        return credentials;
    }

    /// <summary>Returns the redacted identity metadata as gokrb5-compatible JSON.</summary>
    public string ToJson() => ToJson(HasKeytab, HasPassword);

    internal void SetJsonAttribute(string name, JsonElement value)
    {
        _attributes[name] = value;
        _goAttributes.Remove(name);
        HasAttributeMap = true;
    }

    internal void SetGoTimes(GoCredentialTime? auth, GoCredentialTime? expiry)
    {
        GoAuthTime = auth;
        GoValidUntil = expiry;
    }

    internal string ToJson(bool hasKeytab, bool hasPassword) => GoJson.SerializeIndented(new JsonObject
    {
        ["Username"] = Username,
        ["DisplayName"] = DisplayName,
        ["Realm"] = Realm,
        ["Keytab"] = hasKeytab,
        ["Password"] = hasPassword,
        ["ValidUntil"] = GoJson.FormatTime(ValidUntil, GoValidUntil),
        ["Authenticated"] = Authenticated,
        ["Human"] = Human,
        ["AuthTime"] = GoJson.FormatTime(AuthTime, GoAuthTime),
        ["SessionID"] = SessionIdText,
    });

    private static string FormatSessionId(Guid sessionId) => sessionId == Guid.Empty ? string.Empty : sessionId.ToString("D");

    private static GoCredentialTime? RestoreGoTime(ReadOnlyMemory<byte>? payload, DateTimeOffset time)
    {
        if (payload is not { } bytes)
            return null;

        var exact = GoCredentialGob.DecodeIdentityTime(bytes);
        return exact.Timestamp is { } projected && projected.EqualsExact(time) ? exact : null;
    }

    private static DateTimeOffset FileTime(long value) => value is >= 0 and <= 2650467743999999999 ? DateTimeOffset.FromFileTime(value).ToUniversalTime() : default;

    internal sealed record CredentialSnapshot
    {
        public string Username { get; init; }
        public string DisplayName { get; init; }
        public string Realm { get; init; }
        public PrincipalNameType PrincipalType { get; init; }
        public string[] PrincipalComponents { get; init; }
        public DateTimeOffset ValidUntil { get; init; }
        public bool Authenticated { get; init; }
        public bool Human { get; init; }
        public DateTimeOffset AuthTime { get; init; }
        public Guid SessionId { get; init; }
        public Dictionary<string, JsonElement>? Attributes { get; init; }
        public Dictionary<string, bool>? Authorization { get; init; }

        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? SessionIdText { get; init; }

        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public ReadOnlyMemory<byte>? GoAuthTime { get; init; }

        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public ReadOnlyMemory<byte>? GoValidUntil { get; init; }

        public CredentialSnapshot(
            string username,
            string displayName,
            string realm,
            PrincipalNameType principalType,
            string[] principalComponents,
            DateTimeOffset validUntil,
            bool authenticated,
            bool human,
            DateTimeOffset authTime,
            Guid sessionId,
            Dictionary<string, JsonElement>? attributes,
            Dictionary<string, bool>? authorization,
            string? sessionIdText,
            ReadOnlyMemory<byte>? goAuthTime,
            ReadOnlyMemory<byte>? goValidUntil)
        {
            Username = username;
            DisplayName = displayName;
            Realm = realm;
            PrincipalType = principalType;
            PrincipalComponents = principalComponents;
            ValidUntil = validUntil;
            Authenticated = authenticated;
            Human = human;
            AuthTime = authTime;
            SessionId = sessionId;
            Attributes = attributes;
            Authorization = authorization;
            SessionIdText = sessionIdText;
            GoAuthTime = goAuthTime;
            GoValidUntil = goValidUntil;
        }
    }
}
