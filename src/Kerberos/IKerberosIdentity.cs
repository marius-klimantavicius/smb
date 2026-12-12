using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace Smb.Kerberos;

/// <summary>Mutable identity metadata and authorization attributes for a Kerberos credential.</summary>
public interface IKerberosIdentity
{
    string Username { get; set; }
    string Realm { get; set; }
    string DisplayName { get; set; }
    bool Human { get; set; }
    DateTimeOffset AuthTime { get; set; }
    bool Authenticated { get; set; }

    /// <summary>The exact session identifier text.</summary>
    string SessionIdText { get; }

    /// <summary>The names of all authorization attributes, including disabled ones.</summary>
    IReadOnlyCollection<string> AuthorizationAttributes { get; }

    /// <summary>A read-only view of the application attributes as JSON values.</summary>
    IReadOnlyDictionary<string, JsonElement> Attributes { get; }

    void AddAuthorizationAttribute(string name);
    bool RemoveAuthorizationAttribute(string name);
    bool IsAuthorized(string name);

    /// <summary>Checks if the supplied clock, or the system clock, is past the identity's expiry time.</summary>
    bool IsExpired(TimeProvider? clock = null);

    /// <summary>Stores an application attribute as JSON.</summary>
    [RequiresDynamicCode("Use SetAttributes with source-generated JSON values for Native AOT.")]
    [RequiresUnreferencedCode("Use SetAttributes with source-generated JSON values when trimming.")]
    void SetAttribute<T>(string name, T value);

    void SetAttributes(IReadOnlyDictionary<string, JsonElement>? values);
    bool RemoveAttribute(string name);

    /// <summary>Encodes the identity metadata as Go gob, with password and keytab presence flags.</summary>
    byte[] EncodeGoGob();

    /// <summary>Replaces the identity metadata from a Go gob snapshot and retains local credentials.</summary>
    void LoadGoGob(ReadOnlyMemory<byte> encoded);
}
