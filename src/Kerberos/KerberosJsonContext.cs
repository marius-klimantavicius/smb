using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Smb.Kerberos;

[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata)]
[JsonSerializable(typeof(ActiveDirectoryCredentials))]
[JsonSerializable(typeof(KerberosCredentials.CredentialSnapshot))]
[JsonSerializable(typeof(JsonNode))]
[JsonSerializable(typeof(KerberosConfiguration))]
[JsonSerializable(typeof(IEnumerable<KerberosTicketTimes>))]
[JsonSerializable(typeof(IReadOnlyList<int>))]
[JsonSerializable(typeof(IReadOnlyList<EncryptionType>))]
[JsonSerializable(typeof(Dictionary<string, string>))]
// Concrete application attribute types available without reflection.
[JsonSerializable(typeof(bool[]))]
[JsonSerializable(typeof(int[]))]
[JsonSerializable(typeof(byte[]))]
[JsonSerializable(typeof(long))]
[JsonSerializable(typeof(ulong))]
[JsonSerializable(typeof(double))]
[JsonSerializable(typeof(ReadOnlyMemory<byte>))]
internal sealed partial class KerberosJsonContext : JsonSerializerContext;
