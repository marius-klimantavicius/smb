using System.Reflection;
using System.Security.Cryptography;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Smb.Kerberos;

// Check the existing registry fixture before indexing source positions and metadata.
KerberosIanaTests.Run();
var assembly = typeof(KerberosClient).Assembly;
const BindingFlags flags = BindingFlags.DeclaredOnly | BindingFlags.Public | BindingFlags.NonPublic |
    BindingFlags.Static | BindingFlags.Instance;
var rows = new SortedSet<string>(StringComparer.Ordinal);
foreach (string file in Directory.GetFiles(args.Single(), "*.cs"))
{
    var tree = CSharpSyntaxTree.ParseText(File.ReadAllText(file));
    foreach (var decl in tree.GetRoot().DescendantNodes().OfType<BaseTypeDeclarationSyntax>())
    {
        string name = string.Join("+", decl.AncestorsAndSelf().OfType<BaseTypeDeclarationSyntax>()
            .Reverse().Select(parent => parent.Identifier.ValueText));
        var type = assembly.GetType("Smb.Kerberos." + name, throwOnError: true)!;
        void Emit(string member, bool visible, SyntaxToken token)
        {
            int line = tree.GetLineSpan(token.Span).StartLinePosition.Line + 1;
            rows.Add($"{name.Replace('+', '.')}{member}\t{(type.IsVisible && visible ? "public" : "internal")}\tsrc/Kerberos/{Path.GetFileName(file)}:{line}");
        }
        void Member(SyntaxToken token, string? alias = null, bool? sourcePublic = null)
        {
            string member = alias ?? token.ValueText;
            var matches = type.GetMember(member, flags);
            if (matches.Length == 0) return; // E.g. primary constructor arguments that are not properties.
            static bool Public(MemberInfo m) => m switch
            {
                MethodBase method => method.IsPublic,
                FieldInfo field => field.IsPublic,
                PropertyInfo property => property.GetAccessors().Length > 0,
                _ => false
            };
            if (sourcePublic.HasValue)
                matches = matches.Where(m => Public(m) == sourcePublic.Value).ToArray();
            if (matches.Length == 0) return;
            bool visible = matches.Any(Public);
            Emit("." + (member == ".ctor" ? "ctor" : member), visible, token);
        }
        Emit("", true, decl.Identifier);
        if (decl is EnumDeclarationSyntax enumeration)
            foreach (var value in enumeration.Members) Member(value.Identifier);
        if (decl is not TypeDeclarationSyntax body) continue;
        if (body.ParameterList is not null)
            foreach (var parameter in body.ParameterList.Parameters) Member(parameter.Identifier);
        if (!body.Members.OfType<ConstructorDeclarationSyntax>().Any() || body.ParameterList is not null)
            Member(body.Identifier, ".ctor");
        foreach (var item in body.Members)
        {
            switch (item)
            {
                case PropertyDeclarationSyntax property: Member(property.Identifier); break;
                case FieldDeclarationSyntax field:
                    foreach (var variable in field.Declaration.Variables) Member(variable.Identifier);
                    break;
                case ConstructorDeclarationSyntax constructor: Member(constructor.Identifier, ".ctor", constructor.Modifiers.Any(SyntaxKind.PublicKeyword)); break;
                case MethodDeclarationSyntax method when method.ExplicitInterfaceSpecifier is null:
                    Member(method.Identifier, sourcePublic: method.Modifiers.Any(SyntaxKind.PublicKeyword) ||
                        decl is InterfaceDeclarationSyntax && !method.Modifiers.Any(SyntaxKind.PrivateKeyword));
                    break;
            }
        }
    }
}
// These BCL mappings use the installed runtime metadata as their declaration evidence.
void Framework(Type type, string? name = null)
{
    if (name is not null && !type.GetMember(name, BindingFlags.Public | BindingFlags.Static |
        BindingFlags.Instance).Any())
        throw new MissingMemberException(type.FullName, name);
    string target = type.FullName + (name is null ? "" : "." + name);
    rows.Add($"{target}\tpublic\t{type.Assembly.GetName().Name}::{target}");
}
Framework(typeof(byte[]));
Framework(typeof(string), nameof(string.Concat));
Framework(typeof(byte), nameof(byte.MaxValue));
Framework(typeof(Exception), nameof(Exception.Message));
Framework(typeof(Enumerable), nameof(Enumerable.Any));
Framework(typeof(HMACMD5), nameof(HMACMD5.HashData));
Framework(typeof(Rfc2898DeriveBytes), nameof(Rfc2898DeriveBytes.Pbkdf2));
Framework(typeof(IncrementalHash), nameof(IncrementalHash.CreateHash));
Framework(typeof(IncrementalHash), nameof(IncrementalHash.CreateHMAC));
Framework(typeof(CryptographicOperations), nameof(CryptographicOperations.FixedTimeEquals));
foreach (string row in rows) Console.WriteLine(row);
