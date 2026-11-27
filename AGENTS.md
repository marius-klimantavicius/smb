# C# style

- Name private instance fields `_camelCase`.
- Use explicit constructors for classes, structs, and records. Name parameters `camelCase`, including in named arguments.
- Keep `Deconstruct` only when a call site uses it. Name its output parameters `camelCase`.
- Within a type, put delegate declarations first, followed by constants, static readonly fields, private fields, internal and public fields, private properties, internal and public properties, constructors, public methods, internal methods, private methods, and nested types.
- Preserve initialization dependencies and native memory layout when arranging members.
