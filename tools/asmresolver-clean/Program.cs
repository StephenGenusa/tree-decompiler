// Pure-static .NET assembly cleaner powered by AsmResolver.DotNet (zero target code execution).
// Usage: asmresolver-clean <input.dll> <output.dll>
// Normalizes unprintable/invalid obfuscated identifiers and strips SuppressIldasmAttribute
// across .NET Framework and modern .NET 6-10 assemblies.
using System.Collections.Generic;
using System.IO;
using AsmResolver;
using AsmResolver.DotNet;

namespace AsmResolverClean;

internal static class Program
{
    private static readonly HashSet<string> CSharpKeywords = new()
    {
        "abstract", "as", "base", "bool", "break", "byte", "case", "catch", "char", "checked",
        "class", "const", "continue", "decimal", "default", "delegate", "do", "double", "else",
        "enum", "event", "explicit", "extern", "false", "finally", "fixed", "float", "for",
        "foreach", "goto", "if", "implicit", "in", "int", "interface", "internal", "is", "lock",
        "long", "namespace", "new", "null", "object", "operator", "out", "override", "params",
        "private", "protected", "public", "readonly", "ref", "return", "sbyte", "sealed", "short",
        "sizeof", "stackalloc", "static", "string", "struct", "switch", "this", "throw", "true",
        "try", "typeof", "uint", "ulong", "unchecked", "unsafe", "ushort", "using", "virtual",
        "void", "volatile", "while"
    };

    private static bool IsValidIdentifier(string? name, bool allowDots = false, bool allowGenerics = true)
    {
        if (string.IsNullOrEmpty(name))
            return false;
        if (!allowDots && CSharpKeywords.Contains(name))
            return false;
        // Preserve standard C# compiler-generated names like <Module>, <Main>$, <>c__DisplayClass0_0
        if (name == "<Module>" || name.StartsWith("<>", StringComparison.Ordinal))
            return true;

        char first = name[0];
        if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_'))
            return false;

        foreach (char c in name)
        {
            bool ok = (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '_'
                || (allowDots && c == '.')
                || (allowGenerics && c == '`');
            if (!ok)
                return false;
        }
        return true;
    }

    private static int StripSuppressIldasm(IList<CustomAttribute> attrs)
    {
        int removed = 0;
        for (int i = attrs.Count - 1; i >= 0; i--)
        {
            string? fullName = attrs[i].Constructor?.DeclaringType?.FullName;
            if (fullName == "System.Runtime.CompilerServices.SuppressIldasmAttribute")
            {
                attrs.RemoveAt(i);
                removed++;
            }
        }
        return removed;
    }

    private static int Main(string[] args)
    {
        if (args.Length != 2)
        {
            Console.Error.WriteLine("usage: asmresolver-clean <input.dll> <output.dll>");
            return 2;
        }

        string inputPath = args[0];
        string outputPath = args[1];
        if (!File.Exists(inputPath))
        {
            Console.Error.WriteLine($"error: input file not found: {inputPath}");
            return 1;
        }

        ModuleDefinition module = ModuleDefinition.FromFile(inputPath);

        int removedAttrs = StripSuppressIldasm(module.CustomAttributes);
        if (module.Assembly != null)
            removedAttrs += StripSuppressIldasm(module.Assembly.CustomAttributes);

        int renamedTypes = 0, renamedMethods = 0, renamedFields = 0, renamedProps = 0, renamedEvents = 0, renamedParams = 0;
        var nsMap = new Dictionary<string, string>();

        foreach (TypeDefinition type in module.GetAllTypes())
        {
            if (type.IsModuleType)
                continue;

            string? ns = type.Namespace?.Value;
            if (!string.IsNullOrEmpty(ns) && !IsValidIdentifier(ns, allowDots: true, allowGenerics: false))
            {
                if (!nsMap.TryGetValue(ns, out string? mapped))
                {
                    mapped = $"Ns_{nsMap.Count + 1:D4}";
                    nsMap[ns] = mapped;
                }
                type.Namespace = new Utf8String(mapped);
            }

            if (!IsValidIdentifier(type.Name?.Value, allowDots: false, allowGenerics: true))
            {
                renamedTypes++;
                string suffix = type.GenericParameters.Count > 0 ? $"`{type.GenericParameters.Count}" : "";
                type.Name = new Utf8String($"Type_{renamedTypes:D4}{suffix}");
            }

            foreach (FieldDefinition field in type.Fields)
            {
                if (field.IsSpecialName || field.IsRuntimeSpecialName)
                    continue;
                if (!IsValidIdentifier(field.Name?.Value, allowDots: false, allowGenerics: false))
                {
                    renamedFields++;
                    field.Name = new Utf8String($"field_{renamedFields:D4}");
                }
            }

            foreach (MethodDefinition method in type.Methods)
            {
                if (!method.IsConstructor && !method.IsSpecialName && !method.IsRuntimeSpecialName && !method.IsVirtual)
                {
                    if (!IsValidIdentifier(method.Name?.Value, allowDots: false, allowGenerics: false))
                    {
                        renamedMethods++;
                        method.Name = new Utf8String($"Method_{renamedMethods:D4}");
                    }
                }

                for (int i = 0; i < method.ParameterDefinitions.Count; i++)
                {
                    var pdef = method.ParameterDefinitions[i];
                    if (pdef.Sequence == 0)
                        continue; // return parameter
                    if (!string.IsNullOrEmpty(pdef.Name?.Value) && !IsValidIdentifier(pdef.Name.Value, allowDots: false, allowGenerics: false))
                    {
                        renamedParams++;
                        pdef.Name = new Utf8String($"arg_{pdef.Sequence}");
                    }
                }
            }

            foreach (PropertyDefinition prop in type.Properties)
            {
                if (prop.IsSpecialName || prop.IsRuntimeSpecialName)
                    continue;
                if (!IsValidIdentifier(prop.Name?.Value, allowDots: false, allowGenerics: false))
                {
                    renamedProps++;
                    prop.Name = new Utf8String($"Prop_{renamedProps:D4}");
                }
            }

            foreach (EventDefinition ev in type.Events)
            {
                if (ev.IsSpecialName || ev.IsRuntimeSpecialName)
                    continue;
                if (!IsValidIdentifier(ev.Name?.Value, allowDots: false, allowGenerics: false))
                {
                    renamedEvents++;
                    ev.Name = new Utf8String($"Event_{renamedEvents:D4}");
                }
            }
        }

        string? outDir = Path.GetDirectoryName(Path.GetFullPath(outputPath));
        if (!string.IsNullOrEmpty(outDir))
            Directory.CreateDirectory(outDir);

        module.Write(outputPath);

        int totalRenamed = renamedTypes + renamedMethods + renamedFields + renamedProps + renamedEvents + renamedParams;
        Console.WriteLine(
            $"asmresolver-clean: renamed {totalRenamed} identifiers " +
            $"(types={renamedTypes}, methods={renamedMethods}, fields={renamedFields}, props={renamedProps}, events={renamedEvents}, params={renamedParams}), " +
            $"removed {removedAttrs} anti-ildasm attrs"
        );
        return 0;
    }
}
