using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

/// JSON files in the layout npm and `JSON.stringify(value, null, 2)` write.
public static class Json
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        IndentSize = 2,
        NewLine = "\n",
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static JsonNode Read(string path) => JsonNode.Parse(File.ReadAllText(path))!;

    public static JsonObject ReadObject(string path) => Read(path).AsObject();

    public static string Format(JsonNode node, bool indented = true) =>
        indented ? node.ToJsonString(Options) : node.ToJsonString(new JsonSerializerOptions { Encoder = Options.Encoder });

    public static void Write(string path, JsonNode node) => File.WriteAllText(path, Format(node) + "\n");
}
