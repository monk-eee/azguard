using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;

const string DefaultScope = "https://storage.azure.com/.default";

static JsonElement DecodeJwtPart(string segment)
{
    var normalized = segment.Replace('-', '+').Replace('_', '/');
    var pad = (4 - (normalized.Length % 4)) % 4;
    if (pad > 0)
    {
        normalized += new string('=', pad);
    }

    var bytes = Convert.FromBase64String(normalized);
    using var doc = JsonDocument.Parse(bytes);
    if (doc.RootElement.ValueKind != JsonValueKind.Object)
    {
        throw new InvalidOperationException("JWT segment did not decode to a JSON object");
    }

    return doc.RootElement.Clone();
}

static string Sanitize(string text)
{
    var secret = Environment.GetEnvironmentVariable("IDENTITY_HEADER");
    return string.IsNullOrEmpty(secret) ? text : text.Replace(secret, "<redacted>", StringComparison.Ordinal);
}

var scope = Environment.GetEnvironmentVariable("AZUNIVERSE_SCOPE");
if (string.IsNullOrWhiteSpace(scope))
{
    scope = DefaultScope;
}

try
{
    var credential = new DefaultAzureCredential();
    var accessToken = await credential.GetTokenAsync(
        new TokenRequestContext(new[] { scope }),
        CancellationToken.None);

    var parts = accessToken.Token.Split('.');
    if (parts.Length != 3)
    {
        throw new InvalidOperationException($"Expected 3-segment JWT, got {parts.Length} segment(s)");
    }

    var header = DecodeJwtPart(parts[0]);
    var claims = DecodeJwtPart(parts[1]);
    var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(accessToken.Token));
    var tokenSha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();

    var payload = new Dictionary<string, object?>
    {
        ["ok"] = true,
        ["sdk"] = "dotnet",
        ["scope"] = scope,
        ["token_sha256"] = tokenSha256,
        ["header"] = header,
        ["claims"] = claims,
        ["expires_on"] = accessToken.ExpiresOn.ToUnixTimeSeconds(),
    };
    Console.WriteLine(JsonSerializer.Serialize(payload));
    return 0;
}
catch (Exception ex)
{
    var payload = new Dictionary<string, object?>
    {
        ["ok"] = false,
        ["sdk"] = "dotnet",
        ["scope"] = scope,
        ["error_type"] = ex.GetType().FullName ?? ex.GetType().Name,
        ["error"] = Sanitize(ex.Message),
    };
    Console.WriteLine(JsonSerializer.Serialize(payload));
    return 1;
}
