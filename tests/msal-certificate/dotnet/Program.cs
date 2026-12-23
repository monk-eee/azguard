// Sign in with MSAL.NET and Azure.Identity. Started by run.py.
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;
using Microsoft.Identity.Client;

static string Env(string name) =>
    Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"{name} is not set");

static JsonElement Claims(string token)
{
    var part = token.Split('.')[1].Replace('-', '+').Replace('_', '/');
    part = part.PadRight(part.Length + (4 - part.Length % 4) % 4, '=');
    return JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(part))).RootElement;
}

static string Expect(string name, AuthenticationResult result, string app)
{
    var claims = Claims(result.AccessToken);
    if (claims.GetProperty("azp").GetString() != app)
    {
        throw new InvalidOperationException($"{name}: {claims}");
    }
    Console.WriteLine($"ok   MSAL.NET {typeof(AuthenticationResult).Assembly.GetName().Version}: {name}");
    return claims.GetProperty("oid").GetString()!;
}

const string Redirect = "http://localhost:3000/callback";
var authority = $"{Env("AUTHORITY")}/{Env("TENANT")}";
using var certificate = X509Certificate2.CreateFromPemFile(Env("CERTIFICATE"), Env("KEY"));
using var browser = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });

async Task Check(
    string kind,
    string appId,
    string api,
    Func<ConfidentialClientApplicationBuilder, ConfidentialClientApplicationBuilder> credential)
{
    var app = credential(ConfidentialClientApplicationBuilder.Create(appId)
        .WithAuthority(authority, validateAuthority: false)
        .WithInstanceDiscovery(false)
        .WithRedirectUri(Redirect)).Build();
    string[] scopes = [$"{api}/access"];
    var url = await app.GetAuthorizationRequestUrl(scopes)
        .WithLoginHint("alice@contoso.local")
        .WithExtraQueryParameters(new Dictionary<string, (string value, bool includeInCacheKey)>
        {
            ["prompt"] = ("none", false),
        })
        .WithPkce(out var verifier)
        .ExecuteAsync();
    using var reply = await browser.GetAsync(url);
    var query = reply.Headers.Location?.Query
        ?? throw new InvalidOperationException($"{reply.StatusCode}: {await reply.Content.ReadAsStringAsync()}");
    var code = query.TrimStart('?').Split('&').Select(pair => pair.Split('=', 2))
        .First(pair => pair[0] == "code")[1];

    var first = await app.AcquireTokenByAuthorizationCode(scopes, Uri.UnescapeDataString(code))
        .WithPkceCodeVerifier(verifier).ExecuteAsync();
    var user = Expect($"{kind}, authorization code", first, appId);

    var renewed = await app.AcquireTokenSilent(scopes, first.Account).WithForceRefresh(true).ExecuteAsync();
    if (renewed.AccessToken == first.AccessToken || Expect($"{kind}, refresh token", renewed, appId) != user)
    {
        throw new InvalidOperationException("the token was not renewed for the same user");
    }

    var onBehalf = await app.AcquireTokenOnBehalfOf(["api://orders/read"], new UserAssertion(renewed.AccessToken))
        .ExecuteAsync();
    if (Expect($"{kind}, on behalf of", onBehalf, appId) != user)
    {
        throw new InvalidOperationException("on behalf of returned another user");
    }
    Expect($"{kind}, client credentials", await app.AcquireTokenForClient(["api://orders/.default"]).ExecuteAsync(), appId);
}

await Check("certificate", Env("WEB"), "api://web", builder => builder.WithCertificate(certificate));
await Check("workload identity", Env("WORKLOAD"), "api://workload",
    builder => builder.WithClientAssertion(
        (AssertionRequestOptions _) => Task.FromResult(Env("WORKLOAD_ASSERTION"))));

var azure = new ClientCertificateCredential(Env("TENANT"), Env("WEB"), certificate, new ClientCertificateCredentialOptions
{
    AuthorityHost = new Uri(Env("AUTHORITY")),
    DisableInstanceDiscovery = true,
});
var token = await azure.GetTokenAsync(new TokenRequestContext(["api://orders/.default"]));
if (Claims(token.Token).GetProperty("azp").GetString() != Env("WEB"))
{
    throw new InvalidOperationException("ClientCertificateCredential returned a token for another app");
}
Console.WriteLine($"ok   Azure.Identity {typeof(ClientCertificateCredential).Assembly.GetName().Version}: ClientCertificateCredential");
