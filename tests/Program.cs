using System.Text.Json.Nodes;
using ParadiseVPN.Core.Models;
using ParadiseVPN.Core.Vpn;
using System.Net;
using System.Text;
using ParadiseVPN.Core.Networking;
using ParadiseVPN.Core.Security;

var isolatedData = Directory.CreateTempSubdirectory("paradise-checks-");
Environment.SetEnvironmentVariable("XDG_DATA_HOME", isolatedData.FullName);
AppDomain.CurrentDomain.ProcessExit += (_, _) => isolatedData.Delete(recursive: true);
Environment.SetEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS", null);
var responseStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
var releaseResponse = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
using var handler = new Fixture(async request =>
{
    var route = request.RequestUri!.AbsolutePath;
    if (route.EndsWith("/logout"))
        return new HttpResponseMessage(HttpStatusCode.OK);
    if (route.EndsWith("/login"))
    {
        responseStarted.SetResult();
        await releaseResponse.Task;
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"access_token":"fixture","refresh_token":"fixture"}""")
        };
    }
    return new HttpResponseMessage(HttpStatusCode.OK)
    {
        Content = new ByteArrayContent(Encoding.UTF8.GetBytes(new string('x', 9 * 1024 * 1024)))
    };
});
using var http = new HttpClient(handler) { BaseAddress = new Uri("https://fixture.invalid/") };
var client = new CabinetApiClient(new TokenVault(), http);
var login = client.LoginAsync("fixture@example.invalid", "fixture");
await responseStarted.Task;
await client.LogoutAsync();
releaseResponse.SetResult();
try
{
    await login;
    throw new InvalidOperationException("Stale login succeeded after logout.");
}
catch (OperationCanceledException) { }
if (client.HasStoredSession)
    throw new InvalidOperationException("Logout left a session active.");

var refreshStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
var releaseRefresh = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
using var refreshHandler = new Fixture(async request =>
{
    var route = request.RequestUri!.AbsolutePath;
    if (route.EndsWith("/login"))
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"access_token":"initial","refresh_token":"initial-refresh"}""")
        };
    if (route.EndsWith("/refresh"))
    {
        refreshStarted.SetResult();
        await releaseRefresh.Task;
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"access_token":"stale","refresh_token":"stale-refresh"}""")
        };
    }
    return new HttpResponseMessage(route.EndsWith("/logout") ? HttpStatusCode.OK : HttpStatusCode.Unauthorized);
});
using var refreshHttp = new HttpClient(refreshHandler) { BaseAddress = new Uri("https://fixture.invalid/") };
var refreshClient = new CabinetApiClient(new TokenVault(), refreshHttp);
await refreshClient.LoginAsync("fixture@example.invalid", "fixture");
var getProfile = refreshClient.GetMeAsync();
await refreshStarted.Task;
await refreshClient.LogoutAsync();
releaseRefresh.SetResult();
try
{
    await getProfile;
    throw new InvalidOperationException("Stale refresh succeeded after logout.");
}
catch (OperationCanceledException) { }
if (refreshClient.HasStoredSession)
    throw new InvalidOperationException("Stale refresh restored a logged-out session.");

var subscriptions = new SubscriptionClient(new HwidProvider(), http);
try
{
    await subscriptions.GetXrayJsonAsync(new Uri("https://fixture.invalid/subscription"));
    throw new InvalidOperationException("Over-limit HTTP body was accepted.");
}
catch (InvalidDataException) { }
Console.WriteLine("Session generation and HTTP response limit verified.");

const string profile = """
    {
      "remarks": "Test",
      "dns": {"servers": ["1.1.1.1"]},
      "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "test.example", "port": 443}]}}],
      "routing": {
        "balancers": [{"tag": "default", "selector": ["p"]}],
        "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "default"}]
      }
    }
    """;
var builder = new XrayConfigBuilder();
var location = builder.ParseLocations(profile).Single();
var baseline = JsonNode.Parse(builder.Build(profile, location))!;
var filtered = JsonNode.Parse(builder.Build(profile, location, DnsProfile.Automatic,
    ApplicationRoutingMode.DirectBlockList, null, blockAdsAndTrackers: true))!;
var rules = filtered["routing"]!["rules"]!.AsArray();
var block = filtered["outbounds"]!.AsArray().Last()!;
if (rules.Count != 2 || rules[0]!["domain"]![0]!.GetValue<string>() != "geosite:category-ads-all" ||
    block["protocol"]!.GetValue<string>() != "blackhole" ||
    !JsonNode.DeepEquals(block["tag"], rules[0]!["outboundTag"]) ||
    block["tag"]!.GetValue<string>().StartsWith("p", StringComparison.Ordinal) ||
    !JsonNode.DeepEquals(baseline["routing"]!["rules"]![0], rules[1]) ||
    !JsonNode.DeepEquals(baseline["routing"]!["balancers"], filtered["routing"]!["balancers"]) ||
    !JsonNode.DeepEquals(baseline["dns"], filtered["dns"]))
    throw new InvalidOperationException("Ad blocking changed provider routing or joined a balancer.");
Console.WriteLine("Ad blocking rule and provider profile preservation verified.");
var mixedSelectors = profile.Replace("[\"p\"]", "[\"absent\", \"p\"]");
var mixedLocation = builder.ParseLocations(mixedSelectors).Single();
if (!XrayConfigBuilder.UsesBalancer(builder.Build(mixedSelectors, mixedLocation)) ||
    XrayConfigBuilder.UsesBalancer("{}"))
    throw new InvalidOperationException("Provider balancer detection failed.");
Console.WriteLine("A profile can match any one of its balancer selectors.");

var tlsProfile = profile.Replace("\"protocol\": \"vless\",", "\"protocol\": \"vless\", \"streamSettings\": {\"security\":\"tls\"},");
var tlsLocation = builder.ParseLocations(tlsProfile).Single();
var fragment = FragmentationOptions.Create(true, "1-3", "100-200", "10-20");
var generated = JsonNode.Parse(builder.Build(tlsProfile, tlsLocation, DnsProfile.Automatic,
    ApplicationRoutingMode.DirectBlockList, null, fragmentation: fragment))!;
var mask = generated["outbounds"]![0]!["streamSettings"]!["finalmask"]!["tcp"]![0]!;
if (mask["type"]!.GetValue<string>() != "fragment" ||
    mask["settings"]!["packets"]!.GetValue<string>() != "1-3" ||
    !JsonNode.DeepEquals(generated["routing"], baseline["routing"]) ||
    FragmentationOptions.Create(true, "tlshello", "0-200", "10-20") is not null)
    throw new InvalidOperationException("Fragmentation changed the provider routing or mishandled transport settings.");
Console.WriteLine("Fragmentation and original provider routing verified.");

await SessionRefreshChecks.RunAsync();
await RegressionChecks.RunAsync();

sealed class Fixture(Func<HttpRequestMessage, Task<HttpResponseMessage>> respond) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => respond(request);
}
