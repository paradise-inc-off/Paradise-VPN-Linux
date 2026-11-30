using System.Net;
using System.Text;
using ParadiseVPN.Core.Networking;
using ParadiseVPN.Core.Security;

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

sealed class Fixture(Func<HttpRequestMessage, Task<HttpResponseMessage>> respond) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => respond(request);
}
