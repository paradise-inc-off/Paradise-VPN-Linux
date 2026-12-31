using System.Net;
using System.Text.Json;
using ParadiseVPN.App.ViewModels;
using ParadiseVPN.Core.Networking;
using ParadiseVPN.Core.Security;

internal static class SessionRefreshChecks
{
    public static async Task RunAsync()
    {
        await TestRefreshResponsesAsync();
        await TestCancellationAsync();
        await TestAccountRestoreAsync();
        Console.WriteLine("Session renewal, cancellation and account restore verified.");
    }

    private static async Task TestRefreshResponsesAsync()
    {
        var attempt = 0;
        var currentAccess = "";
        var pauseRefresh = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var refreshStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var http = Client(async request =>
        {
            var route = request.RequestUri!.AbsolutePath;
            if (route.EndsWith("/login")) return Json("""{"access_token":"original","refresh_token":"keep-refresh"}""");
            if (route.EndsWith("/refresh"))
            {
                var token = request.Headers.Authorization;
                using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync());
                var expected = attempt < 4 ? "keep-refresh" : "rotated-refresh";
                Check(token?.Scheme == "Bearer" && token.Parameter == expected &&
                    body.RootElement.GetProperty("refresh_token").GetString() == expected, "Refresh authentication");
                switch (++attempt)
                {
                    case 1: return Json("""{"detail":"unavailable"}""", HttpStatusCode.ServiceUnavailable);
                    case 2: return Json("<html>Gateway denied</html>", HttpStatusCode.Forbidden);
                    case 3:
                        refreshStarted.SetResult();
                        await pauseRefresh.Task;
                        currentAccess = "access-only";
                        return Json("""{"data":{"access_token":"access-only"}}""");
                    case 4:
                        currentAccess = "rotated";
                        return Json("""{"access_token":"rotated","refresh_token":"rotated-refresh"}""");
                    default:
                        return Json("""{"detail":"Refresh token expired"}""", HttpStatusCode.Unauthorized);
                }
            }
            return request.Headers.Authorization?.Parameter == currentAccess
                ? Json("""{"id":123}""") : Json("{}", HttpStatusCode.Unauthorized);
        });
        var client = new CabinetApiClient(new TokenVault(), http);
        await client.LoginAsync("fixture@example.invalid", "test");
        await ExpectStatusAsync(client.GetMeAsync(), HttpStatusCode.ServiceUnavailable);
        Check(client.HasStoredSession, "Temporary server failure cleared the session");
        await ExpectStatusAsync(client.GetMeAsync(), HttpStatusCode.Forbidden);
        Check(client.HasStoredSession, "Gateway block cleared the session");

        var first = client.GetMeAsync();
        await refreshStarted.Task.WaitAsync(TimeSpan.FromSeconds(3));
        var second = client.GetMeAsync();
        pauseRefresh.SetResult();
        await Task.WhenAll(first, second);
        Check(attempt == 3 && first.Result.Id == 123 && second.Result.Id == 123, "Concurrent refresh or access-only response");

        currentAccess = "";
        Check((await client.GetMeAsync()).Id == 123 && attempt == 4, "Refresh with a retained token");
        currentAccess = "";
        await ExpectStatusAsync(client.GetMeAsync(), HttpStatusCode.Unauthorized);
        Check(!client.HasStoredSession && attempt == 5, "Expired refresh token should end the session");
    }

    private static async Task TestCancellationAsync()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        using var http = Client(async request =>
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/login"))
                return Json("""{"access_token":"before","refresh_token":"before-refresh"}""");
            if (request.RequestUri.AbsolutePath.EndsWith("/refresh"))
            {
                ++calls;
                started.SetResult();
                await release.Task;
                return Json("""{"access_token":"after","refresh_token":"after-refresh"}""");
            }
            return request.Headers.Authorization?.Parameter == "after"
                ? Json("""{"id":123}""") : Json("{}", HttpStatusCode.Unauthorized);
        });
        var vault = new TokenVault();
        var client = new CabinetApiClient(vault, http);
        await client.LoginAsync("fixture@example.invalid", "test");
        using var canceled = new CancellationTokenSource();
        var request = client.GetMeAsync(canceled.Token);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(3));
        canceled.Cancel();
        release.SetResult();
        try
        {
            await request;
            throw new InvalidOperationException("Canceled request retried after token refresh.");
        }
        catch (OperationCanceledException) when (canceled.IsCancellationRequested) { }
        Check(vault.Load()?.RefreshToken == "after-refresh", "Canceled request lost the rotated token");
        Check((await client.GetMeAsync()).Id == 123 && calls == 1, "Request after canceled refresh");
    }

    private static async Task TestAccountRestoreAsync()
    {
        var unauthorizedProfile = false;
        var expired = false;
        using var http = Client(request =>
        {
            var route = request.RequestUri!.AbsolutePath;
            var response = route switch
            {
                "/cabinet/auth/email/login" => Json("""{"access_token":"initial","refresh_token":"fixture-refresh"}"""),
                "/cabinet/auth/me" when unauthorizedProfile => Json("""{"detail":"Access denied"}""", HttpStatusCode.Unauthorized),
                "/cabinet/auth/me" => Json("""{"id":123}"""),
                "/cabinet/auth/refresh" when expired => Json("""{"detail":"Expired refresh token"}""", HttpStatusCode.Forbidden),
                "/cabinet/auth/refresh" => Json("""{"access_token":"updated"}"""),
                _ => Json("{}")
            };
            return Task.FromResult(response);
        });
        await using var vm = new MainViewModel(new ParadiseVPN.Core.Vpn.XrayTransport(), http, null);
        vm.AutoCheckUpdates = false;
        await vm.LoginAsync("fixture@example.invalid", "test");
        Check(vm.IsAuthenticated, "Login fixture");
        unauthorizedProfile = true;
        await vm.InitializeAsync();
        Check(vm.IsAuthenticated, "A second 401 from the profile endpoint cleared the restored session");
        expired = true;
        await vm.BackgroundRefreshAsync();
        Check(!vm.IsAuthenticated && vm.HasError, "A revoked session should return to sign-in");
    }

    private static HttpClient Client(Func<HttpRequestMessage, Task<HttpResponseMessage>> respond) =>
        new(new Fixture(respond)) { BaseAddress = new Uri("https://fixture.invalid/") };

    private static HttpResponseMessage Json(string payload, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(payload) };

    private static async Task ExpectStatusAsync(Task request, HttpStatusCode status)
    {
        try { await request; }
        catch (CabinetApiException exception) when (exception.StatusCode == status) { return; }
        throw new InvalidOperationException($"Expected HTTP {(int)status}.");
    }

    private static void Check(bool success, string scenario)
    {
        if (!success) throw new InvalidOperationException(scenario);
    }
}
