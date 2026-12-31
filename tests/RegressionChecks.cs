using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using ParadiseVPN.App;
using ParadiseVPN.App.ViewModels;
using ParadiseVPN.Core.Models;
using ParadiseVPN.Core.Vpn;

internal static class RegressionChecks
{
    private const string Profile = """
    {
      "remarks":"⭐ Auto [sample]",
      "dns":{"tag":"dns_q","servers":["https://1.1.1.2/dns-query"]},
      "inbounds":[{"protocol":"socks","tag":"socks","port":10808}],
      "outbounds":[
        {"protocol":"freedom","tag":"direct"},
        {"protocol":"dns","tag":"dns-out"},
        {"protocol":"blackhole","tag":"block"},
        {"protocol":"vless","tag":"proxy-a","settings":{"vnext":[{"address":"primary.example","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}},
        {"protocol":"vless","tag":"gemini-a","settings":{"vnext":[{"address":"special.example","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}}
      ],
      "routing":{
        "balancers":[{"tag":"GeminiBalancer","selector":["gemini"]},{"tag":"Balancer","selector":["proxy"]}],
        "rules":[
          {"type":"field","inboundTag":["dns_q"],"balancerTag":"Balancer"},
          {"type":"field","port":"53","outboundTag":"dns-out"},
          {"type":"field","protocol":["bittorrent"],"outboundTag":"block"},
          {"type":"field","domain":["domain:google.com","full:other.example"],"balancerTag":"GeminiBalancer"},
          {"type":"field","domain":["domain:ru"],"outboundTag":"direct"},
          {"type":"field","network":"tcp,udp","balancerTag":"Balancer"}
        ]
      }
    }
    """;

    private static void Check(bool success, string message)
    {
        if (!success) throw new InvalidOperationException(message);
    }

    public static async Task RunAsync()
    {
        var builder = new XrayConfigBuilder();
        var auto = builder.ParseLocations(Profile).Single();
        Check(auto.Id == "auto" && auto.DisplayTitle == "Auto" && auto.Note == "sample", "Auto presentation");
        var paths = Enumerable.Range(1, 40).Select(i => "/opt/demo,app;" + i).ToArray();
        var config = builder.Build(Profile, auto, DnsProfile.Automatic, ApplicationRoutingMode.DirectBlockList,
            paths, domainRoutingEnabled: true, domainRoutingWhitelist: true,
            domainRules: ["gemini.google.com", "example.org"], probePorts: [47201, 47203]);
        var rules = JsonNode.Parse(config)!["routing"]!["rules"]!.AsArray();
        Check((string?)rules[0]!["sourcePort"] == "47201,47203" && (string?)rules[0]!["balancerTag"] == "Balancer", "Probe exit");
        var original = JsonNode.Parse(Profile)!["routing"]!["rules"]!;
        for (int i = 0; i < 3; i++)
            Check(JsonNode.DeepEquals(original[i], rules[i + 1]), "Lost DNS or block rule");
        Check((string?)rules[4]!["balancerTag"] == "GeminiBalancer" &&
            rules[4]!["domain"]!.Deserialize<string[]>()!.SequenceEqual(["domain:gemini.google.com"]), "Special route scope");
        Check((string?)rules[5]!["balancerTag"] == "Balancer" && rules[5]!["domain"] != null &&
            rules[6]!["process"]!.Deserialize<string[]>()!.ToHashSet().SetEquals(paths) &&
            (string?)rules[7]!["outboundTag"] == "direct", "Mixed list precedence and size");
        foreach (var appsThroughVpn in new[] { true, false })
        foreach (var sitesThroughVpn in new[] { true, false })
        {
            var mode = appsThroughVpn ? ApplicationRoutingMode.VpnAllowList : ApplicationRoutingMode.DirectBlockList;
            var mixed = builder.Build(Profile, auto, DnsProfile.Automatic, mode, [paths[0]],
                domainRoutingEnabled: true, domainRoutingWhitelist: sitesThroughVpn, domainRules: ["example.org"]);
            var list = JsonNode.Parse(mixed)!["routing"]!["rules"]!.AsArray();
            Check(list[3]!["domain"] != null && (string?)(list[3]!["balancerTag"] ?? list[3]!["outboundTag"]) ==
                (sitesThroughVpn ? "Balancer" : "direct"), "Explicit site must win");
            var app = list.First(r => r!["process"] != null && r["domain"] == null)!;
            Check((string?)(app["balancerTag"] ?? app["outboundTag"]) == (appsThroughVpn ? "Balancer" : "direct"),
                "App route");
            Check((string?)(list.Last()!["balancerTag"] ?? list.Last()!["outboundTag"]) ==
                (sitesThroughVpn || appsThroughVpn ? "direct" : "Balancer"), "Mixed default");
            var empty = builder.Build(Profile, auto, DnsProfile.Automatic, mode, [],
                domainRoutingEnabled: true, domainRoutingWhitelist: sitesThroughVpn, domainRules: []);
            Check(JsonNode.DeepEquals(original, JsonNode.Parse(empty)!["routing"]!["rules"]), "Empty list");
        }
        var manual = JsonNode.Parse(Profile)!;
        manual["remarks"] = "Same";
        manual["routing"] = null;
        manual["outbounds"] = new JsonArray(manual["outbounds"]![3]!.DeepClone());
        var first = manual.ToJsonString();
        var second = first.Replace("primary.example", "second.example");
        var pair = builder.ParseLocations($"[{first},{second}]").ToArray();
        Check(pair.Length == 2 && pair[0].Id != pair[1].Id &&
            builder.ParseLocations(first.Replace("Same", "Renamed")).Single().Id == pair[0].Id, "Stable server identity");
        var regular = builder.Build(first, pair[0], DnsProfile.Automatic, ApplicationRoutingMode.DirectBlockList, [],
            domainRoutingEnabled: true, domainRoutingWhitelist: true, domainRules: ["example.org"], probePorts: [47202]);
        var regularRules = JsonNode.Parse(regular)!["routing"]!["rules"]!;
        Check((string?)regularRules[0]!["outboundTag"] == "proxy-a" &&
            (string?)regularRules[1]!["outboundTag"] == "proxy-a", "Manual whitelist");
        manual["outbounds"]![0]!.AsObject().Remove("tag");
        var anonymous = manual.ToJsonString();
        var tagged = JsonNode.Parse(builder.Build(anonymous, builder.ParseLocations(anonymous).Single(),
            DnsProfile.Automatic, ApplicationRoutingMode.DirectBlockList, [], probePorts: [47202]))!;
        Check((string?)tagged["routing"]!["rules"]![0]!["outboundTag"] == "paradise-proxy" &&
            (string?)tagged["outbounds"]![0]!["tag"] == "paradise-proxy", "Anonymous default proxy");
        Console.WriteLine("Routing, DNS, presentation and stable profile selection verified.");

        using var probe = new ConnectivityProbe();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Check(probe.Ports.Distinct().Count() == 16, "Probe port rotation");
        using var stream = await probe.OpenAsync("lo", new DnsEndPoint("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port), probe.Ports[0], timeout.Token);
        using var peer = await listener.AcceptSocketAsync(timeout.Token);
        Check(((IPEndPoint)peer.RemoteEndPoint!).Port == probe.Ports[0], "Probe source port");
        var attempts = 0;
        using var http = new HttpClient(new Fixture(_ => Task.FromResult(new HttpResponseMessage(
            ++attempts == 2 ? HttpStatusCode.NoContent : HttpStatusCode.Redirect))));
        Check(await ConnectivityProbe.CheckAsync(http, default) && !await ConnectivityProbe.CheckAsync(http, default), "HTTPS fallback");
        using var noDns = new HttpClient(new Fixture(request => request.RequestUri!.HostNameType == UriHostNameType.IPv4
            ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))
            : throw new HttpRequestException("DNS unavailable")));
        Check(await ConnectivityProbe.CheckAsync(noDns, default), "DNS-independent fallback");
        await TestSessionAsync(paths);
    }

    private static async Task TestSessionAsync(string[] paths)
    {
        var late = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var deny = false;
        var delayGift = false;
        var holdFeed = false;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int subscription = 1;
        int userId = 123;
        var requests = new List<string>();
        static HttpResponseMessage Json(string json) => new(HttpStatusCode.OK) { Content = new StringContent(json) };
        using var cabinet = new HttpClient(new Fixture(async request =>
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/gift/sent") && delayGift) await late.Task;
            return Json(path switch
            {
                "/cabinet/auth/email/login" => """{"access_token":"fake","refresh_token":"fake"}""",
                "/cabinet/auth/me" => JsonSerializer.Serialize(new { id = userId, email = "a@example.invalid" }),
                "/cabinet/subscription" => JsonSerializer.Serialize(new { has_subscription = true,
                    subscription = new { id = subscription, subscription_url = $"https://feed.example/{subscription}",
                        is_active = true, device_limit = 5, days_left = 12 } }),
                "/cabinet/gift/sent" => """[{"code":"gift-secret"}]""",
                _ => "{}"
            });
        })) { BaseAddress = new Uri("https://fixture.invalid/") };
        using var feed = new HttpClient(new Fixture(async request =>
        {
            requests.Add(request.RequestUri!.AbsolutePath);
            if (deny) return new HttpResponseMessage(HttpStatusCode.Forbidden);
            if (holdFeed)
            {
                started.TrySetResult();
                await release.Task;
            }
            return Json(Profile.Replace("primary.example", $"node{subscription}.example"));
        }));
        var transport = new FakeTransport();
        ParadiseVPN.Core.Configuration.Preferences.Write("SplitTunnelProcesses", JsonSerializer.Serialize(paths));
        await using var vm = new MainViewModel(transport, cabinet, feed);
        var selected = vm.RunningApplications.Single(app => app.ExecutablePath == paths[32]);
        selected.IsSelected = false;
        selected.IsSelected = true;
        Check(JsonSerializer.Deserialize<string[]>(vm.SplitTunnelProcesses)!.ToHashSet().SetEquals(paths), "Saved paths");
        vm.RefreshRunningApplications();
        Check(vm.RunningApplications.Count(app => app.IsSelected) >= 40, "Saved applications");
        await vm.LoginAsync("a@example.invalid", "test");
        Check(vm.CanUseVpn && vm.Locations.Count == 1, "Login fixture " + vm.ErrorMessage);
        await vm.ToggleConnectionAsync();
        Check(vm.ConnectionState == VpnConnectionState.Connecting && transport.IsRunning, "False connected " + vm.ErrorMessage);
        await vm.ToggleConnectionAsync();
        Check(!transport.IsRunning, "Cancel pending connection");
        holdFeed = true;
        var interrupted = vm.ToggleConnectionAsync();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(3));
        await vm.ToggleConnectionAsync();
        holdFeed = false;
        transport.Healthy = true;
        await vm.ToggleConnectionAsync();
        Check(vm.IsConnected, "Healthy route " + vm.ErrorMessage);
        release.SetResult();
        await interrupted;
        Check(vm.IsConnected && transport.IsRunning, "Stale request disturbed the new tunnel");
        var count = requests.Count;
        await vm.ApplyRoutingAsync();
        Check(requests.Count > count && vm.IsConnected, "Stale profile on reapply");
        transport.Reject = true;
        await vm.ApplyRoutingAsync();
        Check(vm.IsConnected && vm.HasError, "Rejected replacement stopped the current tunnel");
        transport.Reject = false;
        subscription++;
        await vm.BackgroundRefreshAsync();
        Check(!transport.IsRunning, "Subscription rotation");
        await vm.ToggleConnectionAsync();
        Check(vm.IsConnected && requests.Last() == "/2" && transport.Config.Contains("node2.example"), "Wrong feed after rotation");
        deny = true;
        await vm.ApplyRoutingAsync();
        Check(!transport.IsRunning && vm.Locations.Count == 0 && !vm.CanUseVpn, "Revoked profile");
        deny = false;
        await vm.RefreshAsync();
        Check(vm.CanUseVpn && vm.Locations.Count == 1, "Restored access");
        await vm.SetGiftTabAsync("my_gifts");
        Check(vm.MyGifts.Count == 1 && UiSnapshot.State(vm, false, false, "").Contains("gift-secret"), "Gift fixture");
        delayGift = true;
        var pending = vm.LoadMyGiftsAsync();
        await vm.LogoutAsync();
        Check(!vm.IsAuthenticated && vm.MyGifts.Count == 0 && !vm.IsGiftMyGiftsTab, "Logout state");
        userId++;
        await vm.LoginAsync("b@example.invalid", "test");
        late.SetResult();
        await pending;
        Check(vm.IsAuthenticated && vm.MyGifts.Count == 0 && !vm.IsGiftMyGiftsTab &&
            !UiSnapshot.State(vm, false, false, "").Contains("gift-secret"), "Late gift after logout");
        Console.WriteLine("Connectivity, cancellation, subscription rotation and account isolation verified.");
    }

    private sealed class FakeTransport : IVpnTransport
    {
        public bool IsRunning { get; private set; }
        public string Config { get; private set; } = "";
        public bool Reject { get; set; }
        public bool Healthy { get; set; }
        public Task ConnectAsync(string configJson, CancellationToken cancellationToken)
        {
            if (Reject) throw new InvalidOperationException("Rejected configuration");
            Config = configJson;
            IsRunning = true;
            return Task.CompletedTask;
        }
        public Task<bool> CheckRunningAsync() => Task.FromResult(IsRunning);
        public Task<bool> CheckRouteAsync(ConnectivityProbe probe, CancellationToken token) => Task.FromResult(Healthy);
        public Task DisconnectAsync() { IsRunning = false; return Task.CompletedTask; }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
