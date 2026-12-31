using System.Text.Json;
using ParadiseVPN.App.ViewModels;
using ParadiseVPN.Core.Configuration;
using ParadiseVPN.Core.Models;

namespace ParadiseVPN.App;

internal sealed class DesktopBridge(MainViewModel viewModel)
{
    private readonly MainViewModel _viewModel = viewModel;
    private CancellationTokenSource? _telegramPolling;
    private bool _useSystemAccent = Preferences.Read("UseSystemAccent") == "1";
    private bool _dark = true;
    private string _systemAccent = "#FFD60A";
    private bool _dirty = true;
    private DateTimeOffset _lastUpdate = DateTimeOffset.UtcNow;
    private DateTimeOffset _lastRefresh = DateTimeOffset.UtcNow;

    public void Start()
    {
        _viewModel.PropertyChanged += (_, _) => _dirty = true;
        PublishState();
        _ = _viewModel.InitializeAsync();
    }

    public void Tick()
    {
        _viewModel.UpdateRealtimeTelemetry();
        var interval = _viewModel.RefreshIntervalHours;
        if (_viewModel.IsAuthenticated && interval > 0 &&
            DateTimeOffset.UtcNow - _lastRefresh >= TimeSpan.FromMinutes(interval))
        {
            _lastRefresh = DateTimeOffset.UtcNow;
            _ = _viewModel.BackgroundRefreshAsync();
        }
        if (_viewModel.AutoCheckUpdates && DateTimeOffset.UtcNow - _lastUpdate >= TimeSpan.FromHours(6))
        {
            _lastUpdate = DateTimeOffset.UtcNow;
            _ = _viewModel.CheckForUpdatesAsync(silent: true);
        }
        if (_dirty)
            PublishState();
    }

    public Task ReceiveAsync(string json) => HandleMessageAsync(json);

    public void SetAppearance(string accent, bool dark)
    {
        _systemAccent = accent;
        _dark = dark;
        PublishState();
    }

    private void PublishState()
    {
        _dirty = false;
        Console.WriteLine(UiSnapshot.State(_viewModel, _dark, _useSystemAccent, _systemAccent));
    }

    public async ValueTask StopAsync()
    {
        _telegramPolling?.Cancel();
        await _viewModel.DisposeAsync();
    }

    private static Task<bool> LaunchUriAsync(Uri uri)
    {
        if (uri.Scheme != Uri.UriSchemeHttps)
            return Task.FromResult(false);
        Send(new { type = "open", url = uri.AbsoluteUri });
        return Task.FromResult(true);
    }

    private static void Send(object message) => Console.WriteLine(JsonSerializer.Serialize(message, UiSnapshot.Json));

    private async Task HandleMessageAsync(string json)
    {
        int? id = null;
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            var cmd = root.TryGetProperty("cmd", out var cmdNode) ? cmdNode.GetString() : null;
            if (root.TryGetProperty("id", out var idNode) && idNode.TryGetInt32(out var parsed))
                id = parsed;
            if (string.IsNullOrWhiteSpace(cmd))
                return;

            switch (cmd)
            {
                case "onboarding":
                    _viewModel.CompleteOnboarding();
                    break;
                case "login":
                    await _viewModel.LoginAsync(Text(root, "email"), Text(root, "password"));
                    break;
                case "forgotPassword":
                    await _viewModel.RequestPasswordResetAsync(Text(root, "email"));
                    break;
                case "register":
                    await _viewModel.RegisterAsync(Text(root, "name"), Text(root, "email"), Text(root, "password"), Text(root, "confirm"), Bool(root, "legal"));
                    break;
                case "telegram":
                    await BeginTelegramAsync();
                    break;
                case "toggle":
                    await _viewModel.ToggleConnectionAsync();
                    break;
                case "selectLocation":
                    await _viewModel.SelectLocationAsync(Text(root, "locationId"));
                    break;
                case "pinLocation":
                    _viewModel.TogglePinLocation(Text(root, "locationId"));
                    break;
                case "refresh":
                    await _viewModel.RefreshAsync();
                    break;
                case "ping":
                    await _viewModel.RefreshLocationQualityAsync();
                    break;
                case "renew":
                    var days = Int(root, "days");
                    var option = _viewModel.RenewalOptions.FirstOrDefault(item => item.PeriodDays == days);
                    if (option is not null)
                        await _viewModel.RenewAsync(option);
                    break;
                case "purchaseOptions":
                    await _viewModel.LoadPurchaseOptionsAsync();
                    break;
                case "purchaseTariff":
                    await _viewModel.PurchaseTariffAsync(Long(root, "tariffId"), Int(root, "days"));
                    if (_viewModel.HasError) throw new InvalidOperationException(_viewModel.ErrorMessage);
                    break;
                case "autopay":
                    await _viewModel.SetAutopayAsync(Bool(root, "enabled"));
                    break;
                case "trial":
                    await _viewModel.ActivateTrialAsync();
                    break;
                case "deviceCount":
                    _viewModel.AddDeviceCount += Int(root, "delta");
                    await _viewModel.RefreshDeviceLimitsAsync();
                    break;
                case "setDeviceCount":
                    _viewModel.AddDeviceCount = Int(root, "count");
                    await _viewModel.RefreshDeviceLimitsAsync();
                    break;
                case "prepareDevices":
                    _viewModel.PrepareDeviceLimits();
                    break;
                case "buyDevices":
                    await _viewModel.BuyAdditionalDevicesAsync();
                    break;
                case "reduceDeviceCount":
                    _viewModel.ReduceDeviceTargetLimit += Int(root, "delta");
                    break;
                case "reduceDevices":
                    await _viewModel.DecreaseDeviceLimitAsync();
                    break;
                case "revoke":
                    await _viewModel.RevokeSubscriptionAsync();
                    break;
                case "renameDevice":
                    var device = _viewModel.Devices.FirstOrDefault(item => item.Hwid == Text(root, "hwid"));
                    if (device is not null)
                        await _viewModel.RenameDeviceAsync(device, Text(root, "name"));
                    break;
                case "deleteDevice":
                    var removing = _viewModel.Devices.FirstOrDefault(item => item.Hwid == Text(root, "hwid"));
                    if (removing is not null)
                        await _viewModel.DeleteDeviceAsync(removing);
                    break;
                case "paymentMethod":
                    _viewModel.SelectedPaymentMethod = _viewModel.PaymentMethods.FirstOrDefault(item => item.Id == Text(root, "id"));
                    break;
                case "topup":
                    var requestedPayment = _viewModel.PaymentMethods.FirstOrDefault(item => item.Id == Text(root, "paymentId"))
                                           ?? _viewModel.SelectedPaymentMethod;
                    _viewModel.SelectedPaymentMethod = requestedPayment;
                    var uri = await _viewModel.CreateTopUpAsync(Decimal(root, "amount"), requestedPayment);
                    if (uri is not null)
                        await LaunchUriAsync(uri);
                    break;
                case "promo":
                    await _viewModel.ActivatePromoAsync(Text(root, "code"));
                    break;
                case "giftTab":
                    await _viewModel.SetGiftTabAsync(Text(root, "tab"));
                    break;
                case "giftPeriod":
                    _viewModel.SelectedGiftPeriodDays = Int(root, "days");
                    break;
                case "giftPay":
                    _viewModel.GiftPaymentSource = Text(root, "source");
                    break;
                case "buyGift":
                    var payment = await _viewModel.BuyGiftAsync();
                    if (Uri.TryCreate(payment, UriKind.Absolute, out var paymentUri))
                        await LaunchUriAsync(paymentUri);
                    break;
                case "activateGift":
                    await _viewModel.ActivateGiftAsync(Text(root, "code"));
                    break;
                case "createTicket":
                    await _viewModel.CreateTicketAsync(Text(root, "title"), Text(root, "message"));
                    break;
                case "ticket":
                    await ReplyTicketAsync(id, Long(root, "ticketId"));
                    return;
                case "replyTicket":
                    await _viewModel.SendTicketMessageAsync(Long(root, "ticketId"), Text(root, "message"));
                    break;
                case "copy":
                    CopyRequested(Text(root, "what"), Text(root, "text"));
                    break;
                case "open":
                    await OpenTargetAsync(Text(root, "target"));
                    break;
                case "systemAccent":
                    _useSystemAccent = Bool(root, "enabled");
                    Preferences.Write("UseSystemAccent", _useSystemAccent ? "1" : "0");
                    break;
                case "language":
                    AppLanguage.Set(Text(root, "tag"));
                    break;
                case "autoStart":
                    _viewModel.AutoStart = Bool(root, "enabled");
                    break;
                case "autoUpdates":
                    var enableUpdates = Bool(root, "enabled");
                    var wasEnabled = _viewModel.AutoCheckUpdates;
                    _viewModel.AutoCheckUpdates = enableUpdates;
                    if (enableUpdates && !wasEnabled)
                        _ = _viewModel.CheckForUpdatesAsync(silent: true);
                    break;
                case "refreshOnLaunch":
                    _viewModel.RefreshOnLaunch = Bool(root, "enabled");
                    break;
                case "refreshHours":
                    _viewModel.RefreshIntervalHours = Int(root, "hours");
                    break;
                case "dns":
                    _viewModel.DnsProfile = (DnsProfile)Int(root, "profile");
                    break;
                case "routing":
                    _viewModel.IsApplicationRoutingEnabled = Bool(root, "enabled");
                    break;
                case "fragmentation":
                    _viewModel.Fragmentation = ParadiseVPN.Core.Vpn.FragmentationOptions.Create(
                        Bool(root, "enabled"), Text(root, "packets"), Text(root, "length"), Text(root, "interval"))
                        ?? throw new ArgumentException("Invalid fragmentation settings.");
                    break;
                case "blockAdsAndTrackers":
                    _viewModel.BlockAdsAndTrackers = Bool(root, "enabled");
                    break;
                case "domainRouting":
                    _viewModel.IsDomainRoutingEnabled = Bool(root, "enabled");
                    break;
                case "domainMode":
                    _viewModel.IsDomainWhitelist = Bool(root, "whitelist");
                    break;
                case "domainAdd":
                    _viewModel.AddDomain(Text(root, "domain"));
                    break;
                case "domainRemove":
                    _viewModel.RemoveDomain(Text(root, "domain"));
                    break;
                case "routingMode":
                    _viewModel.ApplicationRoutingMode = Int(root, "mode") == 1
                        ? ApplicationRoutingMode.DirectBlockList
                        : ApplicationRoutingMode.VpnAllowList;
                    break;
                case "refreshApps":
                    _viewModel.RefreshRunningApplications();
                    break;
                case "appSelected":
                    var app = _viewModel.RunningApplications.FirstOrDefault(item => item.ExecutablePath == Text(root, "path"));
                    if (app is not null)
                        app.IsSelected = Bool(root, "selected");
                    break;
                case "applyRouting":
                    await _viewModel.ApplyRoutingAsync();
                    break;
                case "diagnostics":
                    await _viewModel.RunDiagnosticsAsync();
                    break;
                case "openLogs":
                    Directory.CreateDirectory(_viewModel.DiagnosticsDirectory);
                    Send(new { type = "logs", path = _viewModel.DiagnosticsDirectory });
                    break;
                case "checkUpdates":
                    await _viewModel.CheckForUpdatesAsync();
                    break;
                case "showUpdate":
                    _viewModel.ShowUpdateDetails();
                    break;
                case "openUpdate":
                    if (await _viewModel.InstallUpdateAsync()) break;
                    var update = _viewModel.UpdateHtmlUrl;
                    if (!_viewModel.IsUpdateAvailable ||
                        !Uri.TryCreate(update, UriKind.Absolute, out var updateUri) ||
                        updateUri.Scheme != Uri.UriSchemeHttps ||
                        !await LaunchUriAsync(updateUri))
                        throw new InvalidOperationException(AppLanguage.IsEnglish
                            ? "Could not open the update link." : "Не удалось открыть ссылку на обновление.");
                    break;
                case "logout":
                    _telegramPolling?.Cancel();
                    await _viewModel.LogoutAsync();
                    break;
                case "clearNotice":
                    _viewModel.ClearNotices();
                    break;
            }

            if (id is not null)
                Reply(id.Value, true, "");
        }
        catch (Exception exception)
        {
            StartupDiagnostics.Write("UI command failed.", exception);
            if (id is not null)
                Reply(id.Value, false, exception.Message);
        }
        finally
        {
            PublishState();
        }
    }

    private async Task ReplyTicketAsync(int? requestId, long ticketId)
    {
        var detail = await _viewModel.GetTicketAsync(ticketId);
        if (requestId is null)
            return;
        if (detail is null)
        {
            Reply(requestId.Value, false, "Обращение не открылось");
            return;
        }
        var extra = JsonSerializer.Serialize(new
        {
            title = detail.Title,
            blocked = detail.IsReplyBlocked,
            messages = detail.SafeMessages.Select(item => new { author = item.AuthorLabel, text = item.DisplayText, admin = item.IsFromAdmin })
        }, UiSnapshot.Json);
        ReplyRaw(requestId.Value, true, "", extra);
    }

    private async Task BeginTelegramAsync()
    {
        _telegramPolling?.Cancel();
        var deepLink = await _viewModel.BeginTelegramLoginAsync();
        if (deepLink is null)
            return;
        await LaunchUriAsync(deepLink.Uri);
        _telegramPolling = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        await _viewModel.CompleteTelegramLoginAsync(deepLink.Token, _telegramPolling.Token);
    }

    private async Task OpenTargetAsync(string target)
    {
        var url = target switch
        {
            "cabinet" => "https://cabinet.paradisevpn.su/",
            "news" => "https://t.me/para_dise_vpn",
            "bot" => "https://t.me/paradise_vpn_bot",
            "terms" => _viewModel.TermsUrl,
            "privacy" => _viewModel.PrivacyUrl,
            _ => ""
        };
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
            await LaunchUriAsync(uri);
    }

    private void CopyRequested(string what, string text)
    {
        var value = what switch
        {
            "referral" => _viewModel.ReferralLink,
            "subscription" => _viewModel.SubscriptionLink,
            "hwid" => _viewModel.Hwid,
            _ => text
        };
        if (string.IsNullOrWhiteSpace(value))
            return;
        Send(new { type = "copy", text = value });
    }

    private void Reply(int id, bool ok, string message) =>
        ReplyRaw(id, ok, message, "null");

    private void ReplyRaw(int id, bool ok, string message, string extraJson)
    {
        var payload = $"{{\"type\":\"result\",\"id\":{id},\"ok\":{(ok ? "true" : "false")},\"message\":{JsonSerializer.Serialize(message)},\"extra\":{extraJson}}}";
        Console.WriteLine(payload);
    }

    private static string Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : "";

    private static bool Bool(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind is JsonValueKind.True;

    private static int Int(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.TryGetInt32(out var number) ? number : 0;

    private static long Long(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.TryGetInt64(out var number) ? number : 0;

    private static decimal Decimal(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.TryGetDecimal(out var number) ? number : 0;

}
