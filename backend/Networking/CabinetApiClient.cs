using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using ParadiseVPN.App;
using ParadiseVPN.Core.Configuration;
using ParadiseVPN.Core.Models;
using ParadiseVPN.Core.Security;

namespace ParadiseVPN.Core.Networking;

public sealed class CabinetApiClient
{
    private readonly HttpClient _http;
    private readonly TokenVault _vault;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private readonly JsonSerializerOptions _json = new(JsonSerializerDefaults.Web)
    {
        // The cabinet API may serialize large identifiers as JSON strings. Reading
        // numeric strings here keeps login/account parsing compatible with the
        // already released Android client and avoids failures at $.user.id.
        NumberHandling = JsonNumberHandling.AllowReadingFromString
    };
    private readonly object _sessionGate = new();
    private volatile StoredSession? _session;
    private int _sessionGeneration;

    public CabinetApiClient(TokenVault vault, HttpClient? httpClient = null)
    {
        _vault = vault;
        _session = vault.Load();
        _http = httpClient ?? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false }) { BaseAddress = AppOptions.CabinetBaseUri, Timeout = TimeSpan.FromSeconds(30) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd(AppOptions.UserAgent);
        _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
    }

    public bool HasStoredSession => _session is not null;

    public async Task RequestPasswordResetAsync(string email, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, string> { ["email"] = email.Trim() };
        try
        {
            using var ignored = await SendDocumentAsync(HttpMethod.Post, "cabinet/auth/password/forgot", body, false, cancellationToken);
        }
        catch (CabinetApiException)
        {
            using var ignored = await SendDocumentAsync(HttpMethod.Post, "cabinet/auth/email/password/forgot", body, false, cancellationToken);
        }
    }

    public async Task<AuthResponse> LoginAsync(string email, string password, CancellationToken cancellationToken = default)
    {
        var generation = Volatile.Read(ref _sessionGeneration);
        var auth = await SendAsync<AuthResponse>(HttpMethod.Post, "cabinet/auth/email/login",
            new LoginRequest(email.Trim(), password), authorized: false, cancellationToken);
        SetSession(auth, generation, newLogin: true);
        return auth;
    }

    public Task<LegalConsent> GetLegalConsentAsync(string language = "ru", CancellationToken cancellationToken = default) =>
        SendAsync<LegalConsent>(HttpMethod.Get,
            $"cabinet/info/legal-consent?language={Uri.EscapeDataString(string.IsNullOrWhiteSpace(language) ? "ru" : language)}",
            null, false, cancellationToken);

    public Task<RegisterResponse> RegisterAsync(
        string email,
        string password,
        string? firstName,
        string language,
        IReadOnlyList<string> acceptedLegalDocuments,
        CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?>
        {
            ["email"] = email.Trim(),
            ["password"] = password,
            ["language"] = string.IsNullOrWhiteSpace(language) ? "ru" : language
        };
        if (!string.IsNullOrWhiteSpace(firstName))
            body["first_name"] = firstName.Trim();
        if (acceptedLegalDocuments.Count > 0)
            body["accepted_legal_documents"] = acceptedLegalDocuments;
        return SendAsync<RegisterResponse>(HttpMethod.Post, "cabinet/auth/email/register/standalone", body, false, cancellationToken);
    }

    public async Task<TelegramDeepLink> RequestTelegramLoginAsync(CancellationToken cancellationToken = default)
    {
        using var document = await SendDocumentAsync(HttpMethod.Post, "cabinet/auth/deeplink/request", null, false, cancellationToken);
        var root = Unwrap(document.RootElement);
        var token = ReadString(root, "token") ?? throw new CabinetApiException("Сервер не вернул token для Telegram-входа.");
        var direct = ReadString(root, "deeplink") ?? ReadString(root, "deep_link") ?? ReadString(root, "url") ?? ReadString(root, "auth_url");
        if (Uri.TryCreate(direct, UriKind.Absolute, out var uri))
            return new TelegramDeepLink(token, uri);

        var bot = ReadString(root, "bot_username")?.TrimStart('@');
        // The bot distinguishes cabinet authentication from referral links
        // by the `webauth_` prefix. A raw token is interpreted as a referral code,
        // so existing users receive "referral link cannot be applied" instead of
        // confirming the desktop login.
        var start = ReadString(root, "start_parameter")
            ?? ReadString(root, "start_param")
            ?? $"webauth_{token}";
        if (!string.IsNullOrWhiteSpace(bot))
            return new TelegramDeepLink(token, new Uri($"https://t.me/{bot}?start={Uri.EscapeDataString(start)}"));

        throw new CabinetApiException("Сервер не вернул ссылку Telegram.");
    }

    public async Task<AuthResponse?> PollTelegramLoginAsync(string token, CancellationToken cancellationToken = default)
    {
        var generation = Volatile.Read(ref _sessionGeneration);
        try
        {
            var auth = await SendAsync<AuthResponse>(HttpMethod.Post, "cabinet/auth/deeplink/poll",
                JsonBody(("token", token)), false, cancellationToken);
            if (string.IsNullOrWhiteSpace(auth.AccessToken))
                return null;
            SetSession(auth, generation, newLogin: true);
            return auth;
        }
        catch (CabinetApiException exception) when (exception.StatusCode is HttpStatusCode.Accepted)
        {
            return null;
        }
    }

    public Task<UserProfile> GetMeAsync(CancellationToken cancellationToken = default) =>
        SendAsync<UserProfile>(HttpMethod.Get, "cabinet/auth/me", null, true, cancellationToken);

    public Task<SubscriptionEnvelope> GetSubscriptionAsync(CancellationToken cancellationToken = default) =>
        SendAsync<SubscriptionEnvelope>(HttpMethod.Get, "cabinet/subscription", null, true, cancellationToken);

    public Task<ConnectionLinkResponse> GetConnectionLinkAsync(CancellationToken cancellationToken = default) =>
        SendAsync<ConnectionLinkResponse>(HttpMethod.Get, "cabinet/subscription/connection-link", null, true, cancellationToken);

    public Task<DeviceListResponse> GetDevicesAsync(CancellationToken cancellationToken = default) =>
        SendAsync<DeviceListResponse>(HttpMethod.Get, "cabinet/subscription/devices", null, true, cancellationToken);

    public Task<BalanceInfo> GetBalanceAsync(CancellationToken cancellationToken = default) =>
        SendAsync<BalanceInfo>(HttpMethod.Get, "cabinet/balance", null, true, cancellationToken);

    public Task<TrialInfo> GetTrialInfoAsync(CancellationToken cancellationToken = default) =>
        SendAsync<TrialInfo>(HttpMethod.Get, "cabinet/subscription/trial", null, true, cancellationToken);

    public Task<SubscriptionInfo> ActivateTrialAsync(CancellationToken cancellationToken = default) =>
        SendAsync<SubscriptionInfo>(HttpMethod.Post, "cabinet/subscription/trial", JsonBody(), true, cancellationToken);

    public Task<IReadOnlyList<RenewalOption>> GetRenewalOptionsAsync(long? subscriptionId = null, CancellationToken cancellationToken = default) =>
        SendAsync<IReadOnlyList<RenewalOption>>(HttpMethod.Get,
            WithSubscriptionId("cabinet/subscription/renewal-options", subscriptionId), null, true, cancellationToken);

    public Task<PurchaseOptions> GetPurchaseOptionsAsync(CancellationToken cancellationToken = default) =>
        SendAsync<PurchaseOptions>(HttpMethod.Get, "cabinet/subscription/purchase-options", null, true, cancellationToken);

    public Task<ActionMessage> PurchaseTariffAsync(long tariffId, int days, CancellationToken cancellationToken = default) =>
        SendAsync<ActionMessage>(HttpMethod.Post, "cabinet/subscription/purchase-tariff",
            JsonBody(("tariff_id", tariffId), ("period_days", days)), true, cancellationToken);

    public Task<RenewalResult> RenewSubscriptionAsync(int periodDays, SubscriptionInfo subscription, CancellationToken cancellationToken = default)
    {
        if (subscription.Id <= 0 || subscription.EndDate is not { } expectedEndDate)
            throw new InvalidOperationException("Обновите данные подписки перед продлением.");
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(periodDays);
        var endMicros = (expectedEndDate.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) / 10;
        var key = FormattableString.Invariant($"paradise:renewal:{subscription.Id}:{periodDays}:{endMicros}");
        var hash = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(key));
        hash[6] = (byte)((hash[6] & 0x0F) | 0x80);
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80);
        var operationId = Guid.ParseExact(Convert.ToHexString(hash.AsSpan(0, 16)), "N");
        return SendAsync<RenewalResult>(HttpMethod.Post,
            WithSubscriptionId("cabinet/subscription/renew", subscription.Id),
            JsonBody(("period_days", periodDays), ("operation_id", operationId), ("expected_end_date", expectedEndDate)),
            true, cancellationToken);
    }

    public Task<ActionMessage> RenameDeviceAsync(string hwid, string? name, long? subscriptionId = null, CancellationToken cancellationToken = default) =>
        SendAsync<ActionMessage>(HttpMethod.Patch,
            WithSubscriptionId($"cabinet/subscription/devices/{Uri.EscapeDataString(hwid)}/name", subscriptionId),
            JsonBody(("name", string.IsNullOrWhiteSpace(name) ? null : name.Trim())), true, cancellationToken);

    public Task<ActionMessage> DeleteDeviceAsync(string hwid, long? subscriptionId = null, CancellationToken cancellationToken = default) =>
        SendAsync<ActionMessage>(HttpMethod.Delete,
            WithSubscriptionId($"cabinet/subscription/devices/{Uri.EscapeDataString(hwid)}", subscriptionId), null, true, cancellationToken);

    public async Task<IReadOnlyList<PaymentMethodInfo>> GetPaymentMethodsAsync(CancellationToken cancellationToken = default)
    {
        var methods = await SendAsync<IReadOnlyList<PaymentMethodInfo>>(
            HttpMethod.Get, "cabinet/balance/payment-methods", null, true, cancellationToken);
        return methods.Where(method => method.IsAvailable).ToArray();
    }

    public Task<TopUpInfo> CreateTopUpAsync(long amountKopeks, string paymentMethod, string? paymentOption = null, CancellationToken cancellationToken = default)
    {
        var body = JsonBody(
            ("amount_kopeks", amountKopeks),
            ("payment_method", paymentMethod),
            ("language", "ru"));
        if (!string.IsNullOrWhiteSpace(paymentOption))
            body["payment_option"] = paymentOption;
        return SendAsync<TopUpInfo>(HttpMethod.Post, "cabinet/balance/topup", body, true, cancellationToken);
    }

    public Task<ActionMessage> ActivatePromoAsync(string code, long? subscriptionId = null, CancellationToken cancellationToken = default)
    {
        var body = JsonBody(("code", code.Trim()));
        if (subscriptionId is not null)
            body["subscription_id"] = subscriptionId.Value;
        return SendAsync<ActionMessage>(HttpMethod.Post, "cabinet/promocode/activate", body, true, cancellationToken);
    }

    public Task<AutopayResult> UpdateAutopayAsync(bool enabled, int daysBefore, long? subscriptionId = null, CancellationToken cancellationToken = default) =>
        SendAsync<AutopayResult>(HttpMethod.Patch,
            WithSubscriptionId("cabinet/subscription/autopay", subscriptionId),
            JsonBody(("enabled", enabled), ("days_before", daysBefore)), true, cancellationToken);

    public Task<ReferralInfo> GetReferralInfoAsync(CancellationToken cancellationToken = default) =>
        SendAsync<ReferralInfo>(HttpMethod.Get, "cabinet/referral", null, true, cancellationToken);

    public Task<GiftConfig> GetGiftConfigAsync(CancellationToken cancellationToken = default) =>
        SendAsync<GiftConfig>(HttpMethod.Get, "cabinet/gift/config", null, true, cancellationToken);

    public async Task<GiftListResponse> GetGiftsListAsync(CancellationToken cancellationToken = default)
    {
        var generation = Volatile.Read(ref _sessionGeneration);
        try
        {
            var items = await SendAsync<IReadOnlyList<UserGiftItem>>(HttpMethod.Get, "cabinet/gift/sent", null, true, cancellationToken);
            return new GiftListResponse { Items = items ?? [], Total = items?.Count ?? 0 };
        }
        catch (CabinetApiException exception) when (exception.StatusCode == HttpStatusCode.NotFound &&
            generation == Volatile.Read(ref _sessionGeneration))
        {
            return await SendAsync<GiftListResponse>(HttpMethod.Get, "cabinet/gift/my", null, true, cancellationToken);
        }
    }

    public Task<GiftBuyResponse> BuyGiftAsync(long tariffId, int periodDays, string paymentMode = "balance", string? paymentMethod = null, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?>
        {
            ["tariff_id"] = tariffId,
            ["period_days"] = periodDays,
            ["payment_mode"] = paymentMode
        };
        if (!string.IsNullOrWhiteSpace(paymentMethod))
            body["payment_method"] = paymentMethod;
        return SendAsync<GiftBuyResponse>(HttpMethod.Post, "cabinet/gift/purchase", body, true, cancellationToken);
    }

    public Task<ActionMessage> ActivateGiftAsync(string code, CancellationToken cancellationToken = default) =>
        SendAsync<ActionMessage>(HttpMethod.Post, "cabinet/gift/activate",
            JsonBody(("code", code.Trim())), true, cancellationToken);

    public async Task<DevicePriceResponse> GetDevicePriceAsync(int devices = 1, long? subscriptionId = null, CancellationToken cancellationToken = default)
    {
        var count = Math.Max(1, devices);
        using var document = await SendDocumentAsync(HttpMethod.Get,
            WithSubscriptionId($"cabinet/subscription/devices/price?devices={count}", subscriptionId),
            null, true, cancellationToken);
        return DevicePriceResponse.FromCabinet(Unwrap(document.RootElement), count);
    }

    public Task<DeviceReductionInfo> GetDeviceReductionInfoAsync(long? subscriptionId = null, CancellationToken cancellationToken = default) =>
        SendAsync<DeviceReductionInfo>(HttpMethod.Get,
            WithSubscriptionId("cabinet/subscription/devices/reduction-info", subscriptionId),
            null, true, cancellationToken);

    public Task<DevicePurchaseResult> PurchaseDevicesAsync(int devices, long? subscriptionId = null, CancellationToken cancellationToken = default) =>
        SendAsync<DevicePurchaseResult>(HttpMethod.Post,
            WithSubscriptionId("cabinet/subscription/devices/purchase", subscriptionId),
            JsonBody(("devices", devices)), true, cancellationToken);

    public Task<DeviceReduceResult> ReduceDevicesAsync(int newDeviceLimit, long? subscriptionId = null, CancellationToken cancellationToken = default) =>
        SendAsync<DeviceReduceResult>(HttpMethod.Post,
            WithSubscriptionId("cabinet/subscription/devices/reduce", subscriptionId),
            JsonBody(("new_device_limit", newDeviceLimit)), true, cancellationToken);

    public async Task RevokeSubscriptionAsync(long? subscriptionId = null, CancellationToken cancellationToken = default)
    {
        using var ignored = await SendDocumentAsync(HttpMethod.Post,
            WithSubscriptionId("cabinet/subscription/revoke", subscriptionId),
            null, true, cancellationToken);
    }

    public Task<TicketListResponse> GetTicketsAsync(int limit = 5, CancellationToken cancellationToken = default) =>
        SendAsync<TicketListResponse>(HttpMethod.Get,
            $"cabinet/tickets?page=1&per_page={Math.Clamp(limit, 1, 25)}", null, true, cancellationToken);

    public Task<TicketInfo> CreateTicketAsync(string title, string message, CancellationToken cancellationToken = default) =>
        SendAsync<TicketInfo>(HttpMethod.Post, "cabinet/tickets",
            JsonBody(("title", title.Trim()), ("message", message.Trim())), true, cancellationToken);

    public Task<TicketDetailInfo> GetTicketAsync(long ticketId, CancellationToken cancellationToken = default) =>
        SendAsync<TicketDetailInfo>(HttpMethod.Get, $"cabinet/tickets/{ticketId}", null, true, cancellationToken);

    public Task<TicketMessageInfo> AddTicketMessageAsync(long ticketId, string message, CancellationToken cancellationToken = default) =>
        SendAsync<TicketMessageInfo>(HttpMethod.Post, $"cabinet/tickets/{ticketId}/messages",
            JsonBody(("message", message.Trim())), true, cancellationToken);

    public async Task LogoutAsync(CancellationToken cancellationToken = default)
    {
        StoredSession? previous;
        lock (_sessionGate)
        {
            ++_sessionGeneration;
            previous = _session;
            _session = null;
            _vault.Clear();
        }

        if (previous is null)
            return;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "cabinet/auth/logout")
            {
                Content = JsonContent.Create(JsonBody(("refresh_token", previous.RefreshToken)), options: _json)
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", previous.AccessToken);
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        }
        catch (HttpRequestException) { }
        catch (OperationCanceledException) { }
    }

    private async Task<T> SendAsync<T>(HttpMethod method, string path, object? body, bool authorized, CancellationToken cancellationToken)
    {
        using var document = await SendDocumentAsync(method, path, body, authorized, cancellationToken);
        var root = Unwrap(document.RootElement);
        return root.Deserialize<T>(_json) ?? throw new CabinetApiException("Сервер вернул пустой ответ.");
    }

    private async Task<JsonDocument> SendDocumentAsync(
        HttpMethod method,
        string path,
        object? body,
        bool authorized,
        CancellationToken cancellationToken)
    {
        int generation;
        StoredSession? session;
        lock (_sessionGate)
        {
            generation = _sessionGeneration;
            session = authorized ? _session : null;
        }
        if (authorized && session is null) throw new SessionExpiredException();

        using var response = await SendOnceAsync(method, path, body, session?.AccessToken, cancellationToken);
        if (response.StatusCode == HttpStatusCode.Unauthorized && session is not null)
        {
            var refreshed = await RefreshAsync(session, generation, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            EnsureCurrentSession(generation);
            using var retry = await SendOnceAsync(method, path, body, refreshed.AccessToken, cancellationToken);
            return await ReadSessionResponseAsync(retry, generation, authorized, cancellationToken);
        }

        return await ReadSessionResponseAsync(response, generation, authorized, cancellationToken);
    }

    private async Task<JsonDocument> ReadSessionResponseAsync(HttpResponseMessage response, int generation, bool authorized, CancellationToken cancellationToken)
    {
        if (authorized) EnsureCurrentSession(generation);
        var document = await ReadResponseAsync(response, cancellationToken);
        if (!authorized || generation == Volatile.Read(ref _sessionGeneration))
            return document;
        document.Dispose();
        throw new OperationCanceledException("The response belongs to a closed session.");
    }

    private void EnsureCurrentSession(int generation)
    {
        if (generation != Volatile.Read(ref _sessionGeneration))
            throw new OperationCanceledException("The request belongs to a closed session.");
    }

    private async Task<HttpResponseMessage> SendOnceAsync(
        HttpMethod method,
        string path,
        object? body,
        string? bearer,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, path);
        if (body is not null)
            request.Content = JsonContent.Create(body, options: _json);
        if (bearer is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        return await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
    }

    private async Task<StoredSession> RefreshAsync(StoredSession original, int generation, CancellationToken cancellationToken)
    {
        await _refreshLock.WaitAsync(cancellationToken);
        try
        {
            StoredSession session;
            lock (_sessionGate)
            {
                EnsureCurrentSession(generation);
                session = _session ?? throw new SessionExpiredException();
                if (!ReferenceEquals(session, original))
                    return session;
            }

            // Once sent, the server may rotate the refresh token. Finish reading and
            // saving the reply even if the request that triggered the refresh is canceled.
            cancellationToken.ThrowIfCancellationRequested();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            using var response = await SendOnceAsync(HttpMethod.Post, "cabinet/auth/refresh",
                new RefreshRequest(session.RefreshToken), session.RefreshToken, deadline.Token);
            var payload = await BoundedHttpContent.ReadAsync(response.Content, 2 * 1024 * 1024, deadline.Token);
            EnsureCurrentSession(generation);
            if (!response.IsSuccessStatusCode)
            {
                // A gateway can also return 401/403, for example as an HTML block page.
                if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden &&
                    TryReadError(payload) is not null)
                {
                    lock (_sessionGate)
                    {
                        EnsureCurrentSession(generation);
                        ++_sessionGeneration;
                        _session = null;
                        _vault.Clear();
                    }
                    throw new SessionExpiredException();
                }
                throw new CabinetApiException(AppLanguage.Text(
                    $"Не удалось обновить сессию (HTTP {(int)response.StatusCode}). Повторите попытку.",
                    $"Could not refresh the session (HTTP {(int)response.StatusCode}). Try again."), response.StatusCode);
            }

            using var document = JsonDocument.Parse(payload);
            var auth = Unwrap(document.RootElement).Deserialize<AuthResponse>(_json)
                ?? throw new CabinetApiException("Сервер вернул пустой ответ.");
            if (string.IsNullOrWhiteSpace(auth.RefreshToken))
                auth = auth with { RefreshToken = session.RefreshToken };
            return SetSession(auth, generation);
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private static async Task<JsonDocument> ReadResponseAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var payload = await BoundedHttpContent.ReadAsync(response.Content, 2 * 1024 * 1024, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            var message = TryReadError(payload) ?? $"Ошибка кабинета: {(int)response.StatusCode}.";
            throw new CabinetApiException(message, response.StatusCode);
        }

        return JsonDocument.Parse(string.IsNullOrWhiteSpace(payload) ? "{}" : payload);
    }

    private static JsonElement Unwrap(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty("data", out var data) ? data : root;

    private static string? ReadString(JsonElement root, string property) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static string WithSubscriptionId(string path, long? subscriptionId) =>
        subscriptionId is null
            ? path
            : (path.Contains('?') ? $"{path}&subscription_id={subscriptionId.Value}" : $"{path}?subscription_id={subscriptionId.Value}");

    // The cabinet API expects the explicit JSON keys passed by each caller.
    private static Dictionary<string, object?> JsonBody(params (string Name, object? Value)[] properties)
    {
        var body = new Dictionary<string, object?>(properties.Length, StringComparer.Ordinal);
        foreach (var (name, value) in properties)
            body[name] = value;
        return body;
    }

    private static string? TryReadError(string payload)
    {
        try
        {
            using var document = JsonDocument.Parse(payload);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return null;
            foreach (var name in new[] { "detail", "message", "error" })
            {
                if (root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String)
                    return value.GetString();
            }
        }
        catch (JsonException)
        {
        }
        return null;
    }

    private StoredSession SetSession(AuthResponse auth, int generation, bool newLogin = false)
    {
        if (string.IsNullOrWhiteSpace(auth.AccessToken) || string.IsNullOrWhiteSpace(auth.RefreshToken))
            throw new CabinetApiException("Сервер не вернул токены сессии.");
        lock (_sessionGate)
        {
            if (generation != _sessionGeneration)
                throw new OperationCanceledException("Authentication was superseded.");
            if (newLogin) ++_sessionGeneration;
            var session = new StoredSession(auth.AccessToken, auth.RefreshToken);
            _session = session;
            _vault.Save(session);
            return session;
        }
    }
}
