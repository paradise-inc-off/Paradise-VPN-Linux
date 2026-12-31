using ParadiseVPN.Core.Models;
using ParadiseVPN.Core.Networking;
using ParadiseVPN.Core.Vpn;

namespace ParadiseVPN.App.ViewModels;

public sealed partial class MainViewModel
{
    private CancellationTokenSource? _connectionCts;
    private ConnectivityProbe? _activeProbe;
    private bool _waitingForRoute;

    public Task ToggleConnectionAsync() => ConnectionState switch
    {
        VpnConnectionState.Connecting or VpnConnectionState.Connected => DisconnectAsync(),
        VpnConnectionState.Disconnecting => Task.CompletedTask,
        _ when IsBusy => Task.CompletedTask,
        _ => StartConnectionAsync(SelectedLocation?.Id ?? _preferredLocationId)
    };

    public Task SelectLocationAsync(string locationId)
    {
        if (!CanUseVpn || IsConnectionTransitioning || IsBusy || locationId == SelectedLocation?.Id)
            return Task.CompletedTask;
        var location = Locations.FirstOrDefault(candidate => candidate.Id == locationId);
        if (location is null) return Task.CompletedTask;
        if (IsConnected) return StartConnectionAsync(location.Id);
        SelectedLocation = location;
        return Task.CompletedTask;
    }

    public Task ApplyRoutingAsync() => IsConnected && !IsBusy && SelectedLocation is { } location
        ? StartConnectionAsync(location.Id) : Task.CompletedTask;

    // All changes of ownership run on DesktopContext. An outdated continuation must
    // never publish state or disconnect a tunnel which belongs to a later attempt.
    private void CancelConnection(bool keepProbe = false)
    {
        var owner = _connectionCts;
        _connectionCts = null;
        owner?.Cancel();
        owner?.Dispose();
        if (!keepProbe)
        {
            _activeProbe?.Dispose();
            _activeProbe = null;
        }
    }

    private async Task StartConnectionAsync(string requestedId)
    {
        ClearNotices();
        CompleteSessionHistory();
        var previous = SelectedLocation;
        CancelConnection(keepProbe: true);
        var owner = _connectionCts = new CancellationTokenSource();
        var token = owner.Token;
        _waitingForRoute = false;
        ConnectionState = VpnConnectionState.Connecting;
        ConnectivityProbe? probe = null;
        try
        {
            await LoadAccountAsync(token, refreshConfiguration: false);
            token.ThrowIfCancellationRequested();
            if (!CanUseVpn) throw new InvalidOperationException(VpnAccessReason);
            if (!Uri.TryCreate(_subscriptionUrl, UriKind.Absolute, out var uri))
                throw new InvalidOperationException(L("Обновите подписку для подключения.", "Refresh your subscription to connect."));

            // Always fetch the current feed, including for a server switch or routing change.
            var raw = await RefreshSubscriptionConfigurationAsync(uri, token);
            token.ThrowIfCancellationRequested();
            var location = FindLocation(requestedId) ?? throw new InvalidOperationException(
                L("Локация изменилась. Выберите сервер заново.", "The location changed. Please select a server again."));
            probe = new ConnectivityProbe();
            var config = _configBuilder.Build(raw, location, DnsProfile.Automatic, ApplicationRoutingMode,
                ParseSelectedApplications(), domainRoutingEnabled: IsDomainRoutingEnabled,
                domainRoutingWhitelist: IsDomainWhitelist, domainRules: _domainRules,
                blockAdsAndTrackers: BlockAdsAndTrackers, fragmentation: Fragmentation, probePorts: probe.Ports);
            await _tunnel.ConnectAsync(config, token);
            token.ThrowIfCancellationRequested();
            _activeProbe?.Dispose();
            _activeProbe = probe;
            probe = null;
            SelectedLocation = location;
            _ = MonitorRouteAsync(owner, _activeProbe);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception exception)
        {
            if (_connectionCts != owner) return;
            var denied = exception is CabinetApiException { StatusCode: System.Net.HttpStatusCode.Unauthorized
                or System.Net.HttpStatusCode.Forbidden };
            if (!denied && CanUseVpn && _tunnel.IsRunning && _activeProbe is { } current && previous is not null)
            {
                SelectedLocation = previous;
                SetError(FriendlyError(exception));
                _ = MonitorRouteAsync(owner, current);
            }
            else await DisconnectAsync(FriendlyError(exception));
        }
        finally { probe?.Dispose(); }
    }

    private async Task MonitorRouteAsync(CancellationTokenSource owner, ConnectivityProbe probe)
    {
        var token = owner.Token;
        var failures = 0;
        var next = DateTimeOffset.MinValue;
        try
        {
            while (!token.IsCancellationRequested)
            {
                if (!await _tunnel.CheckRunningAsync())
                    throw new InvalidOperationException(L("Туннель VPN остановлен.", "VPN tunnel stopped."));
                token.ThrowIfCancellationRequested();
                if (DateTimeOffset.UtcNow >= next)
                {
                    var reachable = await _tunnel.CheckRouteAsync(probe, token);
                    token.ThrowIfCancellationRequested();
                    if (!await _tunnel.CheckRunningAsync())
                        throw new InvalidOperationException(L("Туннель VPN остановлен.", "VPN tunnel stopped."));
                    token.ThrowIfCancellationRequested();
                    if (reachable)
                    {
                        failures = 0;
                        if (!IsConnected)
                        {
                            _waitingForRoute = false;
                            ConnectionState = VpnConnectionState.Connected;
                            _sessionStartedAt = DateTimeOffset.UtcNow;
                            DiagnosticsSummary = L("Проверка HTTPS через VPN прошла.", "HTTPS check through VPN passed.");
                            _ = RefreshDevicesAsync(token);
                        }
                    }
                    else if (++failures >= 2 || !IsConnected)
                    {
                        // Keep the TUN in place while Auto or the physical network recovers.
                        CompleteSessionHistory();
                        _waitingForRoute = true;
                        ConnectionState = VpnConnectionState.Connecting;
                        DiagnosticsSummary = ConnectionSubtitle;
                        OnPropertyChanged(nameof(ConnectionSubtitle));
                    }
                    next = DateTimeOffset.UtcNow.AddSeconds(reachable ? 30 : 4);
                }
                await Task.Delay(TimeSpan.FromSeconds(1), token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception exception)
        {
            if (_connectionCts == owner) await DisconnectAsync(FriendlyError(exception));
        }
    }

    private async Task DisconnectAsync(string? error = null)
    {
        if (ConnectionState == VpnConnectionState.Disconnecting) return;
        CancelConnection();
        CompleteSessionHistory();
        ConnectionState = VpnConnectionState.Disconnecting;
        try { await _tunnel.DisconnectAsync(); }
        catch (Exception exception) { error ??= FriendlyError(exception); }
        ConnectionState = error is null ? VpnConnectionState.Disconnected : VpnConnectionState.Error;
        if (error is not null) SetError(error);
    }
}
