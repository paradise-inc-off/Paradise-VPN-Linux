#include "bridge.h"

#include <QApplication>
#include <QCloseEvent>
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QIcon>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QLockFile>
#include <QMenu>
#include <QMessageBox>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QSystemTrayIcon>
#include <QTimer>
#include <QWebChannel>
#include <QWebEngineProfile>
#include <QWebEngineScriptCollection>
#include <QWebEngineSettings>
#include <QWebEngineUrlRequestInfo>
#include <QWebEngineUrlRequestInterceptor>
#include <QWebEngineUrlRequestJob>
#include <QWebEngineUrlScheme>
#include <QWebEngineUrlSchemeHandler>
#include <QWebEngineView>

namespace ParadiseDesktop {
const QUrl entry(QStringLiteral("paradise://app/index.html"));

bool isAppUrl(const QUrl &url)
{
    return url.scheme() == "paradise" && url.host() == "app" && url.port() == -1;
}

class LocalAssets final : public QWebEngineUrlSchemeHandler {
public:
    explicit LocalAssets(const QString &root, QObject *owner)
        : QWebEngineUrlSchemeHandler(owner), root_(QDir(root).canonicalPath()) {}

    void requestStarted(QWebEngineUrlRequestJob *job) override
    {
        const QUrl url = job->requestUrl();
        const QString path = QFileInfo(root_ + url.path()).canonicalFilePath();
        if (root_.isEmpty() || !isAppUrl(url) || job->requestMethod() != "GET" ||
            !path.startsWith(root_ + '/') || !QFileInfo(path).isFile()) {
            job->fail(QWebEngineUrlRequestJob::RequestDenied);
            return;
        }
        static const QHash<QString, QByteArray> types {
            {"html", "text/html"}, {"js", "application/javascript"}, {"css", "text/css"},
            {"png", "image/png"}, {"svg", "image/svg+xml"}, {"woff2", "font/woff2"},
            {"woff", "font/woff"}, {"json", "application/json"}
        };
        auto *file = new QFile(path, job);
        if (!file->open(QIODevice::ReadOnly)) {
            job->fail(QWebEngineUrlRequestJob::UrlNotFound);
            return;
        }
        job->reply(types.value(QFileInfo(path).suffix(), "application/octet-stream"), file);
    }

private:
    QString root_;
};

class LocalRequests final : public QWebEngineUrlRequestInterceptor {
public:
    using QWebEngineUrlRequestInterceptor::QWebEngineUrlRequestInterceptor;

    void interceptRequest(QWebEngineUrlRequestInfo &request) override
    {
        if (!isAppUrl(request.requestUrl()) && request.requestUrl().scheme() != "data")
            request.block(true);
    }
};

class AppPage final : public QWebEnginePage {
public:
    using QWebEnginePage::QWebEnginePage;

protected:
    bool acceptNavigationRequest(const QUrl &url, NavigationType, bool mainFrame) override
    {
        return mainFrame && url == entry;
    }

    QWebEnginePage *createWindow(WebWindowType) override { return nullptr; }
};

class AppView final : public QWebEngineView {
public:
    bool hideToTray = false;

protected:
    void closeEvent(QCloseEvent *event) override
    {
        if (hideToTray && QSystemTrayIcon::isSystemTrayAvailable()) {
            hide();
            event->ignore();
            return;
        }
        QWebEngineView::closeEvent(event);
    }
};

QString bridgeScript()
{
    QFile script(":/qtwebchannel/qwebchannel.js");
    if (!script.open(QIODevice::ReadOnly))
        qFatal("Qt WebChannel JavaScript is missing");
    return QString::fromUtf8(script.readAll()) + QStringLiteral(R"JS(
(() => {
    const listeners = new Set();
    const queued = [];
    let native;
    window.chrome = window.chrome || {};
    window.chrome.webview = {
        addEventListener(type, listener) { if (type === "message") listeners.add(listener); },
        postMessage(value) {
            const json = JSON.stringify(value);
            if (native) native.command(json);
            else queued.push(json);
        }
    };
    new QWebChannel(qt.webChannelTransport, channel => {
        native = channel.objects.paradise;
        native.message.connect(json => {
            const data = JSON.parse(json);
            for (const listener of listeners) listener({ data });
        });
        for (const json of queued.splice(0)) native.command(json);
        if (document.readyState === "loading")
            window.addEventListener("DOMContentLoaded", () => native.ready(), { once: true });
        else
            native.ready();
    });
})();
)JS");
}
}

using namespace ParadiseDesktop;

int main(int argc, char **argv)
{
    QWebEngineUrlScheme scheme("paradise");
    scheme.setSyntax(QWebEngineUrlScheme::Syntax::Host);
    scheme.setFlags(QWebEngineUrlScheme::SecureScheme | QWebEngineUrlScheme::CorsEnabled);
    QWebEngineUrlScheme::registerScheme(scheme);

    QApplication app(argc, argv);
    app.setApplicationName("Paradise VPN");
    app.setDesktopFileName("paradise-vpn");
    const QString directory = QCoreApplication::applicationDirPath();
    app.setWindowIcon(QIcon(directory + "/paradise-vpn.png"));
    const bool smoke = app.arguments().contains("--smoke-test");

    const QString runtime = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    if (runtime.isEmpty() || !QDir().mkpath(runtime))
        qFatal("Cannot access the runtime directory");
    const QString socketPath = runtime + "/paradise-vpn.open";
    QLockFile lock(runtime + (smoke ? "/paradise-vpn-smoke.lock" : "/paradise-vpn.lock"));
    if (!lock.tryLock()) {
        QLocalSocket socket;
        socket.connectToServer(socketPath);
        if (socket.waitForConnected(750))
            return 0;
        QMessageBox::information(nullptr, "Paradise VPN", QObject::tr("Paradise VPN is already running."));
        return 0;
    }

    QWebEngineProfile profile;
    LocalRequests interceptor(&profile);
    LocalAssets assets(directory + "/web", &profile);
    profile.setUrlRequestInterceptor(&interceptor);
    profile.installUrlSchemeHandler("paradise", &assets);
    profile.setHttpCacheType(QWebEngineProfile::NoCache);
    profile.settings()->setAttribute(QWebEngineSettings::JavascriptCanOpenWindows, false);
    profile.settings()->setAttribute(QWebEngineSettings::WebGLEnabled, false);
    profile.settings()->setAttribute(QWebEngineSettings::LocalContentCanAccessFileUrls, false);
    profile.settings()->setAttribute(QWebEngineSettings::LocalContentCanAccessRemoteUrls, false);

    Bridge bridge(&app);
    QWebChannel channel;
    channel.registerObject("paradise", &bridge);
    AppView view;
    auto *page = new AppPage(&profile, &view);
    page->setBackgroundColor(QColor("#050505"));
    page->setWebChannel(&channel);
    QWebEngineScript script;
    script.setName("Paradise VPN desktop bridge");
    script.setInjectionPoint(QWebEngineScript::DocumentCreation);
    script.setWorldId(QWebEngineScript::MainWorld);
    script.setRunsOnSubFrames(false);
    script.setSourceCode(bridgeScript());
    page->scripts().insert(script);
    view.setPage(page);
    view.setWindowTitle("Paradise VPN");
    view.setMinimumSize(620, 620);
    view.resize(1010, 760);
    const auto showWindow = [&] {
        view.showNormal();
        view.raise();
        view.activateWindow();
    };
    QLocalServer reopen;
    if (!smoke) {
        QLocalServer::removeServer(socketPath);
        reopen.setSocketOptions(QLocalServer::UserAccessOption);
        if (reopen.listen(socketPath)) {
            QObject::connect(&reopen, &QLocalServer::newConnection, &view, [&] {
                while (auto *socket = reopen.nextPendingConnection()) {
                    socket->disconnectFromServer();
                    socket->deleteLater();
                }
                showWindow();
            });
        }
    }

    QMenu trayMenu;
    QSystemTrayIcon tray(app.windowIcon());
    if (!smoke && QSystemTrayIcon::isSystemTrayAvailable()) {
        tray.setToolTip("Paradise VPN");
        trayMenu.addAction(QObject::tr("Open Paradise VPN"), &view, showWindow);
        auto *toggle = trayMenu.addAction(QObject::tr("Connect"));
        toggle->setEnabled(false);
        QObject::connect(toggle, &QAction::triggered, &bridge, [&] {
            bridge.command(QStringLiteral(R"({"cmd":"toggle"})"));
        });
        QObject::connect(&bridge, &Bridge::message, &tray, [toggle](const QString &json) {
            const auto object = QJsonDocument::fromJson(json.toUtf8()).object();
            if (object.value("type") != "state")
                return;
            const auto state = object.value("state").toObject();
            const auto connection = state.value("connection").toObject();
            toggle->setText(connection.value("action").toString());
            const auto phase = connection.value("state").toString();
            toggle->setEnabled(state.value("screen") == "shell" && phase != "Disconnecting" &&
                (phase == "Connecting" || connection.value("connected").toBool() ||
                 (!state.value("busy").toBool() && connection.value("canConnect").toBool())));
        });
        trayMenu.addSeparator();
        trayMenu.addAction(QObject::tr("Quit"), &app, &QApplication::quit);
        tray.setContextMenu(&trayMenu);
        QObject::connect(&tray, &QSystemTrayIcon::activated, &view, [showWindow](auto reason) {
            if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick)
                showWindow();
        });
        tray.show();
        view.hideToTray = true;
    }
    QObject::connect(&app, &QApplication::aboutToQuit, &bridge, &Bridge::stop);
    QObject::connect(&bridge, &Bridge::failed, &app, [&] {
        if (!smoke)
            QMessageBox::critical(&view, "Paradise VPN", QObject::tr("The Paradise VPN backend stopped. Check the application logs."));
        app.exit(1);
    });
    QTimer themeTimer;
    QObject::connect(&themeTimer, &QTimer::timeout, &bridge, &Bridge::updateTheme);
    themeTimer.start(1000);
    bridge.start(directory);
    QObject::connect(page, &QWebEnginePage::loadFinished, &app, [&](bool loaded) {
        if (!loaded) {
            qCritical() << "Paradise VPN interface did not load";
            app.exit(1);
        }
    });
    if (smoke) {
        QTimer timer(&app);
        timer.setInterval(500);
        QObject::connect(&timer, &QTimer::timeout, &app, [&] {
            page->runJavaScript(QStringLiteral(R"JS(
(() => {
    if (!document.querySelector("#root button") || !window.chrome?.webview) return "";
    if (!window.paradiseSmokeStarted) {
        window.paradiseSmokeStarted = true;
        window.chrome.webview.addEventListener("message", event => {
            if (event.data.type !== "state") return;
            if (event.data.state.screen === "onboarding" && !window.paradiseSmokeSent) {
                window.paradiseSmokeSent = true;
                window.chrome.webview.postMessage({ cmd: "onboarding", id: 999 });
            }
            if (event.data.state.screen === "login") window.paradiseSmokeDone = true;
        });
        window.chrome.webview.postMessage({ cmd: "clearNotice" });
    }
    return window.paradiseSmokeDone ? "rendered, bridge round trip, login screen" : "";
})();
)JS"), [&](const QVariant &result) {
                if (result.toString().isEmpty())
                    return;
                if (const auto path = qEnvironmentVariable("PARADISE_SMOKE_SCREENSHOT"); !path.isEmpty())
                    view.grab().save(path);
                qInfo().noquote() << result.toString();
                app.quit();
            });
        });
        timer.start();
        // Keep the timer alive for the whole application event loop.
        QTimer::singleShot(25000, &app, [&] { qCritical() << "Smoke test timed out"; app.exit(1); });
        view.load(entry);
        view.show();
        return app.exec();
    }
    view.load(entry);
    view.show();
    return app.exec();
}
