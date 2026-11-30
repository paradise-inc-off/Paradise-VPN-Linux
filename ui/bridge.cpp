#include "bridge.h"

#include <QApplication>
#include <QClipboard>
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QPalette>
#include <QRegularExpression>
#include <QUrl>

namespace ParadiseDesktop {

Bridge::Bridge(QObject *owner) : QObject(owner)
{
    connect(&worker_, &QProcess::readyReadStandardOutput, this, &Bridge::readOutput);
    connect(&worker_, &QProcess::readyReadStandardError, this, [this] {
        qWarning().noquote() << worker_.readAllStandardError();
    });
    connect(&worker_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            emit failed();
    });
    connect(&worker_, &QProcess::finished, this, [this] {
        if (!stopping_)
            emit failed();
    });
}

void Bridge::start(const QString &directory)
{
    worker_.setProgram(directory + "/dotnet/dotnet");
    worker_.setArguments({directory + "/backend/ParadiseVPN.dll"});
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.remove("LD_LIBRARY_PATH");
    environment.remove("DOTNET_ROOT");
    worker_.setProcessEnvironment(environment);
    worker_.start();
}

void Bridge::stop()
{
    stopping_ = true;
    worker_.closeWriteChannel();
    if (worker_.state() != QProcess::NotRunning && !worker_.waitForFinished(9000)) {
        worker_.kill();
        worker_.waitForFinished(1000);
    }
}

void Bridge::updateTheme()
{
    const auto palette = qApp->palette();
    QColor accent("#FFD60A");
    QFile theme(QDir::homePath() + "/.local/state/omarchy/current/theme/colors.toml");
    if (theme.open(QIODevice::ReadOnly)) {
        const QRegularExpression pattern(QStringLiteral(R"rx((?m)^\s*accent\s*=\s*["'](#[0-9a-fA-F]{6})["'])rx"));
        const auto match = pattern.match(QString::fromUtf8(theme.readAll()));
        if (match.hasMatch())
            accent = QColor(match.captured(1));
    }
    const bool dark = palette.color(QPalette::Window).lightness() < 128 ||
        qEnvironmentVariable("XDG_CURRENT_DESKTOP").contains("hyprland", Qt::CaseInsensitive);
    const auto next = QJsonObject{{"hostAccent", accent.name()}, {"hostDark", dark}};
    if (worker_.state() != QProcess::Running || next == theme_)
        return;
    theme_ = next;
    send(next);
}

void Bridge::ready()
{
    if (!state_.isEmpty())
        emit message(QString::fromUtf8(state_));
}

void Bridge::command(const QString &text)
{
    if (text.size() > 65536)
        return;
    auto object = QJsonDocument::fromJson(text.toUtf8()).object();
    if (object.value("cmd").isString())
        send(object);
}

void Bridge::send(const QJsonObject &object)
{
    worker_.write(QJsonDocument(object).toJson(QJsonDocument::Compact) + '\n');
}

void Bridge::readOutput()
{
    pending_ += worker_.readAllStandardOutput();
    qsizetype index;
    while ((index = pending_.indexOf('\n')) >= 0) {
        const auto line = pending_.left(index);
        pending_.remove(0, index + 1);
        const auto object = QJsonDocument::fromJson(line).object();
        const QString type = object.value("type").toString();
        if (type == "state") {
            state_ = line;
            emit message(QString::fromUtf8(line));
        } else if (type == "result") {
            emit message(QString::fromUtf8(line));
        } else if (type == "copy") {
            qApp->clipboard()->setText(object.value("text").toString());
        } else if (type == "open") {
            const QUrl url(object.value("url").toString());
            if (url.isValid() && url.scheme() == "https" && !url.host().isEmpty())
                QDesktopServices::openUrl(url);
        } else if (type == "logs") {
            const QString path = object.value("path").toString();
            if (QDir::isAbsolutePath(path))
                QDesktopServices::openUrl(QUrl::fromLocalFile(path));
        }
    }
}

}
