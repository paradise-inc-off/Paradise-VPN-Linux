#pragma once

#include <QJsonObject>
#include <QProcess>

namespace ParadiseDesktop {

class Bridge : public QObject {
    Q_OBJECT
public:
    explicit Bridge(QObject *owner);

    void start(const QString &directory);

    void stop();

    void updateTheme();

public slots:
    void ready();

    void command(const QString &text);

signals:
    void message(const QString &json);
    void failed();

private:
    void send(const QJsonObject &object);

    void readOutput();

    QProcess worker_;
    QByteArray pending_;
    QByteArray state_;
    QJsonObject theme_;
    bool stopping_ = false;
};

}
