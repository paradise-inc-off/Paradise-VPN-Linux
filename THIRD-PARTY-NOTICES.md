# Компоненты Paradise VPN для Linux

- [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/v26.11.9) распространяется по MPL-2.0. Ядро пересобирается из закреплённого исходного архива с обновлёнными Go-зависимостями по сценарию `bin/rebuild-xray`. Лицензия, информация о сборке и версии модулей включены в AppImage.
- Qt 6 и Qt WebEngine поставляются как динамические библиотеки из Arch Linux. Манифест нативных библиотек находится в `usr/share/licenses/native-components.tsv`. Условия лицензирования Qt и Chromium включены в `usr/share/licenses`. Исходники пакетов доступны через [Arch Linux Packaging](https://gitlab.archlinux.org/archlinux/packaging/packages/qt6-webengine) и [Qt Code Review](https://code.qt.io/).
- [Microsoft .NET 10](https://github.com/dotnet/runtime) распространяется по MIT. Файлы лицензий пакетов включены в `usr/share/licenses`.
- В интерфейсе используются React, Material UI, Emotion, Phosphor Icons, Flag Icons и шрифт Onest. Версии зависимостей указаны в `web/package-lock.json`. Манифест и файлы уведомлений пакетов интерфейса включены в `usr/share/licenses/web`. Лицензии Flag Icons и Onest включены в ресурсы интерфейса.
