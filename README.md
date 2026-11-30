<p align="center">
  <img src="banner.png" alt="Paradise VPN" width="700">
</p>

<p align="center">
<a href="https://github.com/paradise-inc-off/Paradise-VPN-Linux/stargazers"><img src="https://img.shields.io/github/stars/paradise-inc-off/Paradise-VPN-Linux?style=for-the-badge&logo=github" alt="GitHub Stars"></a>
<a href="https://github.com/paradise-inc-off/Paradise-VPN-Linux/releases"><img src="https://img.shields.io/github/downloads/paradise-inc-off/Paradise-VPN-Linux/total?style=for-the-badge&logo=github" alt="Downloads"></a>
<a href="https://github.com/paradise-inc-off/Paradise-VPN-Linux/releases/latest"><img src="https://img.shields.io/github/v/release/paradise-inc-off/Paradise-VPN-Linux?style=for-the-badge&logo=github" alt="Latest Release"></a>
<a href="https://github.com/paradise-inc-off/Paradise-VPN-Linux/releases/latest"><img src="https://img.shields.io/github/release-date/paradise-inc-off/Paradise-VPN-Linux?style=for-the-badge&logo=github" alt="Release Date"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Linux%20x64-0078D4?style=for-the-badge&logo=linux&logoColor=white" alt="Linux">
</p>

# Paradise VPN для Linux

![Экран входа Paradise VPN](ui/preview.png)

## Возможности

- Xray-core Native TUN, TCP и UDP через IPv4, блокировка внешнего IPv6 во время подключения
- Автоматический выбор локации и ручное переключение серверов
- Раздельная маршрутизация сайтов и приложений
- Вход по e-mail или через Telegram, управление подпиской, балансом и устройствами
- Промокоды, подарки, реферальная программа и обращения в поддержку
- Автозапуск, диагностика и подписанные автообновления

## Запуск

[Готовые сборки в GitHub Releases](https://github.com/paradise-inc-off/Paradise-VPN-Linux/releases)

Файл `dist/Paradise-VPN-Linux-x86_64.AppImage` собран для x86-64 на Omarchy / Arch Linux с glibc 2.44. Qt, .NET и Xray-core 26.11.9 входят в AppImage. При запуске из файлового менеджера может потребоваться выставить разрешение на выполнение.

```sh
chmod +x dist/Paradise-VPN-Linux-x86_64.AppImage
./dist/Paradise-VPN-Linux-x86_64.AppImage
```

В среде без FUSE можно запустить с аргументом `--appimage-extract-and-run`.

Войдите с учётной записью Paradise VPN и выберите локацию либо Auto. Приложение использует API кабинета и профили Remnawave XRAY_JSON из Windows-версии. Сеанс сохраняется через Secret Service при наличии `secret-tool` и работающего хранилища паролей. Иначе после перезапуска потребуется снова войти.

TUN направляет IPv4 через Xray и блокирует внешний IPv6 на время подключения. Для подключения нужны `/dev/net/tun`, `pkexec`, агент Polkit, `setpriv` настроенный `systemd-resolved`, `nftables`, `flock` и Python 3.

На рабочем столе с системным треем закрытие окна скрывает его. Для выхода и отключения VPN выберите Quit в меню трея. Журналы доступны в настройках и сохраняются в `${XDG_DATA_HOME:-~/.local/share}/paradise-vpn/logs`. Проверка обновлений использует [релизы Paradise VPN для Linux](https://github.com/paradise-inc-off/Paradise-VPN-Linux/releases). При включённых автообновлениях приложение проверяет релизы при запуске и каждые шесть часов. Оно проверяет подпись версии, имени, размера и SHA-256 встроенным открытым ключом и заменяет AppImage после проверки скачанного файла. Обновление применяется при следующем запуске.

### Системный помощник TUN

Для установки помощника можно выполнить `bin/install-tun-access`. При подключении Polkit запрашивает пароль администратора. Установщик удаляет прежнее правило запуска без пароля. Он копирует проверенную версию Xray и валидатор в системный каталог. Для обновления уже установленного помощника повторите установку.

## Сборка

На Arch Linux нужны qmake6, Qt 6 WebEngine и WebChannel, компилятор C++, .NET SDK 10, .NET Runtime 10, Node.js, npm, squashfs-tools, curl и unzip.

```sh
bin/fetch-xray
bin/fetch-qt-webengine
bin/test
bin/build
APPIMAGE_RUNTIME=/path/to/runtime-x86_64 bin/package
```

Используйте официальный [AppImage Type 2 Runtime](https://github.com/AppImage/type2-runtime/releases/tag/continuous). Для сборки с SDK вне PATH задайте `DOTNET_SDK=/path/to/dotnet`. По умолчанию пакет берёт .NET Runtime из `/usr/share/dotnet`. Переопределить путь можно через `DOTNET_RUNTIME_ROOT`. Рядом с AppImage создаётся файл SHA-256.

Релизная сборка прогоняет `ParadiseVPN.dll` через Obfuscar из локального манифеста .NET. Приложение сохраняет совместимость JSON-моделей API и файлов сессий. Карта имён остаётся в локальном каталоге `build/obfuscated/`. Подпишите AppImage командой `bin/sign-release /путь/к/закрытому-ключу.pem`. В релизе GitHub с тегом `v<Version>` разместите AppImage, `.AppImage.sig` и `.AppImage.sha256` из `dist/`. Закрытый ключ хранится отдельно от проекта. Публичный ключ находится в `backend/Resources/update-public.pem`.

## Лицензия

Код клиента Paradise VPN для Linux и скрипты сборки распространяются по
[GPL-3.0-only](LICENSE.txt). Условия для брендинга и сторонних компонентов
указаны в [COPYRIGHT.md](COPYRIGHT.md) и
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

При публикации AppImage предоставьте соответствующие исходники для той же
версии, включая скрипты сборки и обфускации. Закрытый ключ подписи в публикацию
не входит.

## Официальные ресурсы

🌐 **Сайт:** https://paradisevpn.su

📢 **Telegram:** [@para_dise_vpn](https://t.me/para_dise_vpn)

🤖 **Telegram-бот:** [@paradise_vpn_bot](https://t.me/paradise_vpn_bot)

👤 **Личный кабинет:** https://cabinet.paradisevpn.su

---

<p align="center">
  <b>Paradise VPN for Linux</b><br>
  Быстро. Удобно. Нативно.
</p>
