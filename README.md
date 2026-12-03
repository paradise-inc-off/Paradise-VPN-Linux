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

## Возможности

- Xray-core Native TUN, TCP и UDP через IPv4, блокировка внешнего IPv6 во время подключения
- Автоматический выбор локации и ручное переключение серверов
- Раздельная маршрутизация сайтов и приложений
- Вход по e-mail или через Telegram, управление подпиской, балансом и устройствами
- Промокоды, подарки, реферальная программа и обращения в поддержку
- Автозапуск, диагностика и подписанные автообновления

## Запуск

[Готовые сборки в GitHub Releases](https://github.com/paradise-inc-off/Paradise-VPN-Linux/releases)

Файл `dist/Paradise-VPN-Linux-x86_64.AppImage` собран для x86-64 на Arch Linux с glibc 2.44. Qt, .NET и Xray-core 26.11.9 входят в AppImage. При запуске из файлового менеджера может потребоваться выставить разрешение на выполнение.

```sh
chmod +x dist/Paradise-VPN-Linux-x86_64.AppImage
./dist/Paradise-VPN-Linux-x86_64.AppImage
```

В среде без FUSE можно запустить с аргументом `--appimage-extract-and-run`.

Войдите с учётной записью Paradise VPN и выберите локацию либо Auto. Приложение использует API кабинета и профили Remnawave XRAY_JSON из Windows-версии. Сеанс сохраняется через Secret Service при наличии `secret-tool` и работающего хранилища паролей. Иначе после перезапуска потребуется снова войти.

TUN направляет IPv4 через Xray и блокирует внешний IPv6 на время подключения. Для подключения нужны `/dev/net/tun`, `pkexec`, агент Polkit, `setpriv` настроенный `systemd-resolved`, `nftables`, `flock` и Python 3.

На рабочем столе с системным треем закрытие окна скрывает его. Для выхода и отключения VPN выберите Quit в меню трея. Журналы доступны в настройках и сохраняются в `${XDG_DATA_HOME:-~/.local/share}/paradise-vpn/logs`. Проверка обновлений использует [релизы Paradise VPN для Linux](https://github.com/paradise-inc-off/Paradise-VPN-Linux/releases). При включённых автообновлениях приложение проверяет релизы при запуске и каждые шесть часов. Оно проверяет подпись версии, имени, размера и SHA-256 встроенным открытым ключом и заменяет AppImage после проверки скачанного файла. Обновление применяется при следующем запуске.

## Лицензия

Код клиента Paradise VPN для Linux и скрипты сборки распространяются по
[GPL-3.0-only](LICENSE.txt). Условия для брендинга и сторонних компонентов
указаны в [COPYRIGHT.md](COPYRIGHT.md) и
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

При публикации AppImage предоставьте соответствующие исходники для той же
версии, включая скрипты сборки. Закрытый ключ подписи в публикацию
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

## Trademark Policy

See [TRADEMARKS.md](TRADEMARKS.md) for permitted uses of the Paradise VPN brand, including redistribution and third-party packaging.
