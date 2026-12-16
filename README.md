# RAMORS VPN (Windows Client)

Фирменный клиент **RAMORS VPN** на **Rust + Tauri v2** поверх OpenConnect + Wintun.

## Возможности
- Автоматический опрос удалённого конфига `config.json` с GitHub (смена домена/порта без переустановки клиента).
- Ручное переопределение сервера и DNS в настройках.
- Группы `team` и `admins` (с опциональным полем 2FA TOTP).
- Безопасное хранение паролей в Диспетчере учётных данных Windows (Windows Credential Manager).
- Сворачивание в системный трей с индикацией статуса (серый / зелёный) и защитой от «зависших» процессов через Windows Job Object.
- Тёмная и светлая тема в стиле RAMORS.
- Подписанные автообновления через GitHub Releases (`latest.json`).

## Сборка нового релиза
```bash
git tag v1.0.0
git push origin v1.0.0
```
Через 5–8 минут готовый установщик `RAMORS VPN_1.0.0_x64-setup.exe` и файл `latest.json` появятся в разделе [Releases](https://github.com/Danil-Ramors/ramors-vpn/releases).

## Структура
```
src-tauri/src/
  main.rs, lib.rs     Tauri: команды, трей, окно
  config.rs           удалённый config.json, настройки пользователя
  vpn/
    mod.rs            состояние, VpnManager, start_vpn / stop_vpn
    parse.rs          разбор строк OpenConnect (чистые функции + тесты)
    network.rs        PowerShell: DNS/NRPT, очистка маршрутов, диагностика
    win.rs            WinAPI: Job Object, корректное завершение через Ctrl+C
ui/                   интерфейс (HTML/CSS/JS)
```

## Если после отключения VPN не подключается снова
Раньше `openconnect.exe` убивался принудительно и не успевал убрать маршруты и адрес туннеля.
Теперь он завершается через Ctrl+C, а остатки дополнительно чистятся при отключении, при запуске
приложения и перед каждым подключением. Если всё же что-то зависло — вкладка диагностики,
кнопка **«Починить сеть»** (VPN должен быть отключён).

## Тесты
```bash
cargo test --manifest-path src-tauri/Cargo.toml --lib
```
