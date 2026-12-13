# RAMORS VPN (Windows Client)

Фирменный клиент **RAMORS VPN** на **Rust + Tauri v2** поверх OpenConnect + Wintun.

## Возможности
- Автоматический опрос удалённого конфига `config.json` с GitHub (смена домена/порта без переустановки клиента).
- Ручное переопределение сервера, URL доски и SHA-256 пина сертификата в настройках.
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
