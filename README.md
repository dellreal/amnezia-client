# AmneziaVPN by dellreal

[<img src="https://github.githubassets.com/images/icons/emoji/unicode/1f1f7-1f1fa.png?v8" width="20" height="20" alt=""> Русский](README.md) | [<img src="https://github.githubassets.com/images/icons/emoji/unicode/1f1ec-1f1e7.png?v8" width="20" height="20" alt=""> English](README_EN.md)

[![Версия 5.1.1.11](https://img.shields.io/badge/%D0%92%D0%B5%D1%80%D1%81%D0%B8%D1%8F-5.1.1.11-blue)](https://github.com/amnezia-vpn/amnezia-client)
[![Ревизия 2](https://img.shields.io/badge/%D0%A0%D0%B5%D0%B2%D0%B8%D0%B7%D0%B8%D1%8F-2-orange)](https://github.com/dellreal/amnezia-client/releases)
[![Загрузки](https://img.shields.io/github/downloads/dellreal/amnezia-client/total?label=%D0%97%D0%B0%D0%B3%D1%80%D1%83%D0%B7%D0%BA%D0%B8)](https://github.com/dellreal/amnezia-client/releases)
[![GitHub Stars](https://img.shields.io/github/stars/dellreal/amnezia-client)](https://github.com/dellreal/amnezia-client/stargazers)
[![Лицензия GPL-3.0](https://img.shields.io/github/license/dellreal/amnezia-client?label=%D0%9B%D0%B8%D1%86%D0%B5%D0%BD%D0%B7%D0%B8%D1%8F)](LICENSE)

Форк [AmneziaVPN](https://github.com/amnezia-vpn/amnezia-client) для **Windows x64** с автоматическим обновлением списков исключений и внутренней маршрутизацией AmneziaWG.

**[Скачать Portable или установщик](https://github.com/dellreal/amnezia-client/releases/latest)** · [Настройка и сборка](deploy/WINDOWS_DELLREAL.md)

**Важно.** Установщик заменит оригинальный клиент AmneziaVPN, если он уже установлен.

## Что изменилось

- **Списки исключений.** Клиент по расписанию загружает списки исключений из выбранных источников на GitHub. При импорте или подключении объединяет их с личными правилами из `amnezia_my.json`.
- **Раздельное туннелирование AmneziaWG.** Встроенный маршрутизатор обрабатывает IPv4-исключения без добавления тысяч маршрутов в таблицу маршрутизации Windows.
- **Защищённый DNS.** Для штатной пары DNS-серверов Amnezia встроенный прокси отправляет запросы через VPN в Google DNS по DoH. Если DoH недоступен, использует DoT.
- **Запуск AmneziaWG.** Клиент передаёт конфигурацию через защищённую область памяти. В журнал регистрации служб Windows попадает одноразовый идентификатор без ключей AWG.
- **Пинг серверов.** Клиент показывает задержку в списке серверов (не локаций).

## Личные исключения

Папка по умолчанию — `%APPDATA%\AmneziaVPN.ORG\AmneziaVPN\lists`. Выбранная ранее папка сохраняется. Изменить её можно в разделе **Настройки → Обновление списков**.

1. Выберите источники [lib4u](https://github.com/lib4u/amnezia-tunneling-ru) и/или [w1zardz](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling) и нажмите **Обновить сейчас**. Клиент сохранит общий список в `amnezia.json`.
2. Добавьте свои домены, IPv4-адреса или подсети и нажмите **Импорт**. Клиент сохранит ручные исключения в `amnezia_my.json` и применит оба списка.

При первом импорте клиент создаст личный файл, если его ещё нет. Его можно [редактировать вручную](deploy/WINDOWS_DELLREAL.md#файлы-в-выбранной-папке). Обновление с GitHub меняет только общий список.

[Оригинальный проект и документация](https://github.com/amnezia-vpn/amnezia-client#readme) · [Лицензии компонентов](THIRD_PARTY_LICENSES.md)
