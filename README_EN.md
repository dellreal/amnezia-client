# AmneziaVPN by dellreal

[<img src="https://github.githubassets.com/images/icons/emoji/unicode/1f1f7-1f1fa.png?v8" width="20" height="20" alt=""> Русский](README.md) | [<img src="https://github.githubassets.com/images/icons/emoji/unicode/1f1ec-1f1e7.png?v8" width="20" height="20" alt=""> English](README_EN.md)

[![Base AmneziaVPN 5.1.1.11](https://img.shields.io/badge/AmneziaVPN-5.1.1.11-blue)](https://github.com/amnezia-vpn/amnezia-client)
[![dellreal Revision 2](https://img.shields.io/badge/dellreal-Revision%202-orange)](https://github.com/dellreal/amnezia-client/releases)
[![Asset downloads](https://img.shields.io/github/downloads/dellreal/amnezia-client/total?label=asset%20downloads)](https://github.com/dellreal/amnezia-client/releases)
[![GitHub Stars](https://img.shields.io/github/stars/dellreal/amnezia-client)](https://github.com/dellreal/amnezia-client/stargazers)
[![GPL-3.0](https://img.shields.io/github/license/dellreal/amnezia-client)](LICENSE)

A **Windows x64** fork of [AmneziaVPN](https://github.com/amnezia-vpn/amnezia-client) with scheduled updates for exclusion lists and built-in AmneziaWG routing.

**[Download Portable or the installer](https://github.com/dellreal/amnezia-client/releases/latest)** · [Setup and build guide (Russian)](deploy/WINDOWS_DELLREAL.md)

**Important.** The installer replaces any existing installation of the official AmneziaVPN client.

## What changed

- **Exclusion lists.** The client downloads exclusion lists from selected GitHub sources on a schedule. When you import lists or connect, it merges them with your rules from `amnezia_my.json`.
- **AmneziaWG split tunneling.** The built-in router handles IPv4 exclusions without adding thousands of entries to the Windows routing table.
- **Encrypted DNS.** For the standard Amnezia DNS server pair, the built-in proxy sends queries through the VPN to Google DNS over DoH and falls back to DoT.
- **AmneziaWG startup.** The client passes the configuration through protected shared memory. The Windows service registration event records a one-time identifier without AWG keys.
- **Server latency.** The client shows ping times in the server list (not the location list).

## Personal exclusions

The default folder is `%APPDATA%\AmneziaVPN.ORG\AmneziaVPN\lists`. If you already selected a different folder in the list update settings, the client keeps using it.

1. Select [lib4u](https://github.com/lib4u/amnezia-tunneling-ru), [w1zardz](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling), or both and choose **Update now**. The client saves the combined list to `amnezia.json`.
2. Add your domains, IPv4 addresses or subnets and choose **Import**. The client saves manual exclusions to `amnezia_my.json` and applies both lists.

The first import creates the personal file if missing. You can [edit it by hand](deploy/WINDOWS_DELLREAL.md#файлы-в-выбранной-папке). GitHub updates only change the shared list.

[Upstream project and documentation](https://github.com/amnezia-vpn/amnezia-client#readme) · [Third-party licenses](THIRD_PARTY_LICENSES.md)
