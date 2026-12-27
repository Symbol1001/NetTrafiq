# NetTrafiq

[English](README.md) | [繁體中文](README.zh-TW.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

<p align="center">
  <img src="assets/hero.jpg" alt="NetTrafiq — Real-Time Network Visibility and Control" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Symbol1001/NetTrafiq/releases/latest"><img src="https://img.shields.io/github/v/release/Symbol1001/NetTrafiq?style=flat-square&color=0ea5e9" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Symbol1001/NetTrafiq?style=flat-square&color=22c55e" alt="License"></a>
  <img src="https://img.shields.io/badge/platform-Windows-0078D4?style=flat-square" alt="Platform">
  <img src="https://img.shields.io/badge/stack-Rust%20%2B%20egui-f97316?style=flat-square" alt="Stack">
  <a href="https://github.com/Symbol1001/NetTrafiq/stargazers"><img src="https://img.shields.io/github/stars/Symbol1001/NetTrafiq?style=flat-square" alt="Stars"></a>
  <a href="https://github.com/Symbol1001/NetTrafiq/releases"><img src="https://img.shields.io/github/downloads/Symbol1001/NetTrafiq/total?style=flat-square&color=22c55e" alt="Downloads"></a>
</p>

<p align="center"><strong>リアルタイムのネットワーク可視化と接続制御</strong><br>
Windows ネイティブデスクトップ · MIT · ローカル優先オフライン</p>

---

## クイックスタート

```powershell
cd desktop-windows
.\build.ps1
# パッケージ：.\pack.ps1
```

または **[Releases](https://github.com/Symbol1001/NetTrafiq/releases/latest)** からビルド済みバイナリを入手できます。

ライセンス：**[MIT](LICENSE)** · 変更履歴：[`CHANGELOG.md`](CHANGELOG.md) · 詳細：[`desktop-windows/README.md`](desktop-windows/README.md)

---

## なぜ NetTrafiq か

バックグラウンドで多数のアプリが通信しているのに、「接続中／未接続」しか見えないことが多いです。NetTrafiq は次を一つの Windows ネイティブアプリにまとめます。

1. **可視化** — ライブ RX/TX 波形、世界地図、本日の要約とアプリ別通信量ランキング、オフライン DNS キャッシュからのドメイン表示、列幅可変テーブル、履歴統計  
2. **制御と C2 ガード** — 個人ファイアウォール（Defender 連動）、オフライン脅威インテル、ライブリスクログ、トレイ高リスク通知、監視モード、わかりやすい日次レポート出力  
3. **ネイティブで軽量** — 純 Rust + `egui`/`eframe`（**Python なし・WebView2 なし**）、テーマ、繁／简／英／日、任意で有効化できる Windows 自動起動（`--minimized`）  
4. **ローカル優先** — 既定は 100% オフライン。API は `127.0.0.1` のみ

---

## スクリーンショット

<p align="center">
  <img src="assets/screenshot-overview.png" alt="NetTrafiq v0.6.6 Windows デスクトップ画面" width="100%">
</p>

---

## リポジトリ構成

```text
.
├── assets/hero.jpg
├── assets/screenshot-overview.png
├── desktop-windows/
├── docs/
├── LICENSE
├── CHANGELOG.md
├── README.md / README.zh-TW.md / README.zh-CN.md / README.ja.md
```

- [`docs/architecture.md`](docs/architecture.md)
- [`docs/api-and-policy.md`](docs/api-and-policy.md)

---

## ダウンロード透明性

既定は **完全オフライン**。任意ダウンロードの詳細は英語版 README を参照。本機パスは `%LOCALAPPDATA%\NetTrafiq\`。オフラインデータの期限切れは通知のみで、確認するまでダウンロードしません。

これらの確認済みダウンロード以外では、利用者が操作したときだけ外部へ接続します。Public IP の更新アイコンで公開 IP を照会し、ヘルプメニューまたはバージョン情報から GitHub Releases を手動確認できます（任意の 7 日通知。自動インストールはしません）。

> **約束：** 既定動作はオフラインのままです。データ取得、Public IP、更新確認は、利用者の操作または通知の確認後にだけ行います。

---

## ライセンス

**[MIT License](LICENSE)**

## データ帰属

- [DB-IP](https://db-ip.com)（CC BY 4.0）、[Feodo](https://feodotracker.abuse.ch/)、[Spamhaus DROP](https://www.spamhaus.org/drop/)、[Emerging Threats](https://rules.emergingthreats.net/)、[Natural Earth](https://www.naturalearthdata.com/)（Public Domain）
