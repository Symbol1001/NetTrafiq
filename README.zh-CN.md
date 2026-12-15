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

<p align="center"><strong>实时网络流量可视化与个人连接管控</strong><br>
Windows 原生桌面版 · MIT · 本机优先离线</p>

---

## 快速开始

```powershell
cd desktop-windows
.\build.ps1
# 打包：.\pack.ps1
```

也可在 **[Releases](https://github.com/Symbol1001/NetTrafiq/releases/latest)** 下载预编译可执行文件。

授权：**[MIT](LICENSE)** · 变更记录：[`CHANGELOG.md`](CHANGELOG.md) · 详细说明：[`desktop-windows/README.md`](desktop-windows/README.md)

---

## 为什么选择 NetTrafiq？

后台程序随时收发数据，用户却常只看到「有联网／没联网」。NetTrafiq 将下列能力收进单一原生 Windows 应用：

1. **可视化** — 实时 RX/TX 波形、世界连接地图、可拖拽栏位表格、历史统计  
2. **管控与 C2 防线** — 个人防火墙、离线威胁情报、实时风险记录、监视模式（基线差异／单一应用）  
3. **原生轻量** — 纯 Rust + `egui`/`eframe`（**零 Python、零 WebView2**），深浅主题，繁中／简中／英／日  
4. **本机优先** — 默认 100% 离线；可选 GeoIP／威胁情报；API 仅绑定 `127.0.0.1`

---

## 仓库结构

```text
.
├── assets/hero.jpg
├── desktop-windows/
├── docs/
├── LICENSE
├── CHANGELOG.md
├── README.md / README.zh-TW.md / README.zh-CN.md / README.ja.md
```

- [`docs/architecture.md`](docs/architecture.md)
- [`docs/api-and-policy.md`](docs/api-and-policy.md)

---

## 外部下载与网络透明声明

默认 **100% 纯离线**。可选下载见英文版完整表格；本机路径为 `%LOCALAPPDATA%\NetTrafiq\`。

> **承诺：** 除用户明确触发的公开资料外，不做其他对外连接。

---

## 授权

**[MIT License](LICENSE)**

## 数据致谢

- [DB-IP](https://db-ip.com)（CC BY 4.0）、[Feodo](https://feodotracker.abuse.ch/)、[Spamhaus DROP](https://www.spamhaus.org/drop/)、[Emerging Threats](https://rules.emergingthreats.net/)、[Natural Earth](https://www.naturalearthdata.com/)（Public Domain）
