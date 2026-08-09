# ReVoHive

[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/License-PolyForm--Noncommercial--1.0.0-blue.svg)](https://polyformproject.org/licenses/noncommercial/1.0.0)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](apps/vohive/go.mod)
[![Vue 3](https://img.shields.io/badge/Vue-3-42b883?logo=vue.js)](apps/web/package.json)
[![CI](https://github.com/revohive/revohive/actions/workflows/ci.yml/badge.svg)](https://github.com/revohive/revohive/actions/workflows/ci.yml)

> [!CAUTION]
> 本项目为原VoHive项目的延续，原项目已删库。本项目部分使用了逆向工程重建了vowifi-go模块，但尚未也不承诺完全还原原版功能。本项目仅供个人自用，因违规使用造成的一切法律责任由使用者自行承担，与本项目作者及贡献者无关。

> 面向高通 4G/LTE/5G 模组（Quectel EC20/EC25/EC21/EG25/EM20 等）的综合管理与代理服务平台。


ReVoHive 把模组热插拔管理、SOCKS5/HTTP 代理编排、短信收发、VoWiFi/IMS 通话、eSIM 全生命周期管理整合到一个服务里,并提供一套现代化的响应式 Web 管理后台。

## VoWiFi当前进度

- [x] 运营商与身份
- [x] EAP-AKA
- [x] SWu IKEv2/IPSec
- [x] IMS 与 SMS-over-IP
- [ ] E911

暂不考虑提供语音转发功能。

### 已测试的运营商

> [!NOTE]
> 当前未实现E911，所以美卡无法拉起VoWiFi。

- Vodafone DE
- O2 DE
- Giffgaff

## 核心特性

| 模块 | 说明 |
| --- | --- |
| 多模组并发管理 | USB 热插拔自动发现(ttyUSB 等)、多设备实时状态监控 |
| 轻量级代理引擎 | 内建 SOCKS5 / HTTP 代理内核,支持多实例并发;基于 `SO_BINDTODEVICE` 按设备网卡严格绑定出站流量 |
| 通信与短信中心 | 统一界面/API 处理 AT 短信收发、会话与联系人管理、USSD 交互,短信落库可查 |
| eSIM 管理 | 通过 AT 指令通道直接管理 eSIM 芯片,支持 Profile 下载、启用/停用、重命名、删除 |
| 全渠道通知 | 重要短信及系统告警可推送至 Telegram、Email、PushPlus、Bark、飞书(Lark/Feishu)、QQ 等 |
| 多架构构建 | 原生支持 amd64 / arm64 / arm7 跨平台编译,路由器到边缘节点均可部署 |

## 架构与技术栈

- **Backend**:Go 1.26+(Gin、GORM、Viper、euicc-go)
- **Frontend**:Vue 3 + Vite + TailwindCSS + Element Plus
- **Database**:SQLite(`vohive.db`)
- **CI/CD**:GitHub Actions 自动测试、nightly 构建、正式二进制与多架构容器发布

## Monorepo 结构

```text
.
├── apps/
│   ├── vohive/              # 主 Go 服务与嵌入式 Web 资源
│   └── web/                 # Vue 管理端
├── packages/
│   ├── qqbot/               # QQ Bot Go 库
│   ├── quectel-qmi-go/      # QMI 协议栈与连接管理器
│   └── vowifi-go/           # VoWiFi/IMS 引擎
├── go.work                  # Go 多模块工作区
├── Makefile                 # 全仓测试与构建入口
└── Dockerfile               # 本地与 CI 共用的镜像构建入口
```

各 Go module 保留独立模块路径和依赖清单，由根目录 `go.work` 统一组织；主服务同时显式引用仓库内 package，确保在远端模块不可用时仍可离线构建。

## 开发与构建

```bash
# 全仓 Go 测试、前端 lint 和类型检查
make test

# 构建前端并生成 linux/amd64 后端二进制
make build

# 构建全部支持的 Linux 架构
make build-all

# 复用上一次构建的前端产物，仅重新编译全部后端架构
make build-no-frontend

# 构建容器镜像
docker compose build
```

## 发布通道

- 每个 `main` 提交通过 CI 后都会生成保留 7 天的 `amd64`、`arm64`、`armv7` nightly artifacts。
- 每天香港时间 02:00 检查 `main`；仅当最新提交尚未发布时，创建带校验和的 GitHub prerelease。也可以从 Actions 手动触发。
- `v*` tag 是唯一的正式发布入口，会创建 GitHub Release 并推送 `ghcr.io/revohive/revohive` 多架构容器。
- 稳定版和 nightly 使用各自的 GitHub Release 通道，程序会根据自身版本自动选择对应通道检查更新。

容器部署方式见 [CONTAINER.md](CONTAINER.md)。

## 免责声明

- **用途定位**:本项目主要面向个人学习、技术研究与功能测试场景,不建议直接用于生产环境或关键业务系统;由此产生的部署及使用风险由使用者自行承担。
- **非官方项目**:VoHive 为第三方独立开发的开源软件,与 Quectel(高通模组厂商)、高通公司及其他任何模组/芯片厂商均无官方关联、授权或合作关系,亦不对模组硬件本身的功能、质量或安全性负责。
- **合规使用**:使用本项目搭建的服务时,请自行确保符合所在地区的法律法规及电信运营商的服务条款,不得用于任何违法违规用途。因违规使用造成的一切法律责任由使用者自行承担,与本项目作者及贡献者无关。
- **无担保**:本软件按"现状"提供,不附带任何明示或暗示的担保,包括但不限于适销性、特定用途适用性及不侵权担保。因使用或无法使用本软件(含数据丢失、设备异常、业务中断等)造成的任何直接或间接损失,作者及贡献者不承担任何责任。

## License

本项目基于 [PolyForm Noncommercial License 1.0.0](LICENSE) 开源,**仅限非商业用途**:可自由查看、使用、修改、分发源码用于个人学习、研究、测试等非商业场景;**禁止任何形式的商业使用**(包括但不限于销售、提供付费服务、用于盈利性产品或业务)。如需商业授权,请联系作者另行协商。
