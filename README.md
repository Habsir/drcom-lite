# DrCom Lite

专为配合 **Clash / Mihomo / FlClash TUN** 等虚拟网卡代理工具稳定共存而重写的 **华南理工大学（SCUT）Dr.COM 802.1X** 轻量级 Windows 客户端。

## 为什么做这个？

原版 `DrMain.exe` / `DrClient.exe` 在 Windows 上与 TUN 虚拟网卡共存时，会反复删改系统路由表（调用 `CreateIpForwardEntry` 与 `cmd /c route ADD`）并频繁监听全局网络变化，从而引发：
- 与代理 TUN 的 `auto-route` 互相覆盖打架，导致代理卡死；
- 误判网络环境异常并触发心跳超时，导致自己无故掉线。

**DrCom Lite 的解决思路：**
1. **零系统路由表修改**：绝不增删任何系统路由，不监听全局路由抖动踢自己下线。
2. **二层 802.1X + 三层物理网卡直出**：
   - 802.1X EAP-MD5 直接通过 Npcap 在物理有线网卡链路层收发（`0x888E`），完全不经过 IP 路由表。
   - UDP `61440` 扩展登录与心跳 Socket 显式启用 WinSock `IP_UNICAST_IF` 绑定物理网卡索引，并 `bind()` 到有线网卡 IP，即使同时开启 TUN 虚拟网卡或连接 Wi-Fi，认证报文也只从物理有线网卡直出。
3. **本机安全与优雅运维**：
   - 使用 Windows DPAPI（`CryptProtectData`）加密存储密码（`%APPDATA%\DrComLite\config.json`），不落盘明文密码。
   - 内置 **TUN 共存体检**（一键检测并停止抢占 `61440` 端口的原版进程）、Win32 系统托盘、插线自动连接、断线自动重连、以及 20 秒脱敏抓包诊断工具。

---

## 快速使用

### 方式一：直接下载 EXE（推荐）
1. 前往本仓库 **Releases** 下载 `DrComLite.exe`（或 `DrComLite-win64.zip`）。
2. 确保本机已安装 [Npcap](https://npcap.com/)（若此前用过原版 Dr.COM 客户端，通常已预装）。
3. 双击运行 `DrComLite.exe`：
   - 若 **「TUN 共存与冲突体检」** 提示原版 `DrMain.exe` / `DrClient.exe` 仍在运行，先点击 **「停止原版 Dr.COM」**。
   - 插上有线网线，选择你的物理有线网卡（例如 Realtek / Intel / Killer 等），输入学号和密码点击 **「连接校园网」**。
   - 建议在代理工具的 TUN 配置中将 `stack` 设为 `mixed`，并将认证服务器 `202.38.210.131/32` 加入 `route-exclude-address`。

### 方式二：源码运行
需要 Python 3.10+（Windows 64 位）与 Npcap：
```powershell
pip install -r requirements.txt
pythonw run_gui.pyw          # 启动图形界面（或双击 启动 DrCom Lite.vbs）
python cli.py adapters       # 查看识别的物理网卡与 TUN 网卡
python cli.py doctor         # 执行环境与 TUN 共存体检
```

---

## 本地自行打包 EXE

```powershell
pip install -r requirements.txt pyinstaller
python build_exe.py
```
打包产物位于 `dist/DrComLite.exe` 与 `dist/DrComLite-win64.zip`。

---

## 协议排错

如果校园网网关返回未知响应或握手超时，可展开界面下方的 **「▶ 高级协议设置」**：
- 切换 `DLL Hash` 预设（内置 2023 版与经典 `scutclient` 哈希）或自定义 `Version Hex`；
- 点击 **「抓包诊断 (20s)」** 捕获 `0x888E` 与 `UDP 61440` 报文至 `%APPDATA%\DrComLite\sniff_*.log` 协助排查。

## 致谢与免责声明

- 协议实现参考开源项目 [scutclient](https://github.com/scutclient/scutclient)。
- 本项目仅供个人学习与改善校园网正常使用体验，与学校网络中心及 Dr.COM 官方无任何关联。

## License

[MIT](LICENSE)
