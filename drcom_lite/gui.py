"""DrCom Lite 现代浅色卡片式桌面界面（Tkinter + Win32 托盘 + 实时 TUN 体检）。"""

from __future__ import annotations

import ctypes
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, scrolledtext, ttk
from typing import Optional

from . import APP_NAME, APP_VERSION, WINDOW_TITLE
from .config import (
    AppConfig,
    get_autostart_enabled,
    load_config,
    save_config,
    set_autostart_enabled,
)
from .engine import AuthConfig, AuthState, DrComEngine, EngineStats, STATE_LABELS, run_sniff_diagnostic
from .icons import ensure_icons
from .npcap_io import is_npcap_available
from .protocol import CLASSIC_HASH_SCUTCLIENT, DEFAULT_HASH_LOCAL, DEFAULT_VERSION_HEX
from .tray import WinTrayIcon
from .win_net import AdapterInfo, detect_environment_health, list_adapters, stop_official_drcom

BG_ROOT = "#F3F6FA"
BG_CARD = "#FFFFFF"
BORDER_COLOR = "#DCE3EC"
TEXT_PRIMARY = "#0F172A"
TEXT_MUTED = "#64748B"
ACCENT_BLUE = "#2563EB"
ACCENT_BLUE_HOVER = "#1D4ED8"
COLOR_ONLINE = "#10B981"
COLOR_WARN = "#F59E0B"
COLOR_OFFLINE = "#94A3B8"
COLOR_ERROR = "#EF4444"


def enable_windows_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class DrComLiteApp:
    """DrCom Lite 主界面控制器。"""

    def __init__(
        self,
        root: tk.Tk,
        enable_tray: bool = True,
        start_minimized: bool = False,
        launcher_script: Optional[Path] = None,
    ) -> None:
        self.root = root
        self._enable_tray = enable_tray
        self._launcher_script = launcher_script or (Path(__file__).resolve().parent.parent / "run_gui.pyw")
        self._closing = False
        self._timer_id: Optional[str] = None
        self._health_timer_id: Optional[str] = None
        self._adapters: list[AdapterInfo] = []
        self._adapter_labels: list[str] = []
        self._sniff_running = False
        self._tray: Optional[WinTrayIcon] = None

        self._config: AppConfig = load_config()
        self._engine = DrComEngine(
            on_log=self._on_engine_log,
            on_state=self._on_engine_state,
        )
        self._latest_stats = EngineStats()

        self._setup_window()
        self._build_styles()
        self._build_ui()
        self._bind_state_from_config()
        self._refresh_adapters(initial=True)
        self._refresh_health()

        if self._enable_tray:
            self._init_tray()

        self.root.protocol("WM_DELETE_WINDOW", self._on_window_close)
        self._schedule_tick()
        self._schedule_health_poll()

        if start_minimized and self._tray is not None:
            self.root.after(100, self.hide_to_tray)

        # 启动后如果已保存凭据、开启插线自动连、且当前网卡已插线且无原版抢端口，则自动连
        if (
            self._config.auto_connect_on_link_up
            and self._config.username
            and self._config.password
        ):
            self.root.after(450, self._maybe_auto_connect_on_launch)

    def _setup_window(self) -> None:
        self.root.title(WINDOW_TITLE)
        self.root.configure(bg=BG_ROOT)
        self.root.geometry("580x760")
        self.root.minsize(540, 660)
        try:
            icons = ensure_icons()
            self._icon_paths = icons
            if icons.get("app") and icons["app"].exists():
                self.root.iconbitmap(default=str(icons["app"]))
        except Exception:
            self._icon_paths = {}

    def _build_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TFrame", background=BG_ROOT)
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("TLabel", background=BG_CARD, foreground=TEXT_PRIMARY, font=("Microsoft YaHei UI", 9))
        style.configure("Muted.TLabel", background=BG_CARD, foreground=TEXT_MUTED, font=("Microsoft YaHei UI", 8))
        style.configure("Title.TLabel", background=BG_CARD, foreground=TEXT_PRIMARY, font=("Microsoft YaHei UI", 12, "bold"))
        style.configure("TCheckbutton", background=BG_CARD, foreground=TEXT_PRIMARY, font=("Microsoft YaHei UI", 9))
        style.configure("TCombobox", font=("Microsoft YaHei UI", 9))
        style.configure("TEntry", font=("Microsoft YaHei UI", 9))

    def _make_card(self, parent: tk.Widget, pady: tuple[int, int] = (0, 8)) -> tk.Frame:
        outer = tk.Frame(parent, bg=BG_CARD, highlightbackground=BORDER_COLOR, highlightthickness=1, bd=0)
        outer.pack(fill=tk.X, pady=pady)
        inner = tk.Frame(outer, bg=BG_CARD, padx=14, pady=10)
        inner.pack(fill=tk.BOTH, expand=True)
        return inner

    def _build_ui(self) -> None:
        container = tk.Frame(self.root, bg=BG_ROOT, padx=14, pady=12)
        container.pack(fill=tk.BOTH, expand=True)

        # 1. 顶部状态卡片
        status_card = self._make_card(container, pady=(0, 8))
        top_row = tk.Frame(status_card, bg=BG_CARD)
        top_row.pack(fill=tk.X)

        self._dot_canvas = tk.Canvas(top_row, width=16, height=16, bg=BG_CARD, highlightthickness=0)
        self._dot_canvas.pack(side=tk.LEFT, padx=(0, 8))
        self._dot_id = self._dot_canvas.create_oval(2, 2, 14, 14, fill=COLOR_OFFLINE, outline="")

        self._state_label = tk.Label(
            top_row, text="未连接", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Microsoft YaHei UI", 12, "bold")
        )
        self._state_label.pack(side=tk.LEFT)

        self._uptime_label = tk.Label(
            top_row, text="在线时长 --:--:--", bg=BG_CARD, fg=TEXT_MUTED, font=("Microsoft YaHei UI", 9)
        )
        self._uptime_label.pack(side=tk.RIGHT)

        sub_row = tk.Frame(status_card, bg=BG_CARD)
        sub_row.pack(fill=tk.X, pady=(4, 0))
        self._metrics_label = tk.Label(
            sub_row,
            text=f"{APP_NAME} v{APP_VERSION} · 零路由修改 · 物理网卡直出",
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Microsoft YaHei UI", 8),
        )
        self._metrics_label.pack(side=tk.LEFT)

        # 2. 认证表单卡片
        form_card = self._make_card(container, pady=(0, 8))

        row1 = tk.Frame(form_card, bg=BG_CARD)
        row1.pack(fill=tk.X, pady=(0, 6))
        tk.Label(row1, text="学号/账号", width=9, anchor=tk.W, bg=BG_CARD, fg=TEXT_PRIMARY, font=("Microsoft YaHei UI", 9)).pack(side=tk.LEFT)
        self._var_user = tk.StringVar()
        ttk.Entry(row1, textvariable=self._var_user, width=22).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 12))

        tk.Label(row1, text="密码", width=5, anchor=tk.W, bg=BG_CARD, fg=TEXT_PRIMARY, font=("Microsoft YaHei UI", 9)).pack(side=tk.LEFT)
        self._var_pass = tk.StringVar()
        self._pass_entry = ttk.Entry(row1, textvariable=self._var_pass, show="*", width=18)
        self._pass_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self._show_pwd = False
        self._btn_eye = tk.Button(
            row1,
            text="显",
            width=3,
            relief=tk.FLAT,
            bg="#E2E8F0",
            fg=TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 8),
            command=self._toggle_password_visibility,
        )
        self._btn_eye.pack(side=tk.LEFT, padx=(4, 0))

        row2 = tk.Frame(form_card, bg=BG_CARD)
        row2.pack(fill=tk.X, pady=(0, 6))
        tk.Label(row2, text="认证网卡", width=9, anchor=tk.W, bg=BG_CARD, fg=TEXT_PRIMARY, font=("Microsoft YaHei UI", 9)).pack(side=tk.LEFT)
        self._var_adapter = tk.StringVar()
        self._cmb_adapter = ttk.Combobox(row2, textvariable=self._var_adapter, state="readonly")
        self._cmb_adapter.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self._cmb_adapter.bind("<<ComboboxSelected>>", lambda _e: self._on_adapter_changed())

        self._link_badge = tk.Label(
            row2,
            text="检测中",
            bg="#E2E8F0",
            fg=TEXT_PRIMARY,
            padx=6,
            pady=2,
            font=("Microsoft YaHei UI", 8, "bold"),
        )
        self._link_badge.pack(side=tk.LEFT, padx=(6, 4))

        tk.Button(
            row2,
            text="刷新",
            relief=tk.FLAT,
            bg="#E2E8F0",
            fg=TEXT_PRIMARY,
            padx=8,
            font=("Microsoft YaHei UI", 8),
            command=lambda: (self._refresh_adapters(), self._refresh_health()),
        ).pack(side=tk.LEFT)

        # 选项行
        row3 = tk.Frame(form_card, bg=BG_CARD)
        row3.pack(fill=tk.X, pady=(2, 8))
        self._var_remember = tk.BooleanVar()
        self._var_auto_link = tk.BooleanVar()
        self._var_auto_reconn = tk.BooleanVar()
        self._var_autostart = tk.BooleanVar()
        self._var_min_tray = tk.BooleanVar()

        ttk.Checkbutton(row3, text="记住密码", variable=self._var_remember).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Checkbutton(row3, text="插线自动连", variable=self._var_auto_link).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Checkbutton(row3, text="断线重连", variable=self._var_auto_reconn).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Checkbutton(
            row3, text="开机自启", variable=self._var_autostart, command=self._on_autostart_toggled
        ).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Checkbutton(row3, text="关闭到托盘", variable=self._var_min_tray).pack(side=tk.LEFT)

        # 主操作按钮行
        row4 = tk.Frame(form_card, bg=BG_CARD)
        row4.pack(fill=tk.X)
        self._btn_connect = tk.Button(
            row4,
            text="连接校园网",
            bg=ACCENT_BLUE,
            fg="#FFFFFF",
            activebackground=ACCENT_BLUE_HOVER,
            activeforeground="#FFFFFF",
            relief=tk.FLAT,
            font=("Microsoft YaHei UI", 10, "bold"),
            pady=6,
            command=self._on_connect_clicked,
        )
        self._btn_connect.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        self._btn_disconnect = tk.Button(
            row4,
            text="断开注销",
            bg="#E2E8F0",
            fg=TEXT_PRIMARY,
            relief=tk.FLAT,
            font=("Microsoft YaHei UI", 10),
            pady=6,
            padx=16,
            state=tk.DISABLED,
            command=self._on_disconnect_clicked,
        )
        self._btn_disconnect.pack(side=tk.LEFT)

        # 3. TUN 共存体检卡片
        health_card = self._make_card(container, pady=(0, 8))
        h_head = tk.Frame(health_card, bg=BG_CARD)
        h_head.pack(fill=tk.X, pady=(0, 4))
        tk.Label(
            h_head,
            text="TUN 共存与冲突体检",
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 9, "bold"),
        ).pack(side=tk.LEFT)

        self._btn_stop_official = tk.Button(
            h_head,
            text="停止原版 Dr.COM",
            bg="#FEE2E2",
            fg="#B91C1C",
            relief=tk.FLAT,
            padx=8,
            pady=1,
            font=("Microsoft YaHei UI", 8, "bold"),
            command=self._on_stop_official_clicked,
        )
        self._btn_stop_official.pack(side=tk.RIGHT, padx=(6, 0))

        tk.Button(
            h_head,
            text="重新体检",
            bg="#E2E8F0",
            fg=TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=8,
            pady=1,
            font=("Microsoft YaHei UI", 8),
            command=self._refresh_health,
        ).pack(side=tk.RIGHT)

        self._health_text = tk.Label(
            health_card,
            text="正在检测系统网络状态...",
            justify=tk.LEFT,
            anchor=tk.W,
            bg=BG_CARD,
            fg=TEXT_MUTED,
            font=("Microsoft YaHei UI", 8),
        )
        self._health_text.pack(fill=tk.X)

        # 4. 可折叠高级协议设置
        adv_wrapper = tk.Frame(container, bg=BG_CARD, highlightbackground=BORDER_COLOR, highlightthickness=1)
        adv_wrapper.pack(fill=tk.X, pady=(0, 8))

        adv_bar = tk.Frame(adv_wrapper, bg=BG_CARD, padx=14, pady=6)
        adv_bar.pack(fill=tk.X)
        self._adv_expanded = False
        self._btn_adv_toggle = tk.Button(
            adv_bar,
            text="▶ 高级协议设置（服务器 / Version / Hash / 抓包诊断）",
            relief=tk.FLAT,
            bg=BG_CARD,
            fg=TEXT_PRIMARY,
            anchor=tk.W,
            font=("Microsoft YaHei UI", 9, "bold"),
            command=self._toggle_advanced,
        )
        self._btn_adv_toggle.pack(fill=tk.X)

        self._adv_body = tk.Frame(adv_wrapper, bg=BG_CARD, padx=14, pady=8)

        adv_r1 = tk.Frame(self._adv_body, bg=BG_CARD)
        adv_r1.pack(fill=tk.X, pady=(0, 5))
        self._var_srv = tk.StringVar()
        self._var_port = tk.StringVar()
        self._var_dns = tk.StringVar()
        self._var_mode = tk.StringVar()
        tk.Label(adv_r1, text="认证服IP", bg=BG_CARD, font=("Microsoft YaHei UI", 8)).pack(side=tk.LEFT)
        ttk.Entry(adv_r1, textvariable=self._var_srv, width=15).pack(side=tk.LEFT, padx=(4, 10))
        tk.Label(adv_r1, text="端口", bg=BG_CARD, font=("Microsoft YaHei UI", 8)).pack(side=tk.LEFT)
        ttk.Entry(adv_r1, textvariable=self._var_port, width=6).pack(side=tk.LEFT, padx=(4, 10))
        tk.Label(adv_r1, text="上报DNS", bg=BG_CARD, font=("Microsoft YaHei UI", 8)).pack(side=tk.LEFT)
        ttk.Entry(adv_r1, textvariable=self._var_dns, width=13).pack(side=tk.LEFT, padx=(4, 10))
        tk.Label(adv_r1, text="Start模式", bg=BG_CARD, font=("Microsoft YaHei UI", 8)).pack(side=tk.LEFT)
        ttk.Combobox(
            adv_r1,
            textvariable=self._var_mode,
            values=["auto", "multicast", "broadcast"],
            state="readonly",
            width=9,
        ).pack(side=tk.LEFT, padx=(4, 0))

        adv_r2 = tk.Frame(self._adv_body, bg=BG_CARD)
        adv_r2.pack(fill=tk.X, pady=(0, 5))
        self._var_ver = tk.StringVar()
        self._var_hb = tk.StringVar()
        self._var_host = tk.StringVar()
        tk.Label(adv_r2, text="Version Hex", bg=BG_CARD, font=("Microsoft YaHei UI", 8)).pack(side=tk.LEFT)
        ttk.Entry(adv_r2, textvariable=self._var_ver, width=22).pack(side=tk.LEFT, padx=(4, 10))
        tk.Label(adv_r2, text="主机名", bg=BG_CARD, font=("Microsoft YaHei UI", 8)).pack(side=tk.LEFT)
        ttk.Entry(adv_r2, textvariable=self._var_host, width=15).pack(side=tk.LEFT, padx=(4, 10))
        tk.Label(adv_r2, text="心跳(秒)", bg=BG_CARD, font=("Microsoft YaHei UI", 8)).pack(side=tk.LEFT)
        ttk.Entry(adv_r2, textvariable=self._var_hb, width=5).pack(side=tk.LEFT, padx=(4, 0))

        adv_r3 = tk.Frame(self._adv_body, bg=BG_CARD)
        adv_r3.pack(fill=tk.X, pady=(0, 6))
        self._var_hash = tk.StringVar()
        tk.Label(adv_r3, text="DLL Hash", bg=BG_CARD, font=("Microsoft YaHei UI", 8)).pack(side=tk.LEFT)
        ttk.Entry(adv_r3, textvariable=self._var_hash).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(4, 6))
        tk.Button(
            adv_r3,
            text="本机2023版",
            bg="#E2E8F0",
            relief=tk.FLAT,
            font=("Microsoft YaHei UI", 8),
            command=lambda: self._var_hash.set(DEFAULT_HASH_LOCAL),
        ).pack(side=tk.LEFT, padx=(0, 4))
        tk.Button(
            adv_r3,
            text="经典版",
            bg="#E2E8F0",
            relief=tk.FLAT,
            font=("Microsoft YaHei UI", 8),
            command=lambda: self._var_hash.set(CLASSIC_HASH_SCUTCLIENT),
        ).pack(side=tk.LEFT)

        adv_r4 = tk.Frame(self._adv_body, bg=BG_CARD)
        adv_r4.pack(fill=tk.X)
        self._var_debug = tk.BooleanVar()
        ttk.Checkbutton(adv_r4, text="输出 Debug 十六进制报文", variable=self._var_debug).pack(side=tk.LEFT)

        self._btn_sniff = tk.Button(
            adv_r4,
            text="抓包诊断 (20s)",
            bg="#DBEAFE",
            fg="#1E40AF",
            relief=tk.FLAT,
            padx=10,
            font=("Microsoft YaHei UI", 8, "bold"),
            command=self._on_sniff_clicked,
        )
        self._btn_sniff.pack(side=tk.RIGHT, padx=(6, 0))
        tk.Button(
            adv_r4,
            text="保存设置",
            bg="#E2E8F0",
            fg=TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            font=("Microsoft YaHei UI", 8),
            command=self._save_current_config_with_log,
        ).pack(side=tk.RIGHT)

        # 5. 运行日志区
        log_outer = tk.Frame(container, bg=BG_CARD, highlightbackground=BORDER_COLOR, highlightthickness=1)
        log_outer.pack(fill=tk.BOTH, expand=True)
        log_head = tk.Frame(log_outer, bg=BG_CARD, padx=12, pady=6)
        log_head.pack(fill=tk.X)
        tk.Label(log_head, text="运行日志", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Microsoft YaHei UI", 9, "bold")).pack(
            side=tk.LEFT
        )
        tk.Button(
            log_head,
            text="清空",
            bg="#E2E8F0",
            fg=TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=8,
            font=("Microsoft YaHei UI", 8),
            command=self._clear_logs,
        ).pack(side=tk.RIGHT)
        tk.Button(
            log_head,
            text="复制全部",
            bg="#E2E8F0",
            fg=TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=8,
            font=("Microsoft YaHei UI", 8),
            command=self._copy_logs,
        ).pack(side=tk.RIGHT, padx=(0, 6))

        self._log_box = scrolledtext.ScrolledText(
            log_outer,
            wrap=tk.WORD,
            height=10,
            bg="#F8FAFC",
            fg=TEXT_PRIMARY,
            relief=tk.FLAT,
            font=("Consolas", 9),
            padx=8,
            pady=6,
            state=tk.DISABLED,
        )
        self._log_box.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))
        self._log_box.tag_config("INFO", foreground="#334155")
        self._log_box.tag_config("OK", foreground="#059669")
        self._log_box.tag_config("WARN", foreground="#D97706")
        self._log_box.tag_config("ERR", foreground="#DC2626")
        self._log_box.tag_config("DEBUG", foreground="#64748B")

    def _bind_state_from_config(self) -> None:
        c = self._config
        self._var_user.set(c.username)
        self._var_pass.set(c.password)
        self._var_remember.set(c.remember_password)
        self._var_auto_link.set(c.auto_connect_on_link_up)
        self._var_auto_reconn.set(c.auto_reconnect)
        self._var_min_tray.set(c.minimize_to_tray_on_close)
        self._var_autostart.set(get_autostart_enabled())

        self._var_srv.set(c.auth_server)
        self._var_port.set(str(c.auth_port))
        self._var_dns.set(c.dns_server)
        self._var_mode.set(c.start_mac_mode)
        self._var_ver.set(c.version_hex or DEFAULT_VERSION_HEX)
        self._var_hash.set(c.dll_hash or DEFAULT_HASH_LOCAL)
        self._var_hb.set(str(int(c.heartbeat_interval)))
        self._var_host.set(c.hostname)
        self._var_debug.set(c.debug_hex)

    def _collect_config_from_ui(self) -> AppConfig:
        idx = self._cmb_adapter.current()
        guid = self._adapters[idx].guid if 0 <= idx < len(self._adapters) else self._config.adapter_guid
        try:
            port = int(self._var_port.get().strip() or "61440")
        except ValueError:
            port = 61440
        try:
            hb = max(4.0, float(self._var_hb.get().strip() or "12"))
        except ValueError:
            hb = 12.0

        self._config = AppConfig(
            username=self._var_user.get().strip(),
            password=self._var_pass.get(),
            remember_password=bool(self._var_remember.get()),
            adapter_guid=guid,
            auth_server=self._var_srv.get().strip() or "202.38.210.131",
            auth_port=port,
            dns_server=self._var_dns.get().strip(),
            hostname=self._var_host.get().strip(),
            version_hex=self._var_ver.get().strip() or DEFAULT_VERSION_HEX,
            dll_hash=self._var_hash.get().strip() or DEFAULT_HASH_LOCAL,
            start_mac_mode=self._var_mode.get().strip() or "auto",
            heartbeat_interval=hb,
            heartbeat_timeout=3.0,
            max_hb_loss=3,
            auto_reconnect=bool(self._var_auto_reconn.get()),
            auto_connect_on_link_up=bool(self._var_auto_link.get()),
            minimize_to_tray_on_close=bool(self._var_min_tray.get()),
            debug_hex=bool(self._var_debug.get()),
        )
        return self._config

    def _save_current_config_with_log(self) -> None:
        cfg = self._collect_config_from_ui()
        path = save_config(cfg)
        self.append_log("INFO", f"配置已保存至 {path}")

    def _toggle_password_visibility(self) -> None:
        self._show_pwd = not self._show_pwd
        self._pass_entry.configure(show="" if self._show_pwd else "*")
        self._btn_eye.configure(text="隐" if self._show_pwd else "显")

    def _toggle_advanced(self) -> None:
        self._adv_expanded = not self._adv_expanded
        if self._adv_expanded:
            self._btn_adv_toggle.configure(text="▼ 高级协议设置（服务器 / Version / Hash / 抓包诊断）")
            self._adv_body.pack(fill=tk.X)
        else:
            self._btn_adv_toggle.configure(text="▶ 高级协议设置（服务器 / Version / Hash / 抓包诊断）")
            self._adv_body.pack_forget()

    def _refresh_adapters(self, initial: bool = False) -> None:
        current_guid = self._config.adapter_guid
        if not initial and 0 <= self._cmb_adapter.current() < len(self._adapters):
            current_guid = self._adapters[self._cmb_adapter.current()].guid

        self._adapters = list_adapters()
        self._adapter_labels = [a.display_label for a in self._adapters]
        self._cmb_adapter["values"] = self._adapter_labels

        target_idx = 0
        for i, ad in enumerate(self._adapters):
            if ad.guid.lower() == (current_guid or "").lower():
                target_idx = i
                break
        if self._adapters:
            self._cmb_adapter.current(target_idx)
        self._update_link_badge()

    def _selected_adapter(self) -> Optional[AdapterInfo]:
        idx = self._cmb_adapter.current()
        if 0 <= idx < len(self._adapters):
            return self._adapters[idx]
        return None

    def _on_adapter_changed(self) -> None:
        self._update_link_badge()
        self._refresh_health()

    def _update_link_badge(self) -> None:
        ad = self._selected_adapter()
        if ad is None:
            self._link_badge.configure(text="无网卡", bg="#FEE2E2", fg="#B91C1C")
            return
        if ad.oper_up and ad.usable_ipv4:
            self._link_badge.configure(text="已插线就绪", bg="#DCFCE7", fg="#166534")
        elif ad.oper_up:
            self._link_badge.configure(text="已插线(待IP)", bg="#FEF3C7", fg="#92400E")
        else:
            self._link_badge.configure(text="未插网线", bg="#E2E8F0", fg="#475569")

    def _refresh_health(self) -> None:
        ad = self._selected_adapter()
        srv = (self._var_srv.get().strip() or "202.38.210.131") if hasattr(self, "_var_srv") else "202.38.210.131"
        npcap_ok, npcap_msg = is_npcap_available()
        health = detect_environment_health(auth_server_ip=srv, selected_guid=ad.guid if ad else None)

        lines: list[str] = []
        # 1. Npcap
        if npcap_ok:
            lines.append(f"• Npcap 驱动: 正常 ({npcap_msg})")
        else:
            lines.append(f"• Npcap 驱动: 异常! {npcap_msg}")

        # 2. 原版进程
        official = health["official_processes"]
        if official:
            names = ", ".join(f"{n}({p})" for p, n in official)
            lines.append(f"• 原版 Dr.COM: 正在运行 [{names}] —— 建议点击右上角停止，否则会抢 UDP 61440 并狂改路由！")
            self._btn_stop_official.configure(state=tk.NORMAL, bg="#FEE2E2", fg="#B91C1C")
        else:
            lines.append("• 原版 Dr.COM: 未运行（无路由表抢占风险）")
            self._btn_stop_official.configure(state=tk.DISABLED, bg="#F1F5F9", fg="#94A3B8")

        # 3. TUN 与路由
        tun_ads = health["active_tun_adapters"]
        fl = health["flclash"]
        if tun_ads:
            tun_desc = ", ".join(f"{a.friendly_name}({a.description})" for a in tun_ads)
            stack_note = f"stack={fl['tun_stack']}" if fl.get("tun_stack") else ""
            excl = fl.get("auth_server_excluded")
            excl_txt = "已排除认证服" if excl else ("未排除认证服" if excl is False else "")
            extra = " / ".join(x for x in (stack_note, excl_txt) if x)
            msg = f"• 虚拟 TUN 检测: {tun_desc}" + (f" [{extra}]" if extra else "")
            if fl.get("tun_stack") == "system":
                msg += "（本软件用 IP_UNICAST_IF 直出，已避开 TUN；也建议在 FlClash 将 TUN stack 改为 mixed 抗抖动）"
            lines.append(msg)
        else:
            lines.append("• 虚拟 TUN 检测: 当前未检测到活跃 TUN 网卡")

        self._health_text.configure(text="\n".join(lines))

    def _on_stop_official_clicked(self) -> None:
        ok, msg = stop_official_drcom()
        self.append_log("OK" if ok else "WARN", msg)
        self._refresh_health()
        if not ok:
            messagebox.showwarning(APP_NAME, msg, parent=self.root)

    def _on_autostart_toggled(self) -> None:
        try:
            set_autostart_enabled(bool(self._var_autostart.get()), self._launcher_script)
            state_txt = "开启" if self._var_autostart.get() else "关闭"
            self.append_log("INFO", f"已{state_txt} Windows 开机自启。")
        except Exception as exc:
            self._var_autostart.set(get_autostart_enabled())
            messagebox.showerror(APP_NAME, f"设置开机自启失败: {exc}", parent=self.root)

    def _maybe_auto_connect_on_launch(self) -> None:
        if self._closing or self._engine.is_running:
            return
        ad = self._selected_adapter()
        if ad and ad.oper_up and ad.usable_ipv4:
            health = detect_environment_health(self._config.auth_server, ad.guid)
            if health["official_processes"]:
                self.append_log("WARN", "检测到原版 Dr.COM 仍在运行，暂未自动接管认证；请先停止原版后再连接。")
                return
            self.append_log("INFO", "检测到物理有线网卡已插线就绪，自动发起连接...")
            self._on_connect_clicked()

    def _on_connect_clicked(self) -> None:
        cfg = self._collect_config_from_ui()
        if not cfg.username or not cfg.password:
            messagebox.showwarning(APP_NAME, "请先填写学号/账号和密码。", parent=self.root)
            return
        if not cfg.adapter_guid:
            messagebox.showwarning(APP_NAME, "请先选择用于校园网认证的物理有线网卡。", parent=self.root)
            return

        save_config(cfg)

        health = detect_environment_health(cfg.auth_server, cfg.adapter_guid)
        if health["official_processes"]:
            names = ", ".join(n for _, n in health["official_processes"])
            ans = messagebox.askyesno(
                APP_NAME,
                f"检测到原版 Dr.COM ({names}) 正在运行，它会占用 UDP 61440 端口并不断改写路由表。\n\n是否先尝试停止原版 Dr.COM 再连接？",
                parent=self.root,
            )
            if ans:
                ok, msg = stop_official_drcom()
                self.append_log("OK" if ok else "WARN", msg)
                self._refresh_health()
                if not ok:
                    return

        auth_cfg = AuthConfig(
            username=cfg.username,
            password=cfg.password,
            adapter_guid=cfg.adapter_guid,
            auth_server=cfg.auth_server,
            auth_port=cfg.auth_port,
            dns_server=cfg.dns_server,
            hostname=cfg.hostname,
            version_hex=cfg.version_hex,
            dll_hash=cfg.dll_hash,
            start_mac_mode=cfg.start_mac_mode,
            heartbeat_interval=cfg.heartbeat_interval,
            heartbeat_timeout=cfg.heartbeat_timeout,
            max_hb_loss=cfg.max_hb_loss,
            auto_reconnect=cfg.auto_reconnect,
            auto_connect_on_link_up=cfg.auto_connect_on_link_up,
            debug_hex=cfg.debug_hex,
        )
        self._btn_connect.configure(state=tk.DISABLED)
        self._btn_disconnect.configure(state=tk.NORMAL)
        self._engine.start(auth_cfg)

    def _on_disconnect_clicked(self) -> None:
        self._btn_disconnect.configure(state=tk.DISABLED)
        self.append_log("INFO", "正在断开并发送 802.1X 注销帧...")
        threading.Thread(target=self._do_disconnect_async, daemon=True).start()

    def _do_disconnect_async(self) -> None:
        self._engine.disconnect(send_logoff=True)
        if not self._closing:
            self.root.after(0, self._after_disconnected)

    def _after_disconnected(self) -> None:
        if self._closing:
            return
        self._btn_connect.configure(state=tk.NORMAL)
        self._btn_disconnect.configure(state=tk.DISABLED)

    def _on_sniff_clicked(self) -> None:
        if self._sniff_running:
            return
        ad = self._selected_adapter()
        if not ad:
            messagebox.showwarning(APP_NAME, "请先选择一张网卡。", parent=self.root)
            return
        self._sniff_running = True
        self._btn_sniff.configure(state=tk.DISABLED, text="抓包中...")
        self.append_log("INFO", f"开始在 {ad.friendly_name} 上抓包诊断 20 秒（请在期间操作一次原版登录或本程序登录）...")

        def _worker():
            try:
                out_path = run_sniff_diagnostic(
                    ad.guid,
                    duration_sec=20,
                    log_cb=lambda m: self._on_engine_log("DEBUG", m),
                )
                self._on_engine_log("OK", f"抓包诊断完成，脱敏报文已保存到: {out_path}")
            except Exception as exc:
                self._on_engine_log("ERR", f"抓包诊断失败: {exc}")
            finally:
                if not self._closing:
                    self.root.after(0, lambda: self._finish_sniff())

        threading.Thread(target=_worker, daemon=True).start()

    def _finish_sniff(self) -> None:
        self._sniff_running = False
        if not self._closing:
            self._btn_sniff.configure(state=tk.NORMAL, text="抓包诊断 (20s)")

    def _on_engine_log(self, level: str, msg: str) -> None:
        if self._closing:
            return
        self.root.after(0, lambda: self.append_log(level, msg))

    def _on_engine_state(self, stats: EngineStats) -> None:
        if self._closing:
            return
        self.root.after(0, lambda: self._apply_stats(stats))

    def append_log(self, level: str, msg: str) -> None:
        if self._closing:
            return
        stamp = datetime.now().strftime("%H:%M:%S")
        tag = level if level in ("INFO", "OK", "WARN", "ERR", "DEBUG") else "INFO"
        self._log_box.configure(state=tk.NORMAL)
        self._log_box.insert(tk.END, f"[{stamp}] [{tag}] {msg}\n", tag)
        # 限制最大行数避免内存增长
        lines = int(self._log_box.index("end-1c").split(".")[0])
        if lines > 600:
            self._log_box.delete("1.0", f"{lines - 400}.0")
        self._log_box.see(tk.END)
        self._log_box.configure(state=tk.DISABLED)

    def _clear_logs(self) -> None:
        self._log_box.configure(state=tk.NORMAL)
        self._log_box.delete("1.0", tk.END)
        self._log_box.configure(state=tk.DISABLED)

    def _copy_logs(self) -> None:
        text = self._log_box.get("1.0", tk.END).strip()
        if text:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.append_log("INFO", "已复制全部日志到剪贴板。")

    def _apply_stats(self, stats: EngineStats) -> None:
        self._latest_stats = stats
        label = STATE_LABELS.get(stats.state, str(stats.state))
        self._state_label.configure(text=label)

        if stats.state == AuthState.ONLINE:
            dot_color = COLOR_ONLINE
            tray_key = "online"
        elif stats.state in (AuthState.LOGGING_OFF, AuthState.AUTH_8021X, AuthState.AUTH_UDP, AuthState.WAITING_LINK, AuthState.RECONNECTING):
            dot_color = COLOR_WARN
            tray_key = "connecting"
        elif stats.state == AuthState.ERROR:
            dot_color = COLOR_ERROR
            tray_key = "error"
        else:
            dot_color = COLOR_OFFLINE
            tray_key = "idle"

        self._dot_canvas.itemconfig(self._dot_id, fill=dot_color)

        running = self._engine.is_running
        self._btn_connect.configure(state=tk.DISABLED if running else tk.NORMAL)
        self._btn_disconnect.configure(state=tk.NORMAL if running else tk.DISABLED)

        parts = []
        if stats.local_ip:
            parts.append(f"IP: {stats.local_ip}")
        if stats.server_mac:
            parts.append(f"交换机: {stats.server_mac}")
        if stats.hb_count > 0:
            parts.append(f"心跳: #{stats.hb_count}")
        if stats.last_rtt_ms is not None:
            parts.append(f"RTT: {stats.last_rtt_ms}ms")
        if stats.last_error and stats.state != AuthState.ONLINE:
            parts.append(stats.last_error)
        self._metrics_label.configure(
            text=" | ".join(parts) if parts else f"{APP_NAME} v{APP_VERSION} · 零路由修改 · 物理网卡直出"
        )

        if self._tray is not None:
            tip = f"{APP_NAME} - {label}"
            if stats.local_ip:
                tip += f" ({stats.local_ip})"
            self._tray.update(tray_key, tip)

    def _schedule_tick(self) -> None:
        if self._closing:
            return
        st = self._latest_stats
        if st.state == AuthState.ONLINE and st.online_since:
            elapsed = max(0, int(time.time() - st.online_since))
            h, rem = divmod(elapsed, 3600)
            m, s = divmod(rem, 60)
            self._uptime_label.configure(text=f"在线时长 {h:02d}:{m:02d}:{s:02d}")
        else:
            self._uptime_label.configure(text="在线时长 --:--:--")
        self._timer_id = self.root.after(1000, self._schedule_tick)

    def _schedule_health_poll(self) -> None:
        if self._closing:
            return
        self._refresh_adapters()
        self._refresh_health()
        self._health_timer_id = self.root.after(5000, self._schedule_health_poll)

    def _init_tray(self) -> None:
        try:
            tray = WinTrayIcon(
                icon_paths=self._icon_paths,
                tooltip=f"{APP_NAME} - 未连接",
                on_show=lambda: self.root.after(0, self.show_from_tray),
                on_connect=lambda: self.root.after(0, self._on_connect_clicked),
                on_disconnect=lambda: self.root.after(0, self._on_disconnect_clicked),
                on_exit=lambda: self.root.after(0, self.exit_app),
            )
            if tray.start():
                self._tray = tray
        except Exception as exc:
            self.append_log("WARN", f"系统托盘初始化失败，已降级为仅窗口模式: {exc}")
            self._tray = None

    def show_from_tray(self) -> None:
        if self._closing:
            return
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def hide_to_tray(self) -> None:
        if self._closing or self._tray is None:
            return
        self.root.withdraw()

    def _on_window_close(self) -> None:
        if self._var_min_tray.get() and self._tray is not None:
            self._collect_config_from_ui()
            save_config(self._config)
            self.hide_to_tray()
            return
        self.exit_app()

    def cleanup(self) -> None:
        """优雅清理定时器、配置、认证线程与托盘图标（可安全多次调用）。"""
        if self._closing:
            return
        self._closing = True
        for tid in (self._timer_id, self._health_timer_id):
            if tid:
                try:
                    self.root.after_cancel(tid)
                except Exception:
                    pass
        self._timer_id = None
        self._health_timer_id = None

        try:
            cfg = self._collect_config_from_ui()
            save_config(cfg)
        except Exception:
            pass

        try:
            self._engine.disconnect(send_logoff=True, wait_timeout=3.0)
        except Exception:
            pass

        if self._tray is not None:
            try:
                self._tray.stop()
            except Exception:
                pass
            self._tray = None

    def exit_app(self) -> None:
        self.cleanup()
        try:
            self.root.destroy()
        except Exception:
            pass
