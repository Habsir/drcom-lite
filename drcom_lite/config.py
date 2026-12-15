"""DrCom Lite 配置持久化（%APPDATA%\\DrComLite\\config.json）与 Windows 开机自启管理。"""

from __future__ import annotations

import json
import os
import socket
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from . import CONFIG_DIR_NAME
from .protocol import DEFAULT_AUTH_PORT, DEFAULT_AUTH_SERVER, DEFAULT_HASH_LOCAL, DEFAULT_VERSION_HEX
from .win_net import dpapi_decrypt, dpapi_encrypt, list_adapters

RUN_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_REG_NAME = "DrComLite"


@dataclass
class AppConfig:
    username: str = ""
    password: str = ""
    remember_password: bool = True
    adapter_guid: str = ""
    auth_server: str = DEFAULT_AUTH_SERVER
    auth_port: int = DEFAULT_AUTH_PORT
    dns_server: str = ""
    hostname: str = ""
    version_hex: str = DEFAULT_VERSION_HEX
    dll_hash: str = DEFAULT_HASH_LOCAL
    start_mac_mode: str = "auto"  # auto / multicast / broadcast
    heartbeat_interval: float = 12.0
    heartbeat_timeout: float = 3.0
    max_hb_loss: int = 3
    auto_reconnect: bool = True
    auto_connect_on_link_up: bool = True
    minimize_to_tray_on_close: bool = True
    debug_hex: bool = False


def get_config_dir() -> Path:
    base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    return base / CONFIG_DIR_NAME


def get_config_path() -> Path:
    return get_config_dir() / "config.json"


def _detect_default_username() -> str:
    """如果原版目录存在单个纯数字学号子目录，仅作空白配置首次建议填充。"""
    drcom_dir = Path(r"C:\Drcom\DrUpdateClient")
    if not drcom_dir.is_dir():
        return ""
    try:
        candidates = [p.name for p in drcom_dir.iterdir() if p.is_dir() and p.name.isdigit() and len(p.name) >= 8]
        if len(candidates) == 1:
            return candidates[0]
    except OSError:
        pass
    return ""


def _detect_default_adapter_guid() -> str:
    adapters = list_adapters()
    phys = [a for a in adapters if a.is_physical_ethernet]
    if phys:
        return phys[0].guid
    return adapters[0].guid if adapters else ""


def load_config(config_path: Optional[Path] = None) -> AppConfig:
    path = config_path or get_config_path()
    cfg = AppConfig(hostname=socket.gethostname())

    if not path.exists():
        cfg.username = _detect_default_username()
        cfg.adapter_guid = _detect_default_adapter_guid()
        return cfg

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        cfg.adapter_guid = _detect_default_adapter_guid()
        return cfg

    for key in (
        "username",
        "remember_password",
        "adapter_guid",
        "auth_server",
        "auth_port",
        "dns_server",
        "hostname",
        "version_hex",
        "dll_hash",
        "start_mac_mode",
        "heartbeat_interval",
        "heartbeat_timeout",
        "max_hb_loss",
        "auto_reconnect",
        "auto_connect_on_link_up",
        "minimize_to_tray_on_close",
        "debug_hex",
    ):
        if key in raw and raw[key] is not None:
            setattr(cfg, key, raw[key])

    if not cfg.hostname:
        cfg.hostname = socket.gethostname()
    if not cfg.adapter_guid:
        cfg.adapter_guid = _detect_default_adapter_guid()

    enc_pwd = raw.get("password_dpapi", "")
    if enc_pwd and cfg.remember_password:
        try:
            cfg.password = dpapi_decrypt(enc_pwd)
        except OSError:
            cfg.password = ""
    return cfg


def save_config(cfg: AppConfig, config_path: Optional[Path] = None) -> Path:
    path = config_path or get_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = asdict(cfg)
    pwd = data.pop("password", "")
    data["password_dpapi"] = dpapi_encrypt(pwd) if (cfg.remember_password and pwd) else ""
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _resolve_pythonw_executable() -> Path:
    exe = Path(sys.executable)
    if exe.name.lower() == "pythonw.exe":
        return exe
    candidate = exe.with_name("pythonw.exe")
    return candidate if candidate.exists() else exe


def get_autostart_enabled() -> bool:
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, RUN_REG_NAME)
            return bool(val)
    except FileNotFoundError:
        return False
    except OSError:
        return False


def set_autostart_enabled(enabled: bool, script_path: Path) -> None:
    if sys.platform != "win32":
        return
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH) as key:
        if enabled:
            if getattr(sys, "frozen", False):
                cmd = f'"{Path(sys.executable).resolve()}" --minimized'
            else:
                pyw = _resolve_pythonw_executable()
                cmd = f'"{pyw}" "{script_path.resolve()}" --minimized'
            winreg.SetValueEx(key, RUN_REG_NAME, 0, winreg.REG_SZ, cmd)
        else:
            try:
                winreg.DeleteValue(key, RUN_REG_NAME)
            except FileNotFoundError:
                pass
