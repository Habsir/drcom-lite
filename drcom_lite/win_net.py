"""Windows 网络适配器枚举、TUN 环境体检与 DPAPI 凭据加密（纯 ctypes / psutil，不拉起子进程）。"""

from __future__ import annotations

import base64
import ctypes
import os
import re
import socket
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import psutil

iphlpapi = ctypes.windll.iphlpapi
crypt32 = ctypes.windll.crypt32
kernel32 = ctypes.windll.kernel32

AF_INET = 2
GAA_FLAG_INCLUDE_GATEWAYS = 0x0080
ERROR_SUCCESS = 0
ERROR_BUFFER_OVERFLOW = 111
IF_TYPE_ETHERNET_CSMACD = 6
IF_TYPE_SOFTWARE_LOOPBACK = 24
IF_TYPE_TUNNEL = 131
IF_TYPE_IEEE80211 = 71
IF_OPER_STATUS_UP = 1

_VIRTUAL_KEYWORDS = (
    "hyper-v",
    "virtual",
    "bluetooth",
    "vmware",
    "virtualbox",
    "vbox",
    "tap-",
    "tunnel",
    "wintun",
    "meta tunnel",
    "flclash",
    "clash",
    "zerotier",
    "tailscale",
    "wireguard",
    "loopback",
    "npcap",
    "wan miniport",
    "kernel debug",
)

_TUN_KEYWORDS = (
    "meta tunnel",
    "flclash",
    "wintun",
    "sing-tun",
    "clash",
    "mihomo",
    "tunnel",
)


class _SOCKADDR(ctypes.Structure):
    _fields_ = [
        ("sa_family", ctypes.c_uint16),
        ("sa_data", ctypes.c_ubyte * 14),
    ]


class _SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("lpSockaddr", ctypes.POINTER(_SOCKADDR)),
        ("iSockaddrLength", ctypes.c_int),
    ]


class _IP_ADAPTER_UNICAST_ADDRESS_LH(ctypes.Structure):
    pass


_IP_ADAPTER_UNICAST_ADDRESS_LH._fields_ = [
    ("Length", ctypes.c_uint32),
    ("Flags", ctypes.c_uint32),
    ("Next", ctypes.POINTER(_IP_ADAPTER_UNICAST_ADDRESS_LH)),
    ("Address", _SOCKET_ADDRESS),
]


class _IP_ADAPTER_DNS_SERVER_ADDRESS_XP(ctypes.Structure):
    pass


_IP_ADAPTER_DNS_SERVER_ADDRESS_XP._fields_ = [
    ("Length", ctypes.c_uint32),
    ("Reserved", ctypes.c_uint32),
    ("Next", ctypes.POINTER(_IP_ADAPTER_DNS_SERVER_ADDRESS_XP)),
    ("Address", _SOCKET_ADDRESS),
]


class _IP_ADAPTER_GATEWAY_ADDRESS_LH(ctypes.Structure):
    pass


_IP_ADAPTER_GATEWAY_ADDRESS_LH._fields_ = [
    ("Length", ctypes.c_uint32),
    ("Reserved", ctypes.c_uint32),
    ("Next", ctypes.POINTER(_IP_ADAPTER_GATEWAY_ADDRESS_LH)),
    ("Address", _SOCKET_ADDRESS),
]


class _IP_ADAPTER_ADDRESSES_LH(ctypes.Structure):
    pass


_IP_ADAPTER_ADDRESSES_LH._fields_ = [
    ("Length", ctypes.c_uint32),
    ("IfIndex", ctypes.c_uint32),
    ("Next", ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(_IP_ADAPTER_UNICAST_ADDRESS_LH)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.POINTER(_IP_ADAPTER_DNS_SERVER_ADDRESS_XP)),
    ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p),
    ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", ctypes.c_uint32),
    ("Flags", ctypes.c_uint32),
    ("Mtu", ctypes.c_uint32),
    ("IfType", ctypes.c_uint32),
    ("OperStatus", ctypes.c_uint32),
    ("Ipv6IfIndex", ctypes.c_uint32),
    ("ZoneIndices", ctypes.c_uint32 * 16),
    ("FirstPrefix", ctypes.c_void_p),
    ("TransmitLinkSpeed", ctypes.c_uint64),
    ("ReceiveLinkSpeed", ctypes.c_uint64),
    ("FirstWinsServerAddress", ctypes.c_void_p),
    ("FirstGatewayAddress", ctypes.POINTER(_IP_ADAPTER_GATEWAY_ADDRESS_LH)),
]


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


iphlpapi.GetAdaptersAddresses.argtypes = [
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_uint32),
]
iphlpapi.GetAdaptersAddresses.restype = ctypes.c_uint32

iphlpapi.GetBestInterface.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
iphlpapi.GetBestInterface.restype = ctypes.c_uint32

crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(_DATA_BLOB),
    ctypes.c_wchar_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.POINTER(_DATA_BLOB),
]
crypt32.CryptProtectData.restype = ctypes.c_int

crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(_DATA_BLOB),
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.POINTER(_DATA_BLOB),
]
crypt32.CryptUnprotectData.restype = ctypes.c_int

kernel32.LocalFree.argtypes = [ctypes.c_void_p]
kernel32.LocalFree.restype = ctypes.c_void_p


@dataclass
class AdapterInfo:
    """Windows 网络适配器元数据。"""

    if_index: int
    if_type: int
    oper_up: bool
    friendly_name: str
    description: str
    guid: str
    npcap_device: str
    mac_bytes: bytes
    mac_str: str
    ipv4_list: list[str] = field(default_factory=list)
    gateway_list: list[str] = field(default_factory=list)
    dns_list: list[str] = field(default_factory=list)
    link_speed_mbps: int = 0
    is_physical_ethernet: bool = False
    is_tun_or_virtual: bool = False

    @property
    def usable_ipv4(self) -> Optional[str]:
        """返回第一个非 APIPA (169.254.x.x) 的有效 IPv4 地址。"""
        for ip in self.ipv4_list:
            if ip and not ip.startswith("169.254.") and ip != "0.0.0.0":
                return ip
        return None

    @property
    def display_label(self) -> str:
        """用于下拉框展示的简洁中文标签。"""
        tag = "有线" if self.is_physical_ethernet else ("TUN/虚拟" if self.is_tun_or_virtual else "其他")
        state = "已插线/在线" if self.oper_up else "未连接"
        ip = self.usable_ipv4 or (self.ipv4_list[0] if self.ipv4_list else "无IP")
        return f"[{tag}] {self.friendly_name} ({self.description}) | {state} | {ip}"


def _sa_to_ipv4(sa_ptr: ctypes.POINTER(_SOCKADDR)) -> Optional[str]:
    if not sa_ptr:
        return None
    sa = sa_ptr.contents
    if sa.sa_family != AF_INET:
        return None
    return socket.inet_ntoa(bytes(sa.sa_data[2:6]))


def _is_virtual_or_tun(friendly_name: str, description: str, if_type: int) -> tuple[bool, bool]:
    combined = f"{friendly_name} {description}".lower()
    is_tun = any(k in combined for k in _TUN_KEYWORDS) or if_type == IF_TYPE_TUNNEL
    is_virt = is_tun or any(k in combined for k in _VIRTUAL_KEYWORDS)
    is_phys_eth = (if_type == IF_TYPE_ETHERNET_CSMACD) and (not is_virt)
    return is_phys_eth, is_virt


def list_adapters() -> list[AdapterInfo]:
    """枚举当前 Windows IPv4 适配器，按「物理有线优先 -> 在线优先 -> 其余」排序。"""
    buf_len = ctypes.c_uint32(65536)
    buf = ctypes.create_string_buffer(buf_len.value)
    for _ in range(4):
        rc = iphlpapi.GetAdaptersAddresses(
            AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, None, buf, ctypes.byref(buf_len)
        )
        if rc == ERROR_SUCCESS:
            break
        if rc == ERROR_BUFFER_OVERFLOW:
            buf = ctypes.create_string_buffer(max(buf_len.value, 65536))
            continue
        return []
    else:
        return []

    adapters: list[AdapterInfo] = []
    cur = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH))
    while cur:
        a = cur.contents
        if a.IfType != IF_TYPE_SOFTWARE_LOOPBACK:
            ips: list[str] = []
            u = a.FirstUnicastAddress
            while u:
                ip = _sa_to_ipv4(u.contents.Address.lpSockaddr)
                if ip:
                    ips.append(ip)
                u = u.contents.Next

            gws: list[str] = []
            g = a.FirstGatewayAddress
            while g:
                ip = _sa_to_ipv4(g.contents.Address.lpSockaddr)
                if ip:
                    gws.append(ip)
                g = g.contents.Next

            dnss: list[str] = []
            d = a.FirstDnsServerAddress
            while d:
                ip = _sa_to_ipv4(d.contents.Address.lpSockaddr)
                if ip:
                    dnss.append(ip)
                d = d.contents.Next

            mac_len = min(int(a.PhysicalAddressLength), 8)
            mac_bytes = bytes(a.PhysicalAddress[:mac_len])
            mac_str = ":".join(f"{b:02X}" for b in mac_bytes) if mac_bytes else ""
            guid = a.AdapterName.decode("ascii", errors="ignore") if a.AdapterName else ""
            friendly = a.FriendlyName or guid
            desc = a.Description or ""
            is_phys_eth, is_virt = _is_virtual_or_tun(friendly, desc, int(a.IfType))
            tx_speed = int(a.TransmitLinkSpeed)
            speed_mbps = int(tx_speed // 1_000_000) if 0 < tx_speed < (1 << 62) else 0

            adapters.append(
                AdapterInfo(
                    if_index=int(a.IfIndex),
                    if_type=int(a.IfType),
                    oper_up=(int(a.OperStatus) == IF_OPER_STATUS_UP),
                    friendly_name=friendly,
                    description=desc,
                    guid=guid,
                    npcap_device=rf"\Device\NPF_{guid}" if guid else "",
                    mac_bytes=mac_bytes,
                    mac_str=mac_str,
                    ipv4_list=ips,
                    gateway_list=gws,
                    dns_list=dnss,
                    link_speed_mbps=speed_mbps,
                    is_physical_ethernet=is_phys_eth,
                    is_tun_or_virtual=is_virt,
                )
            )
        cur = a.Next

    adapters.sort(
        key=lambda x: (
            0 if x.is_physical_ethernet else (1 if not x.is_tun_or_virtual else 2),
            0 if x.oper_up else 1,
            x.if_index,
        )
    )
    return adapters


def get_adapter_by_guid(guid: str) -> Optional[AdapterInfo]:
    """根据 GUID 查找适配器。"""
    target = (guid or "").strip().lower()
    if not target:
        return None
    for ad in list_adapters():
        if ad.guid.lower() == target:
            return ad
    return None


def get_best_interface_for_ip(ip_str: str) -> Optional[int]:
    """查询 Windows 系统路由表到达目标 IP 的最佳出站接口索引。"""
    try:
        packed = socket.inet_aton(ip_str)
    except OSError:
        return None
    dest = struct.unpack("<I", packed)[0]
    best_if = ctypes.c_uint32(0)
    rc = iphlpapi.GetBestInterface(dest, ctypes.byref(best_if))
    if rc == ERROR_SUCCESS:
        return int(best_if.value)
    return None


def find_official_drcom_processes() -> list[tuple[int, str]]:
    """查找当前正在运行的原版 Dr.COM 相关进程。"""
    targets = {"drmain.exe", "drclient.exe", "drupdate.exe", "drtray.exe", "drinforeport.exe"}
    found: list[tuple[int, str]] = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").strip()
            if name.lower() in targets:
                found.append((int(proc.info["pid"]), name))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return found


def stop_official_drcom() -> tuple[bool, str]:
    """尝试结束原版 Dr.COM 进程，释放 UDP 61440 端口与停止其路由干扰。"""
    procs = find_official_drcom_processes()
    if not procs:
        return True, "未检测到正在运行的原版 Dr.COM 进程。"

    stopped: list[str] = []
    denied: list[str] = []
    for pid, name in procs:
        try:
            p = psutil.Process(pid)
            p.terminate()
            try:
                p.wait(timeout=2.5)
            except psutil.TimeoutExpired:
                p.kill()
            stopped.append(f"{name}({pid})")
        except psutil.NoSuchProcess:
            continue
        except psutil.AccessDenied:
            denied.append(f"{name}({pid})")
        except Exception as exc:
            denied.append(f"{name}({pid}): {exc}")

    if denied and not stopped:
        return (
            False,
            f"权限不足，无法结束以下原版进程：{', '.join(denied)}。\n"
            "请右键以管理员身份运行本程序，或在任务管理器中手动结束 DrMain.exe / DrClient.exe。",
        )
    if denied:
        return (
            False,
            f"已结束：{', '.join(stopped)}；仍有权限不足进程：{', '.join(denied)}（请用任务管理器结束）。",
        )
    return True, f"已成功停止原版 Dr.COM 进程：{', '.join(stopped)}。"


def _inspect_flclash_config(auth_server_ip: str) -> dict:
    """只读检查 FlClash config.yaml 中的路由排除与 TUN stack 状态（不读取节点或密钥）。"""
    cfg_path = Path(os.environ.get("APPDATA", "")) / "com.follow" / "clash" / "config.yaml"
    info = {
        "found": cfg_path.exists(),
        "path": str(cfg_path),
        "auth_server_excluded": None,
        "tun_stack": None,
        "tun_enabled": None,
    }
    if not cfg_path.exists():
        return info

    try:
        lines = cfg_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return info

    in_tun = False
    in_exclude = False
    excluded = False
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # 顶层键
        if not raw.startswith(" ") and not raw.startswith("\t"):
            in_tun = stripped.startswith("tun:")
            in_exclude = False
            continue
        if in_tun:
            if re.match(r"^enable:\s*true\b", stripped, re.IGNORECASE):
                info["tun_enabled"] = True
            elif re.match(r"^enable:\s*false\b", stripped, re.IGNORECASE):
                info["tun_enabled"] = False
            m_stack = re.match(r"^stack:\s*[\"']?([A-Za-z0-9_-]+)[\"']?", stripped)
            if m_stack:
                info["tun_stack"] = m_stack.group(1)
            if stripped.startswith("route-exclude-address:"):
                in_exclude = True
                continue
            if in_exclude:
                if stripped.startswith("-"):
                    if auth_server_ip in stripped:
                        excluded = True
                elif not raw.startswith("    "):
                    in_exclude = False
    if info["tun_enabled"] is not None:
        info["auth_server_excluded"] = excluded
    return info


def _check_udp_61440_occupants() -> list[dict]:
    """检测本机 UDP 61440 端口占用情况（妥善处理 AccessDenied）。"""
    occupants: list[dict] = []
    try:
        conns = psutil.net_connections(kind="udp4")
    except (psutil.AccessDenied, OSError):
        return occupants

    for c in conns:
        try:
            if c.laddr and c.laddr.port == 61440:
                pname = ""
                if c.pid:
                    try:
                        pname = psutil.Process(c.pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pname = f"PID {c.pid}"
                occupants.append({"pid": c.pid, "name": pname, "ip": c.laddr.ip})
        except Exception:
            continue
    return occupants


def detect_environment_health(
    auth_server_ip: str = "202.38.210.131",
    selected_guid: Optional[str] = None,
) -> dict:
    """采集当前系统的 TUN / 路由 / 原版进程 / 端口共存健康状况。"""
    adapters = list_adapters()
    by_if = {a.if_index: a for a in adapters}
    selected = get_adapter_by_guid(selected_guid) if selected_guid else None
    if selected is None:
        phys = [a for a in adapters if a.is_physical_ethernet]
        selected = phys[0] if phys else (adapters[0] if adapters else None)

    official_procs = find_official_drcom_processes()
    tun_adapters = [a for a in adapters if a.is_tun_or_virtual and a.oper_up]
    best_if = get_best_interface_for_ip(auth_server_ip)
    best_ad = by_if.get(best_if) if best_if is not None else None
    best_is_tun = bool(best_ad and best_ad.is_tun_or_virtual)

    flclash = _inspect_flclash_config(auth_server_ip)
    udp_occupants = _check_udp_61440_occupants()

    return {
        "adapters": adapters,
        "selected_adapter": selected,
        "official_processes": official_procs,
        "active_tun_adapters": tun_adapters,
        "best_interface_index": best_if,
        "best_interface_adapter": best_ad,
        "best_route_is_tun": best_is_tun,
        "flclash": flclash,
        "udp_61440_occupants": udp_occupants,
    }


def dpapi_encrypt(plaintext: str) -> str:
    """使用当前 Windows 登录用户的 DPAPI 加密明文密码，返回 Base64 字符串。"""
    if not plaintext:
        return ""
    raw = plaintext.encode("utf-8")
    buf = (ctypes.c_ubyte * len(raw))(*raw)
    blob_in = _DATA_BLOB(len(raw), buf)
    blob_out = _DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(blob_in), "DrComLite", None, None, None, 0, ctypes.byref(blob_out)
    )
    if not ok:
        raise OSError(f"CryptProtectData 失败 (err={ctypes.GetLastError()})")
    try:
        enc = bytes(ctypes.string_at(blob_out.pbData, blob_out.cbData))
        return base64.b64encode(enc).decode("ascii")
    finally:
        kernel32.LocalFree(blob_out.pbData)


def dpapi_decrypt(b64_text: str) -> str:
    """使用当前 Windows 登录用户的 DPAPI 解密 Base64 密文。"""
    if not b64_text:
        return ""
    raw = base64.b64decode(b64_text.encode("ascii"))
    buf = (ctypes.c_ubyte * len(raw))(*raw)
    blob_in = _DATA_BLOB(len(raw), buf)
    blob_out = _DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    )
    if not ok:
        raise OSError(f"CryptUnprotectData 失败 (err={ctypes.GetLastError()})")
    try:
        dec = bytes(ctypes.string_at(blob_out.pbData, blob_out.cbData))
        return dec.decode("utf-8")
    finally:
        kernel32.LocalFree(blob_out.pbData)
