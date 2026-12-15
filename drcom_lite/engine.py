"""Dr.COM 802.1X + UDP 61440 认证与保活状态机引擎（零路由修改，物理网卡直出）。"""

from __future__ import annotations

import errno
import queue
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Callable, Optional

from .config import get_config_dir
from .npcap_io import NpcapClosedError, NpcapDevice, NpcapError
from .protocol import (
    BROADCAST_MAC,
    DEFAULT_AUTH_PORT,
    DEFAULT_AUTH_SERVER,
    DEFAULT_DNS,
    DEFAULT_HASH_LOCAL,
    DEFAULT_VERSION_HEX,
    EAP_FAILURE,
    EAP_REQUEST,
    EAP_SUCCESS,
    EAP_TYPE_IDENTITY,
    EAP_TYPE_MD5,
    EAP_TYPE_NOTIFICATION,
    FALLBACK_DNS,
    MISC_HB_02,
    MISC_HB_04,
    MISC_FILE_TYPE,
    MISC_HEART_BEAT,
    MISC_RESPONSE_FOR_ALIVE,
    MISC_RESPONSE_HEART_BEAT,
    MISC_RESPONSE_INFO,
    MULTICAST_MAC,
    UNICAST_MAC,
    build_alive_heartbeat,
    build_eap_response_identity,
    build_eap_response_md5,
    build_eapol_logoff,
    build_eapol_start,
    build_misc_hb_01,
    build_misc_hb_03,
    build_misc_info,
    build_misc_start_alive,
    encrypt_drcom_info,
    parse_eap_frame,
    parse_hex_bytes,
    parse_udp_packet,
    translate_eap_notification,
)
from .win_net import AdapterInfo, get_adapter_by_guid

IP_UNICAST_IF = 31  # WinSock IPv4 强制出站网卡选项


class AuthState(str, Enum):
    IDLE = "IDLE"
    WAITING_LINK = "WAITING_LINK"
    LOGGING_OFF = "LOGGING_OFF"
    AUTH_8021X = "AUTH_8021X"
    AUTH_UDP = "AUTH_UDP"
    ONLINE = "ONLINE"
    RECONNECTING = "RECONNECTING"
    ERROR = "ERROR"


STATE_LABELS = {
    AuthState.IDLE: "未连接",
    AuthState.WAITING_LINK: "等待插线/获取IP",
    AuthState.LOGGING_OFF: "清理旧会话...",
    AuthState.AUTH_8021X: "802.1X 身份认证中...",
    AuthState.AUTH_UDP: "Dr.COM UDP 扩展认证中...",
    AuthState.ONLINE: "已在线（稳定保活中）",
    AuthState.RECONNECTING: "断线重连中...",
    AuthState.ERROR: "认证异常",
}


@dataclass
class AuthConfig:
    username: str
    password: str
    adapter_guid: str
    auth_server: str = DEFAULT_AUTH_SERVER
    auth_port: int = DEFAULT_AUTH_PORT
    local_udp_port: int = DEFAULT_AUTH_PORT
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
    debug_hex: bool = False
    # 以下为引擎内部/测试定时参数，默认对齐现网
    logoff_wait_sec: float = 0.45
    eap_start_timeout_sec: float = 1.5
    eap_max_start_retries: int = 6
    misc_alive_delay_sec: float = 1.0
    misc_info_delay_sec: float = 1.0
    link_poll_interval_sec: float = 1.5
    reconnect_delay_sec: float = 3.0


@dataclass
class EngineStats:
    state: AuthState = AuthState.IDLE
    online_since: Optional[float] = None
    last_hb_at: Optional[float] = None
    hb_count: int = 0
    hb_loss: int = 0
    last_rtt_ms: Optional[float] = None
    server_mac: str = ""
    local_ip: str = ""
    adapter_name: str = ""
    last_error: str = ""


class _ReconnectRequested(Exception):
    def __init__(self, reason: str, delay: float = 3.0) -> None:
        super().__init__(reason)
        self.reason = reason
        self.delay = delay


class _WaitLinkRequested(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _FatalAuthError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class DrComEngine:
    """线程隔离、零路由修改的 SCUT Dr.COM 认证状态机。"""

    def __init__(
        self,
        on_log: Optional[Callable[[str, str], None]] = None,
        on_state: Optional[Callable[[EngineStats], None]] = None,
        pcap_factory: Optional[Callable[[], NpcapDevice]] = None,
        adapter_lookup: Optional[Callable[[str], Optional[AdapterInfo]]] = None,
        udp_bind_host: Optional[str] = None,
    ) -> None:
        self._on_log = on_log
        self._on_state = on_state
        self._pcap_factory = pcap_factory or NpcapDevice
        self._adapter_lookup = adapter_lookup or get_adapter_by_guid
        self._udp_bind_host = udp_bind_host

        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._send_logoff_on_stop = True
        self._state_lock = threading.Lock()
        self._stats = EngineStats()
        self._active_config: Optional[AuthConfig] = None

    @property
    def is_running(self) -> bool:
        t = self._thread
        return bool(t and t.is_alive())

    def get_stats(self) -> EngineStats:
        with self._state_lock:
            return EngineStats(**self._stats.__dict__)

    def _log(self, level: str, msg: str) -> None:
        if self._on_log:
            try:
                self._on_log(level, msg)
            except Exception:
                pass

    def _update_stats(self, **kwargs) -> None:
        with self._state_lock:
            for k, v in kwargs.items():
                setattr(self._stats, k, v)
            snap = EngineStats(**self._stats.__dict__)
        if self._on_state:
            try:
                self._on_state(snap)
            except Exception:
                pass

    def start(self, config: AuthConfig) -> None:
        """启动后台认证与保活线程。"""
        if self.is_running:
            self.disconnect(send_logoff=True)

        self._active_config = config
        self._stop_event.clear()
        self._send_logoff_on_stop = True
        self._update_stats(
            state=AuthState.LOGGING_OFF,
            online_since=None,
            last_hb_at=None,
            hb_count=0,
            hb_loss=0,
            last_rtt_ms=None,
            server_mac="",
            local_ip="",
            adapter_name="",
            last_error="",
        )
        self._thread = threading.Thread(
            target=self._worker_loop,
            args=(config,),
            name="DrComLiteEngine",
            daemon=True,
        )
        self._thread.start()

    def disconnect(self, send_logoff: bool = True, wait_timeout: float = 5.0) -> None:
        """请求断开连接并可选发送 802.1X Logoff。"""
        self._send_logoff_on_stop = send_logoff
        self._stop_event.set()
        t = self._thread
        if t and t.is_alive() and threading.current_thread() is not t:
            t.join(timeout=wait_timeout)
        self._thread = None
        if self.get_stats().state != AuthState.ERROR:
            self._update_stats(state=AuthState.IDLE, online_since=None)

    def stop(self) -> None:
        self.disconnect(send_logoff=True)

    def send_standalone_logoff(self, adapter_guid: str) -> tuple[bool, str]:
        """仅打开 Npcap 发送 2 次 EAPOL-Logoff 注销帧，不修改系统路由。"""
        ad = self._adapter_lookup(adapter_guid)
        if ad is None or not ad.mac_bytes or len(ad.mac_bytes) < 6:
            return False, "未找到有效的目标网卡。"
        dev = self._pcap_factory()
        try:
            dev.open(ad.npcap_device, bpf_filter="ether proto 0x888e", read_timeout_ms=250)
            pkt = build_eapol_logoff(MULTICAST_MAC, ad.mac_bytes)
            dev.send_packet(pkt)
            time.sleep(0.25)
            dev.send_packet(pkt)
            return True, f"已通过 {ad.friendly_name} 发送 802.1X 注销报文。"
        except Exception as exc:
            return False, f"发送注销报文失败: {exc}"
        finally:
            dev.close()

    def _sleep_interruptible(self, seconds: float) -> bool:
        """可被 stop_event 秒级中断的等待；若已请求停止返回 True。"""
        return self._stop_event.wait(timeout=max(0.0, seconds))

    def _worker_loop(self, cfg: AuthConfig) -> None:
        while not self._stop_event.is_set():
            try:
                adapter = self._wait_for_ready_adapter(cfg)
                if adapter is None:
                    break
                self._run_single_session(cfg, adapter)
                # 正常退出（用户主动断开）
                break
            except _WaitLinkRequested as exc:
                self._log("WARN", f"{exc.reason}，等待有线网卡重新连接...")
                self._update_stats(state=AuthState.WAITING_LINK, online_since=None, last_error=exc.reason)
                if self._sleep_interruptible(cfg.link_poll_interval_sec):
                    break
            except _ReconnectRequested as exc:
                if not cfg.auto_reconnect or self._stop_event.is_set():
                    self._update_stats(state=AuthState.ERROR, online_since=None, last_error=exc.reason)
                    self._log("ERR", f"连接中断: {exc.reason}")
                    break
                self._update_stats(state=AuthState.RECONNECTING, online_since=None, last_error=exc.reason)
                self._log("WARN", f"{exc.reason}，{exc.delay:.1f} 秒后自动重连...")
                if self._sleep_interruptible(exc.delay):
                    break
            except _FatalAuthError as exc:
                self._update_stats(state=AuthState.ERROR, online_since=None, last_error=exc.reason)
                self._log("ERR", f"认证终止（不会自动重试）: {exc.reason}")
                return
            except Exception as exc:
                self._update_stats(state=AuthState.ERROR, online_since=None, last_error=str(exc))
                self._log("ERR", f"未预期异常: {exc}")
                if not cfg.auto_reconnect or self._stop_event.is_set():
                    return
                if self._sleep_interruptible(cfg.reconnect_delay_sec):
                    return

        if self._stop_event.is_set():
            self._update_stats(state=AuthState.IDLE, online_since=None)

    def _wait_for_ready_adapter(self, cfg: AuthConfig) -> Optional[AdapterInfo]:
        logged_waiting = False
        while not self._stop_event.is_set():
            ad = self._adapter_lookup(cfg.adapter_guid)
            if ad is None:
                raise _FatalAuthError("所选网卡不存在，请刷新网卡列表后重新选择。")
            if not ad.mac_bytes or len(ad.mac_bytes) < 6:
                raise _FatalAuthError(f"网卡 {ad.friendly_name} 缺少有效的 MAC 地址。")

            ip = self._udp_bind_host or ad.usable_ipv4
            if ad.oper_up and ip:
                return ad

            if not cfg.auto_connect_on_link_up and not logged_waiting:
                raise _FatalAuthError(
                    f"网卡 {ad.friendly_name} 未插线或未获取到有效 IP（当前: {'在线' if ad.oper_up else '未连接'} / {ad.usable_ipv4 or '无IP'}）。"
                )

            if not logged_waiting:
                reason = "未检测到网线链接" if not ad.oper_up else "等待有线网卡 DHCP 分配有效 IPv4"
                self._log("INFO", f"{ad.friendly_name}: {reason}，待机监听中（零路由改动）...")
                logged_waiting = True
            self._update_stats(
                state=AuthState.WAITING_LINK,
                adapter_name=ad.friendly_name,
                local_ip="",
                online_since=None,
            )
            if self._sleep_interruptible(cfg.link_poll_interval_sec):
                return None
        return None

    def _create_bound_udp_socket(self, cfg: AuthConfig, adapter: AdapterInfo, local_ip: str) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            # 绑定物理出站接口，绕开 FlClash TUN 虚拟网卡，不改系统路由表
            if adapter.if_index > 0 and not local_ip.startswith("127."):
                try:
                    sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", adapter.if_index))
                except OSError as exc:
                    self._log("WARN", f"设置 IP_UNICAST_IF(if={adapter.if_index}) 失败，仅使用源IP绑定: {exc}")
            sock.bind((local_ip, cfg.local_udp_port))
            sock.settimeout(0.25)
            return sock
        except OSError as exc:
            sock.close()
            if getattr(exc, "winerror", None) == 10048 or exc.errno == errno.EADDRINUSE:
                raise _FatalAuthError(
                    f"UDP {cfg.local_udp_port} 端口被占用！通常是原版 DrClient.exe 仍在运行，请先点击「停止原版 Dr.COM」。"
                ) from exc
            raise _ReconnectRequested(f"初始化 UDP Socket 失败: {exc}", delay=cfg.reconnect_delay_sec) from exc

    def _run_single_session(self, cfg: AuthConfig, adapter: AdapterInfo) -> None:
        local_ip = self._udp_bind_host or adapter.usable_ipv4
        if not local_ip:
            raise _WaitLinkRequested("网卡尚未获取到有效 IPv4 地址")

        local_mac = adapter.mac_bytes[:6]
        dns_ip = (cfg.dns_server or "").strip() or (adapter.dns_list[0] if adapter.dns_list else DEFAULT_DNS) or FALLBACK_DNS
        hostname = (cfg.hostname or "").strip() or socket.gethostname() or "DESKTOP-PC"
        version_bytes = parse_hex_bytes(cfg.version_hex)

        self._update_stats(
            adapter_name=adapter.friendly_name,
            local_ip=local_ip,
            hb_count=0,
            hb_loss=0,
            last_rtt_ms=None,
        )
        self._log(
            "INFO",
            f"开始连接 | 网卡: {adapter.friendly_name} (IF {adapter.if_index}) | IP: {local_ip} | MAC: {adapter.mac_str} | 服务器: {cfg.auth_server}:{cfg.auth_port}",
        )

        pcap = self._pcap_factory()
        eap_queue: queue.Queue[bytes] = queue.Queue()
        reader_stop = threading.Event()
        reader_err: list[str] = []

        mac_colon = ":".join(f"{b:02x}" for b in local_mac)
        bpf = f"ether proto 0x888e and ether dst {mac_colon} and not ether src {mac_colon}"
        try:
            pcap.open(adapter.npcap_device, bpf_filter=bpf, read_timeout_ms=250)
        except NpcapError as exc:
            raise _ReconnectRequested(f"打开 Npcap 失败: {exc}", delay=cfg.reconnect_delay_sec) from exc

        def _reader() -> None:
            while not reader_stop.is_set() and not self._stop_event.is_set():
                try:
                    raw = pcap.recv_packet()
                    if raw:
                        eap_queue.put(raw)
                except NpcapClosedError:
                    break
                except NpcapError as err:
                    reader_err.append(str(err))
                    break

        reader_thread = threading.Thread(target=_reader, name="DrComEapReader", daemon=True)
        reader_thread.start()

        udp_sock: Optional[socket.socket] = None
        server_mac: Optional[bytes] = None
        crc_md5_16 = bytearray(16)
        last_misc_crc4: Optional[bytes] = None
        tailinfo_16 = b""
        pkg_id = 0
        flux1 = b"\x00\x00\x00\x00"
        flux3 = b"\x00\x00\x00\x00"
        udp_phase_started = False
        hb_active = False
        next_hb_at = 0.0
        hb_sent_at: Optional[float] = None
        hb_waiting_ack = False
        hb_loss = 0
        last_link_check = time.monotonic()

        def _hex_dump(prefix: str, payload: bytes) -> None:
            if cfg.debug_hex:
                self._log("DEBUG", f"{prefix} ({len(payload)}B): {payload[:64].hex(' ')}")

        def _drain_eap_queue() -> None:
            while True:
                try:
                    eap_queue.get_nowait()
                except queue.Empty:
                    break

        def _send_udp(payload: bytes) -> None:
            assert udp_sock is not None
            _hex_dump("UDP TX", payload)
            udp_sock.sendto(payload, (cfg.auth_server, cfg.auth_port))

        def _send_eap(frame: bytes) -> None:
            _hex_dump("EAP TX", frame)
            pcap.send_packet(frame)

        def _handle_eap_packet(raw_frame: bytes) -> tuple[bool, bool]:
            """处理单帧 802.1X 报文，返回 (got_eap_success, got_eap_failure)。"""
            nonlocal server_mac
            pkt = parse_eap_frame(raw_frame, local_mac)
            if not pkt:
                return False, False
            _hex_dump("EAP RX", raw_frame)
            if server_mac is None:
                server_mac = pkt["src_mac"]
                self._update_stats(server_mac=":".join(f"{b:02X}" for b in server_mac))
                self._log("INFO", f"发现认证交换机 MAC: {':'.join(f'{b:02X}' for b in server_mac)}")

            code = pkt["code"]
            eap_id = pkt["eap_id"]
            eap_type = pkt["eap_type"]
            dst = server_mac or pkt["src_mac"]

            if code == EAP_REQUEST:
                if eap_type == EAP_TYPE_IDENTITY:
                    self._log("INFO", "交换机请求 Identity，回复学号...")
                    _send_eap(build_eap_response_identity(eap_id, dst, local_mac, cfg.username, local_ip))
                elif eap_type == EAP_TYPE_MD5:
                    if len(pkt["data"]) < 17:
                        self._log("WARN", "收到异常长度的 EAP-MD5 Challenge 帧，忽略")
                        return False, False
                    challenge_16 = pkt["data"][1:17]
                    self._log("INFO", "交换机请求 MD5-Challenge，回复加密摘要...")
                    frame, md5_16 = build_eap_response_md5(
                        eap_id, challenge_16, dst, local_mac, cfg.username, cfg.password, local_ip
                    )
                    crc_md5_16[:] = md5_16
                    if last_misc_crc4 is not None:
                        crc_md5_16[0:4] = last_misc_crc4
                    _send_eap(frame)
                elif eap_type == EAP_TYPE_NOTIFICATION:
                    is_fatal, zh_msg, is_time_limit = translate_eap_notification(pkt["data"])
                    if is_fatal:
                        raise _FatalAuthError(zh_msg)
                    if is_time_limit:
                        raise _ReconnectRequested(zh_msg, delay=60.0)
                    self._log("INFO", f"服务器通知: {zh_msg}")
                else:
                    self._log("WARN", f"收到未处理 EAP Request 类型: 0x{eap_type:02x}")
            elif code == EAP_SUCCESS:
                self._log("OK", "802.1X 认证成功！")
                return True, False
            elif code == EAP_FAILURE:
                self._log("WARN", "收到交换机 EAP-Failure（会话被拒绝或已下线）")
                return False, True
            return False, False

        try:
            # 1. 发送 2 次 EAPOL-Logoff 清理可能残留的旧状态
            self._update_stats(state=AuthState.LOGGING_OFF)
            self._log("INFO", "发送 EAPOL-Logoff 清理旧会话...")
            logoff_pkt = build_eapol_logoff(MULTICAST_MAC, local_mac)
            saw_failure = False
            for _ in range(2):
                if self._stop_event.is_set():
                    return
                _send_eap(logoff_pkt)
                deadline = time.monotonic() + cfg.logoff_wait_sec
                while time.monotonic() < deadline and not self._stop_event.is_set():
                    try:
                        raw = eap_queue.get(timeout=0.1)
                        parsed = parse_eap_frame(raw, local_mac)
                        if parsed and parsed["code"] == EAP_FAILURE:
                            saw_failure = True
                            self._log("INFO", "已收到旧会话下线确认 (EAP-Failure)")
                    except queue.Empty:
                        pass
            if saw_failure:
                if self._sleep_interruptible(min(1.5, cfg.eap_start_timeout_sec)):
                    return
            _drain_eap_queue()

            # 2. 初始化物理接口直出 UDP Socket
            udp_sock = self._create_bound_udp_socket(cfg, adapter, local_ip)

            # 3. 发起 EAPOL-Start 寻找交换机 MAC
            self._update_stats(state=AuthState.AUTH_8021X)
            if cfg.start_mac_mode == "broadcast":
                targets = [(BROADCAST_MAC, "广播")]
            elif cfg.start_mac_mode == "multicast":
                targets = [(MULTICAST_MAC, "组播")]
            else:
                targets = [(MULTICAST_MAC, "组播"), (BROADCAST_MAC, "广播")]

            got_first_eap = False
            eap_success = False
            for attempt in range(cfg.eap_max_start_retries):
                if self._stop_event.is_set():
                    return
                dst_mac, label = targets[attempt % len(targets)]
                self._log("INFO", f"发送 EAPOL-Start（{label} 第 {attempt + 1}/{cfg.eap_max_start_retries} 次）...")
                _send_eap(build_eapol_start(dst_mac, local_mac))
                deadline = time.monotonic() + cfg.eap_start_timeout_sec
                while time.monotonic() < deadline and not self._stop_event.is_set():
                    try:
                        raw = eap_queue.get(timeout=0.15)
                        parsed = parse_eap_frame(raw, local_mac)
                        if not parsed:
                            continue
                        got_first_eap = True
                        ok, fail = _handle_eap_packet(raw)
                        if ok:
                            eap_success = True
                        if fail:
                            raise _ReconnectRequested("802.1X 握手阶段收到 EAP-Failure", delay=cfg.reconnect_delay_sec)
                        break
                    except queue.Empty:
                        if reader_err:
                            raise _ReconnectRequested(f"Npcap 读取失败: {reader_err[-1]}", delay=cfg.reconnect_delay_sec)
                if got_first_eap:
                    break

            if not got_first_eap:
                raise _ReconnectRequested("未收到交换机 802.1X 响应（请确认网线已接入校园网端口）", delay=cfg.reconnect_delay_sec)

            # 4. 完成 EAP 认证 + 后续 UDP 握手 & 在线保活循环
            while not self._stop_event.is_set():
                if reader_err:
                    raise _ReconnectRequested(f"Npcap 异常: {reader_err[-1]}", delay=cfg.reconnect_delay_sec)

                # 4a. 消费所有到达的 802.1X 报文（支持在线期交换机重新质询）
                while True:
                    try:
                        raw = eap_queue.get_nowait()
                    except queue.Empty:
                        break
                    ok, fail = _handle_eap_packet(raw)
                    if ok and not udp_phase_started:
                        eap_success = True
                    if fail:
                        raise _ReconnectRequested("802.1X 掉线 (收到 EAP-Failure)", delay=cfg.reconnect_delay_sec)

                # 4b. EAP Success 后延迟发 MISC_START_ALIVE
                if eap_success and not udp_phase_started:
                    self._update_stats(state=AuthState.AUTH_UDP)
                    if self._sleep_interruptible(cfg.misc_alive_delay_sec):
                        return
                    self._log("INFO", "发送 Dr.COM UDP 探测包 (MISC_START_ALIVE)...")
                    _send_udp(build_misc_start_alive())
                    udp_phase_started = True
                    hb_active = True
                    hb_waiting_ack = True
                    hb_sent_at = time.monotonic()
                    next_hb_at = time.monotonic() + cfg.heartbeat_interval

                # 4c. 接收 UDP 报文（250ms 超时）
                if udp_sock is not None:
                    try:
                        data, addr = udp_sock.recvfrom(2048)
                        if addr[0] == cfg.auth_server:
                            _hex_dump("UDP RX", data)
                            parsed_u = parse_udp_packet(data)
                            if parsed_u:
                                if parsed_u["kind"] == "server_info":
                                    if parsed_u["message"]:
                                        self._log("INFO", f"服务器消息: {parsed_u['message']}")
                                elif parsed_u["kind"] == "drcom":
                                    dtype = parsed_u["drcom_type"]
                                    if dtype == MISC_RESPONSE_FOR_ALIVE:
                                        self._log("INFO", "收到 MISC_RESPONSE_FOR_ALIVE，提交客户端属性...")
                                        hb_waiting_ack = False
                                        hb_loss = 0
                                        if self._sleep_interruptible(cfg.misc_info_delay_sec):
                                            return
                                        misc_pkt, crc4 = build_misc_info(
                                            username=cfg.username,
                                            hostname=hostname,
                                            local_mac=local_mac,
                                            local_ip=local_ip,
                                            dns_ip=dns_ip,
                                            challenge_4=parsed_u["challenge"],
                                            version_bytes=version_bytes,
                                            dll_hash=cfg.dll_hash,
                                        )
                                        last_misc_crc4 = crc4
                                        crc_md5_16[0:4] = crc4
                                        _send_udp(misc_pkt)
                                        hb_sent_at = time.monotonic()
                                        hb_waiting_ack = True
                                    elif dtype == MISC_RESPONSE_INFO:
                                        tailinfo_16 = encrypt_drcom_info(parsed_u["tail"])
                                        hb01 = build_misc_hb_01(pkg_id, flux1)
                                        pkg_id = (pkg_id + 1) & 0xFF
                                        _send_udp(hb01)
                                        hb_active = True
                                        hb_waiting_ack = True
                                        hb_sent_at = time.monotonic()
                                        next_hb_at = time.monotonic() + cfg.heartbeat_interval
                                        now_ts = time.time()
                                        self._update_stats(state=AuthState.ONLINE, online_since=now_ts, hb_loss=0)
                                        self._log("OK", "Dr.COM UDP 扩展登录成功！校园网已正式连通。")
                                    elif dtype == MISC_HEART_BEAT:
                                        sub = parsed_u["hb_subtype"]
                                        if sub == MISC_FILE_TYPE:
                                            hb01 = build_misc_hb_01(pkg_id, flux1)
                                            pkg_id = (pkg_id + 1) & 0xFF
                                            _send_udp(hb01)
                                        elif sub == MISC_HB_02:
                                            flux3 = parsed_u["flux"]
                                            hb03 = build_misc_hb_03(pkg_id, flux3, local_ip)
                                            pkg_id = (pkg_id + 1) & 0xFF
                                            _send_udp(hb03)
                                        elif sub == MISC_HB_04:
                                            now_m = time.monotonic()
                                            rtt_ms = (
                                                round((now_m - hb_sent_at) * 1000.0, 1)
                                                if hb_sent_at is not None
                                                else None
                                            )
                                            hb_waiting_ack = False
                                            hb_loss = 0
                                            next_hb_at = now_m + cfg.heartbeat_interval
                                            cur = self.get_stats()
                                            self._update_stats(
                                                state=AuthState.ONLINE,
                                                online_since=cur.online_since or time.time(),
                                                last_hb_at=time.time(),
                                                hb_count=cur.hb_count + 1,
                                                hb_loss=0,
                                                last_rtt_ms=rtt_ms,
                                                last_error="",
                                            )
                                            self._log(
                                                "DEBUG" if not cfg.debug_hex else "INFO",
                                                f"心跳保活成功 #{cur.hb_count + 1}"
                                                + (f" (RTT {rtt_ms} ms)" if rtt_ms is not None else ""),
                                            )
                                        else:
                                            self._log("WARN", f"收到未知心跳子类型: 0x{sub:02x}")
                                    elif dtype == MISC_RESPONSE_HEART_BEAT:
                                        hb01 = build_misc_hb_01(pkg_id, flux1)
                                        pkg_id = (pkg_id + 1) & 0xFF
                                        _send_udp(hb01)
                                    else:
                                        self._log("WARN", f"收到未知 Dr.COM UDP 类型: 0x{dtype:02x}")
                    except socket.timeout:
                        pass
                    except OSError as exc:
                        raise _ReconnectRequested(f"UDP 通信失败: {exc}", delay=cfg.reconnect_delay_sec) from exc

                # 4d. 检查心跳超时与定时发送 0xff 心跳
                now_m = time.monotonic()
                if hb_active:
                    if hb_waiting_ack and hb_sent_at is not None and (now_m - hb_sent_at) > cfg.heartbeat_timeout:
                        hb_loss += 1
                        hb_waiting_ack = False
                        self._update_stats(hb_loss=hb_loss)
                        self._log("WARN", f"UDP 心跳超时未响应 ({hb_loss}/{cfg.max_hb_loss})")
                        if hb_loss >= cfg.max_hb_loss:
                            raise _ReconnectRequested(
                                f"连续 {hb_loss} 次 UDP 心跳超时，判定已掉线",
                                delay=cfg.reconnect_delay_sec,
                            )

                    if now_m >= next_hb_at:
                        if tailinfo_16:
                            alive_pkt = build_alive_heartbeat(bytes(crc_md5_16), tailinfo_16)
                            _send_udp(alive_pkt)
                        else:
                            # 处于初始 MISC_START_ALIVE 阶段尚未拿到 tailinfo 时重试探测
                            _send_udp(build_misc_start_alive())
                        hb_sent_at = now_m
                        hb_waiting_ack = True
                        next_hb_at = now_m + cfg.heartbeat_interval

                # 4e. 每 2s 检查一次物理网线是否被拔出（绝不因 TUN 抖动断线）
                if now_m - last_link_check >= 2.0:
                    last_link_check = now_m
                    cur_ad = self._adapter_lookup(cfg.adapter_guid)
                    if cur_ad is not None and not cur_ad.oper_up:
                        raise _WaitLinkRequested(f"物理网卡 {cur_ad.friendly_name} 链路断开（网线可能已拔出）")

        finally:
            reader_stop.set()
            if self._stop_event.is_set() and self._send_logoff_on_stop:
                try:
                    logoff_pkt = build_eapol_logoff(MULTICAST_MAC, local_mac)
                    pcap.send_packet(logoff_pkt)
                    time.sleep(0.1)
                    pcap.send_packet(logoff_pkt)
                    self._log("INFO", "已发送 802.1X 注销帧下线。")
                except Exception:
                    pass
            pcap.breakloop()
            pcap.close()
            if reader_thread.is_alive():
                reader_thread.join(timeout=1.0)
            if udp_sock is not None:
                try:
                    udp_sock.close()
                except OSError:
                    pass


def run_sniff_diagnostic(
    adapter_guid: str,
    duration_sec: int = 20,
    log_cb: Optional[Callable[[str], None]] = None,
) -> str:
    """抓取指定网卡的 802.1X 与 UDP 61440 握手报文（脱敏后写入配置目录并返回日志路径）。"""
    ad = get_adapter_by_guid(adapter_guid)
    if ad is None:
        raise RuntimeError("未找到指定网卡。")

    out_dir = get_config_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = out_dir / f"sniff_{ts}.log"

    dev = NpcapDevice()
    lines: list[str] = [
        f"# DrCom Lite 协议抓包诊断日志 ({datetime.now().isoformat(timespec='seconds')})",
        f"# 网卡: {ad.friendly_name} ({ad.description}) IF={ad.if_index} MAC={ad.mac_str} IP={ad.usable_ipv4 or '无'}",
        "# 过滤规则: (ether proto 0x888e) or (udp port 61440)",
        "# 注: EAP-MD5 为单向摘要，不包含明文密码；长度和十六进制供协议字段校验使用。",
        "",
    ]
    if log_cb:
        log_cb(f"开始在 {ad.friendly_name} 上抓包 {duration_sec} 秒...")

    count = 0
    dev.open(ad.npcap_device, bpf_filter="(ether proto 0x888e) or (udp port 61440)", read_timeout_ms=250)
    try:
        end_at = time.monotonic() + max(1, duration_sec)
        while time.monotonic() < end_at:
            pkt = dev.recv_packet()
            if not pkt:
                continue
            count += 1
            stamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            proto_tag = "ETH"
            if len(pkt) >= 14 and pkt[12:14] == b"\x88\x8e":
                proto_tag = "EAPOL"
            elif len(pkt) >= 42 and pkt[12:14] == b"\x08\x00" and pkt[23] == 17:
                proto_tag = "UDP61440"
            entry = f"[{stamp}] #{count:03d} [{proto_tag}] len={len(pkt)} | {pkt.hex(' ')}"
            lines.append(entry)
            if log_cb:
                log_cb(f"捕获 #{count} [{proto_tag}] {len(pkt)}B")
    finally:
        dev.close()

    lines.append("")
    lines.append(f"# 共捕获 {count} 个数据包")
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return str(out_path)
