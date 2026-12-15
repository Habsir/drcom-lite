"""基于 Npcap (wpcap.dll) 的二层 802.1X 原始帧收发封装。"""

from __future__ import annotations

import ctypes
import os
import threading
from pathlib import Path
from typing import Optional


class NpcapError(RuntimeError):
    """Npcap 初始化、过滤或发包错误。"""


class NpcapClosedError(NpcapError):
    """Npcap 句柄被 breakloop 或关闭。"""


class PcapPkthdr(ctypes.Structure):
    """64 位 Windows Npcap `struct pcap_pkthdr`（共 16 字节）。"""

    _fields_ = [
        ("tv_sec", ctypes.c_long),
        ("tv_usec", ctypes.c_long),
        ("caplen", ctypes.c_uint32),
        ("len", ctypes.c_uint32),
    ]


class BpfProgram(ctypes.Structure):
    _fields_ = [
        ("bf_len", ctypes.c_uint),
        ("bf_insns", ctypes.c_void_p),
    ]


class PcapIf(ctypes.Structure):
    pass


PcapIf._fields_ = [
    ("next", ctypes.POINTER(PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint),
]


_WPCAP = None
_WPCAP_LOCK = threading.Lock()
_DLL_DIR_HANDLE = None


def _load_wpcap():
    global _WPCAP, _DLL_DIR_HANDLE
    if _WPCAP is not None:
        return _WPCAP
    with _WPCAP_LOCK:
        if _WPCAP is not None:
            return _WPCAP
        npcap_dir = Path(r"C:\Windows\System32\Npcap")
        candidates = [
            npcap_dir / "wpcap.dll",
            Path(r"C:\Windows\System32\wpcap.dll"),
        ]
        if npcap_dir.is_dir() and hasattr(os, "add_dll_directory"):
            _DLL_DIR_HANDLE = os.add_dll_directory(str(npcap_dir))
        last_err: Optional[Exception] = None
        for path in candidates:
            if path.exists():
                try:
                    lib = ctypes.CDLL(str(path))
                    _configure_prototypes(lib)
                    _WPCAP = lib
                    return _WPCAP
                except OSError as exc:
                    last_err = exc
        raise NpcapError(
            f"未找到或无法加载 Npcap wpcap.dll，请确认已安装 Npcap (https://npcap.com/)。详情: {last_err}"
        )


def _configure_prototypes(lib) -> None:
    lib.pcap_lib_version.argtypes = []
    lib.pcap_lib_version.restype = ctypes.c_char_p

    lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(PcapIf)), ctypes.c_char_p]
    lib.pcap_findalldevs.restype = ctypes.c_int

    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(PcapIf)]
    lib.pcap_freealldevs.restype = None

    lib.pcap_open_live.argtypes = [
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_char_p,
    ]
    lib.pcap_open_live.restype = ctypes.c_void_p

    lib.pcap_compile.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(BpfProgram),
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint32,
    ]
    lib.pcap_compile.restype = ctypes.c_int

    lib.pcap_setfilter.argtypes = [ctypes.c_void_p, ctypes.POINTER(BpfProgram)]
    lib.pcap_setfilter.restype = ctypes.c_int

    lib.pcap_freecode.argtypes = [ctypes.POINTER(BpfProgram)]
    lib.pcap_freecode.restype = None

    lib.pcap_sendpacket.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_int]
    lib.pcap_sendpacket.restype = ctypes.c_int

    lib.pcap_next_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(PcapPkthdr)),
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ]
    lib.pcap_next_ex.restype = ctypes.c_int

    lib.pcap_geterr.argtypes = [ctypes.c_void_p]
    lib.pcap_geterr.restype = ctypes.c_char_p

    lib.pcap_breakloop.argtypes = [ctypes.c_void_p]
    lib.pcap_breakloop.restype = None

    lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_close.restype = None


def is_npcap_available() -> tuple[bool, str]:
    """检测本机 Npcap 是否可用，并返回版本字符串或错误说明。"""
    try:
        lib = _load_wpcap()
        ver = (lib.pcap_lib_version() or b"").decode("utf-8", errors="ignore")
        alldevs = ctypes.POINTER(PcapIf)()
        errbuf = ctypes.create_string_buffer(256)
        rc = lib.pcap_findalldevs(ctypes.byref(alldevs), errbuf)
        if rc != 0:
            err = errbuf.value.decode("mbcs", errors="ignore")
            return False, f"Npcap 枚举网卡失败 (rc={rc}): {err}"
        if alldevs:
            lib.pcap_freealldevs(alldevs)
        return True, ver or "Npcap 可用"
    except Exception as exc:
        return False, str(exc)


def list_npcap_devices() -> list[tuple[str, str]]:
    """返回 Npcap 可见设备列表 [(device_name, description), ...]。"""
    lib = _load_wpcap()
    alldevs = ctypes.POINTER(PcapIf)()
    errbuf = ctypes.create_string_buffer(256)
    rc = lib.pcap_findalldevs(ctypes.byref(alldevs), errbuf)
    if rc != 0:
        raise NpcapError(errbuf.value.decode("mbcs", errors="ignore"))
    result: list[tuple[str, str]] = []
    try:
        cur = alldevs
        while cur:
            d = cur.contents
            name = (d.name or b"").decode("utf-8", errors="ignore")
            desc = (d.description or b"").decode("mbcs", errors="ignore")
            result.append((name, desc))
            cur = d.next
    finally:
        if alldevs:
            lib.pcap_freealldevs(alldevs)
    return result


class NpcapDevice:
    """线程安全的 Npcap 设备读写封装。"""

    def __init__(self) -> None:
        self._lib = _load_wpcap()
        self._handle: Optional[int] = None
        self._lock = threading.Lock()

    @property
    def is_open(self) -> bool:
        return self._handle is not None

    def open(
        self,
        device_name: str,
        bpf_filter: Optional[str] = "ether proto 0x888e",
        read_timeout_ms: int = 250,
    ) -> None:
        with self._lock:
            if self._handle is not None:
                self._close_unlocked()

            errbuf = ctypes.create_string_buffer(256)
            handle = self._lib.pcap_open_live(
                device_name.encode("utf-8"),
                65536,
                1,
                int(read_timeout_ms),
                errbuf,
            )
            if not handle:
                msg = errbuf.value.decode("mbcs", errors="ignore")
                raise NpcapError(f"无法打开 Npcap 设备 {device_name}: {msg}")

            self._handle = handle
            if bpf_filter:
                try:
                    self._apply_filter_unlocked(bpf_filter)
                except NpcapError:
                    # 某些环境 BPF 过滤语法较严时退化为宽泛 802.1X 过滤
                    if bpf_filter != "ether proto 0x888e":
                        try:
                            self._apply_filter_unlocked("ether proto 0x888e")
                        except NpcapError:
                            self._close_unlocked()
                            raise
                    else:
                        self._close_unlocked()
                        raise

    def _apply_filter_unlocked(self, bpf_filter: str) -> None:
        prog = BpfProgram()
        rc = self._lib.pcap_compile(
            self._handle,
            ctypes.byref(prog),
            bpf_filter.encode("ascii"),
            1,
            0xFFFFFFFF,
        )
        if rc != 0:
            err = (self._lib.pcap_geterr(self._handle) or b"").decode("mbcs", errors="ignore")
            raise NpcapError(f"编译 BPF 过滤规则失败 ({bpf_filter}): {err}")
        try:
            rc2 = self._lib.pcap_setfilter(self._handle, ctypes.byref(prog))
            if rc2 != 0:
                err = (self._lib.pcap_geterr(self._handle) or b"").decode("mbcs", errors="ignore")
                raise NpcapError(f"设置 BPF 过滤规则失败: {err}")
        finally:
            self._lib.pcap_freecode(ctypes.byref(prog))

    def send_packet(self, frame: bytes) -> None:
        if not frame:
            return
        with self._lock:
            handle = self._handle
            if handle is None:
                raise NpcapClosedError("Npcap 设备已关闭")
            arr = (ctypes.c_ubyte * len(frame)).from_buffer_copy(frame)
            rc = self._lib.pcap_sendpacket(handle, arr, len(frame))
            if rc != 0:
                err = (self._lib.pcap_geterr(handle) or b"").decode("mbcs", errors="ignore")
                raise NpcapError(f"发送 802.1X 数据包失败: {err}")

    def recv_packet(self) -> Optional[bytes]:
        handle = self._handle
        if handle is None:
            raise NpcapClosedError("Npcap 设备已关闭")
        hdr = ctypes.POINTER(PcapPkthdr)()
        pkt = ctypes.POINTER(ctypes.c_ubyte)()
        rc = self._lib.pcap_next_ex(handle, ctypes.byref(hdr), ctypes.byref(pkt))
        if rc == 1:
            caplen = int(hdr.contents.caplen)
            if caplen <= 0:
                return None
            return bytes(ctypes.string_at(pkt, caplen))
        if rc == 0:
            return None
        if rc == -2:
            raise NpcapClosedError("Npcap 抓包循环已中断")
        err = ""
        if self._handle is not None:
            err = (self._lib.pcap_geterr(handle) or b"").decode("mbcs", errors="ignore")
        raise NpcapError(f"读取 802.1X 数据包失败 (rc={rc}): {err}")

    def breakloop(self) -> None:
        handle = self._handle
        if handle is not None:
            try:
                self._lib.pcap_breakloop(handle)
            except Exception:
                pass

    def _close_unlocked(self) -> None:
        if self._handle is not None:
            try:
                self._lib.pcap_close(self._handle)
            finally:
                self._handle = None

    def close(self) -> None:
        with self._lock:
            self._close_unlocked()
