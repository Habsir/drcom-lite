"""SCUT Dr.COM 802.1X + UDP 61440 扩展认证协议编解码（纯标准库实现）。"""

from __future__ import annotations

import hashlib
import socket
import struct
import time
from typing import Optional

MULTICAST_MAC = b"\x01\x80\xc2\x00\x00\x03"
BROADCAST_MAC = b"\xff\xff\xff\xff\xff\xff"
UNICAST_MAC = b"\x01\xd0\xf8\x00\x00\x03"
ETH_P_PAE = b"\x88\x8e"

DEFAULT_AUTH_SERVER = "202.38.210.131"
DEFAULT_AUTH_PORT = 61440
DEFAULT_DNS = "10.5.5.5"
FALLBACK_DNS = "222.201.130.30"

# 默认版本号（与 scutclient 相同）：DrCOM\x00\x96\x02\x2a
DEFAULT_VERSION_HEX = "4472434f4d0096022a"
# 本机 C:\Drcom\DrUpdateClient\DrAuthSvr.dll (2023-12-27) 在日志中上报的 SHA1
DEFAULT_HASH_LOCAL = "b1b54da1eb64ed14592830f7f895c373d507472a"
# 经典 scutclient 预设 SHA1
CLASSIC_HASH_SCUTCLIENT = "2ec15ad258aee9604b18f2f8114da38db16efd00"

# EAPOL Types
EAPOL_EAP = 0x00
EAPOL_START = 0x01
EAPOL_LOGOFF = 0x02

# EAP Codes
EAP_REQUEST = 1
EAP_RESPONSE = 2
EAP_SUCCESS = 3
EAP_FAILURE = 4

# EAP Types
EAP_TYPE_IDENTITY = 1
EAP_TYPE_NOTIFICATION = 2
EAP_TYPE_MD5 = 4

# Dr.COM UDP Types (data[4])
MISC_START_ALIVE = 0x01
MISC_RESPONSE_FOR_ALIVE = 0x02
MISC_INFO = 0x03
MISC_RESPONSE_INFO = 0x04
MISC_RESPONSE_HEART_BEAT = 0x06
MISC_HEART_BEAT = 0x0B

# Dr.COM UDP Heartbeat Subtypes (data[5] when data[4] == 0x0b)
MISC_HB_01 = 0x01
MISC_HB_02 = 0x02
MISC_HB_03 = 0x03
MISC_HB_04 = 0x04
MISC_FILE_TYPE = 0x06


def drcom_crc32(data: bytes) -> int:
    """计算 Dr.COM 私有 32 位校验值（每 4 字节小端异或后乘以 19680126）。"""
    if len(data) % 4 != 0:
        raise ValueError(f"drcom_crc32 输入长度必须为 4 的倍数，当前为 {len(data)}")
    ret = 0
    for i in range(0, len(data), 4):
        (word,) = struct.unpack_from("<I", data, i)
        ret ^= word
    ret &= 0xFFFFFFFF
    ret = (ret * 19680126) & 0xFFFFFFFF
    return ret


def encrypt_drcom_info(info: bytes) -> bytes:
    """对 MISC_RESPONSE_INFO 返回的 16 字节 tailinfo 做逐字节循环左移解密。"""
    if len(info) < 16:
        raise ValueError(f"tailinfo 长度至少 16 字节，当前为 {len(info)}")
    out = bytearray(16)
    for i in range(16):
        b = info[i]
        shift = i & 0x07
        if shift == 0:
            out[i] = b
        else:
            out[i] = ((b << shift) | (b >> (8 - shift))) & 0xFF
    return bytes(out)


def eap_md5_digest(eap_id: int, password: str, challenge_16: bytes) -> bytes:
    """计算 EAP-MD5-Challenge 16 字节摘要: MD5(id + password + challenge[0:16])。"""
    if len(challenge_16) < 16:
        raise ValueError("EAP-MD5 challenge 长度不足 16 字节")
    payload = bytes([eap_id & 0xFF]) + password.encode("utf-8") + challenge_16[:16]
    return hashlib.md5(payload).digest()


def _pad_frame(buf: bytearray, fill: int = 0x00, min_len: int = 96) -> bytes:
    if len(buf) < min_len:
        buf.extend(bytes([fill]) * (min_len - len(buf)))
    return bytes(buf)


def build_eapol_start(dst_mac: bytes, src_mac: bytes) -> bytes:
    """构造 96 字节 EAPOL-Start 帧。"""
    buf = bytearray(96)
    buf[0:6] = dst_mac[:6]
    buf[6:12] = src_mac[:6]
    buf[12:14] = ETH_P_PAE
    buf[14] = 0x01
    buf[15] = EAPOL_START
    buf[16:18] = b"\x00\x00"
    return bytes(buf)


def build_eapol_logoff(dst_mac: bytes, src_mac: bytes) -> bytes:
    """构造 96 字节 EAPOL-Logoff 帧（按 Dr.COM 规范以 0xA5 填充）。"""
    buf = bytearray([0xA5] * 96)
    buf[0:6] = dst_mac[:6]
    buf[6:12] = src_mac[:6]
    buf[12:14] = ETH_P_PAE
    buf[14] = 0x01
    buf[15] = EAPOL_LOGOFF
    buf[16:18] = b"\x00\x00"
    return bytes(buf)


def build_eap_response_identity(
    eap_id: int,
    server_mac: bytes,
    local_mac: bytes,
    username: str,
    local_ip: str,
) -> bytes:
    """构造 EAP Response/Identity 帧（含 Dr.COM 附加的本机 IP）。"""
    user_b = username.encode("ascii")
    eaplen = len(user_b) + 14
    eaplen_be = struct.pack("!H", eaplen)

    buf = bytearray()
    buf.extend(server_mac[:6])
    buf.extend(local_mac[:6])
    buf.extend(ETH_P_PAE)
    buf.extend(b"\x01\x00")
    buf.extend(eaplen_be)
    buf.append(EAP_RESPONSE)
    buf.append(eap_id & 0xFF)
    buf.extend(eaplen_be)
    buf.append(EAP_TYPE_IDENTITY)
    buf.extend(user_b)
    buf.extend(b"\x00\x44\x61\x00\x00")
    buf.extend(socket.inet_aton(local_ip))
    return _pad_frame(buf, fill=0x00, min_len=96)


def build_eap_response_md5(
    eap_id: int,
    challenge_16: bytes,
    server_mac: bytes,
    local_mac: bytes,
    username: str,
    password: str,
    local_ip: str,
) -> tuple[bytes, bytes]:
    """构造 EAP Response/MD5-Challenge 帧，返回 (frame, md5_16)。"""
    user_b = username.encode("ascii")
    md5_16 = eap_md5_digest(eap_id, password, challenge_16)
    eaplen = len(user_b) + 31
    eaplen_be = struct.pack("!H", eaplen)

    buf = bytearray()
    buf.extend(server_mac[:6])
    buf.extend(local_mac[:6])
    buf.extend(ETH_P_PAE)
    buf.extend(b"\x01\x00")
    buf.extend(eaplen_be)
    buf.append(EAP_RESPONSE)
    buf.append(eap_id & 0xFF)
    buf.extend(eaplen_be)
    buf.append(EAP_TYPE_MD5)
    buf.append(0x10)
    buf.extend(md5_16)
    buf.extend(user_b)
    buf.extend(b"\x00\x44\x61\x2a\x00")
    buf.extend(socket.inet_aton(local_ip))
    return _pad_frame(buf, fill=0x00, min_len=96), md5_16


def build_misc_start_alive() -> bytes:
    """构造 UDP 阶段初始探测包 MISC_START_ALIVE (8 字节)。"""
    return b"\x07\x00\x08\x00\x01\x00\x00\x00"


def build_misc_info(
    username: str,
    hostname: str,
    local_mac: bytes,
    local_ip: str,
    dns_ip: str,
    challenge_4: bytes,
    version_bytes: bytes,
    dll_hash: str,
) -> tuple[bytes, bytes]:
    """构造 244 字节 Dr.COM MISC_INFO 登录信息包，返回 (packet_bytes, crc4_bytes)。"""
    if len(challenge_4) < 4:
        raise ValueError("challenge_4 长度不足 4 字节")
    user_b = username.encode("ascii", errors="ignore")
    if len(user_b) > 32:
        user_b = user_b[:32]
    host_b = hostname.encode("ascii", errors="ignore")

    buf = bytearray(244)
    buf[0] = 0x07
    buf[1] = 0x01
    buf[2] = 0xF4
    buf[3] = 0x00
    buf[4] = MISC_INFO
    buf[5] = len(user_b)
    buf[6:12] = local_mac[:6]
    buf[12:16] = socket.inet_aton(local_ip)
    buf[16:20] = b"\x02\x22\x00\x2a"
    buf[20:24] = challenge_4[:4]
    buf[24:28] = b"\xc7\x2f\x31\x01"
    buf[28:32] = b"\x7e\x00\x00\x00"

    # 32..63: 用户名 + 主机名（共 32 字节）
    buf[32 : 32 + len(user_b)] = user_b
    host_space = 32 - len(user_b)
    if host_space > 0 and host_b:
        host_slice = host_b[:host_space]
        buf[32 + len(user_b) : 32 + len(user_b) + len(host_slice)] = host_slice

    # 64..75: 12 字节 0x00（已初始化）
    # 76..79: 主 DNS IP
    buf[76:80] = socket.inet_aton(dns_ip)
    # 80..95: 16 字节 0x00

    # 96..115: OS 参数
    buf[96:116] = (
        b"\x94\x00\x00\x00"
        b"\x06\x00\x00\x00"
        b"\x02\x00\x00\x00"
        b"\xf0\x23\x00\x00"
        b"\x02\x00\x00\x00"
    )

    # 116..179: 64 字节 Version
    ver_slice = version_bytes[:64]
    buf[116 : 116 + len(ver_slice)] = ver_slice

    # 180..243: 64 字节 DrAuthSvr.dll Hash
    hash_b = dll_hash.encode("ascii", errors="ignore")[:64]
    buf[180 : 180 + len(hash_b)] = hash_b

    # 回填总长度（244 = 0x00F4）
    struct.pack_into("<H", buf, 2, len(buf))

    crc = drcom_crc32(bytes(buf))
    crc_bytes = struct.pack("<I", crc)
    buf[24:28] = crc_bytes
    buf[28] = 0x00
    return bytes(buf), crc_bytes


def build_misc_hb_01(pkg_id: int, flux_4: bytes = b"\x00\x00\x00\x00") -> bytes:
    """构造 40 字节 MISC_HEART_BEAT_01 响应包。"""
    buf = bytearray(40)
    buf[0] = 0x07
    buf[1] = pkg_id & 0xFF
    buf[2] = 0x28
    buf[3] = 0x00
    buf[4] = MISC_HEART_BEAT
    buf[5] = MISC_HB_01
    buf[6] = 0xDC
    buf[7] = 0x02
    buf[16:20] = flux_4[:4]
    return bytes(buf)


def build_misc_hb_03(pkg_id: int, flux_4: bytes, local_ip: str) -> bytes:
    """构造 40 字节 MISC_HEART_BEAT_03 响应包（带 flux 和本机 IP）。"""
    buf = bytearray(40)
    buf[0] = 0x07
    buf[1] = pkg_id & 0xFF
    buf[2] = 0x28
    buf[3] = 0x00
    buf[4] = MISC_HEART_BEAT
    buf[5] = MISC_HB_03
    buf[6] = 0xDC
    buf[7] = 0x02
    buf[16:20] = flux_4[:4]
    buf[28:32] = socket.inet_aton(local_ip)
    return bytes(buf)


def build_alive_heartbeat(
    crc_md5_16: bytes,
    tailinfo_16: bytes,
    timestamp: Optional[int] = None,
) -> bytes:
    """构造 38 字节定时保活包 (0xff ...)。"""
    if len(crc_md5_16) < 16 or len(tailinfo_16) < 16:
        raise ValueError("crc_md5_16 和 tailinfo_16 必须各至少 16 字节")
    ts = int(time.time()) if timestamp is None else int(timestamp)
    buf = bytearray(38)
    buf[0] = 0xFF
    buf[1:17] = crc_md5_16[:16]
    buf[17:20] = b"\x00\x00\x00"
    buf[20:36] = tailinfo_16[:16]
    struct.pack_into("<H", buf, 36, ts & 0xFFFF)
    return bytes(buf)


def parse_eap_frame(frame: bytes, local_mac: Optional[bytes] = None) -> Optional[dict]:
    """解析收到的以太网 802.1X 帧；若为本机发出或非发往本机的帧则返回 None。"""
    if len(frame) < 18 or frame[12:14] != ETH_P_PAE:
        return None
    dst_mac = frame[0:6]
    src_mac = frame[6:12]
    if local_mac is not None:
        if src_mac == local_mac:
            return None
        if dst_mac not in (local_mac, MULTICAST_MAC, BROADCAST_MAC):
            return None

    eapol_type = frame[15]
    if len(frame) < 22:
        return None
    code = frame[18]
    eap_id = frame[19]
    (eap_len,) = struct.unpack_from("!H", frame, 20)
    eap_type = frame[22] if len(frame) > 22 else 0
    payload_end = min(len(frame), 18 + eap_len) if eap_len >= 5 else len(frame)
    data = frame[23:payload_end] if payload_end > 23 else b""
    return {
        "dst_mac": dst_mac,
        "src_mac": src_mac,
        "eapol_type": eapol_type,
        "code": code,
        "eap_id": eap_id,
        "eap_len": eap_len,
        "eap_type": eap_type,
        "data": data,
        "raw": frame,
    }


def parse_udp_packet(data: bytes) -> Optional[dict]:
    """解析 Dr.COM UDP 61440 返回报文（0x07 控制包或 0x4d38 服务器公告）。"""
    if not data:
        return None
    if len(data) >= 4 and data[0] == 0x4D and data[1] == 0x38:
        msg = data[4:].split(b"\x00", 1)[0].decode("gb18030", errors="replace").strip()
        return {"kind": "server_info", "message": msg, "raw": data}

    if len(data) >= 6 and data[0] == 0x07:
        drcom_type = data[4]
        hb_subtype = data[5]
        challenge = data[8:12] if len(data) >= 12 else b""
        tail = data[16:32] if len(data) >= 32 else b""
        flux = data[16:20] if len(data) >= 20 else b"\x00\x00\x00\x00"
        return {
            "kind": "drcom",
            "drcom_type": drcom_type,
            "hb_subtype": hb_subtype,
            "challenge": challenge,
            "tail": tail,
            "flux": flux,
            "raw": data,
        }
    return None


def translate_eap_notification(raw_bytes: bytes) -> tuple[bool, str, bool]:
    """翻译交换机 EAP Notification 文本，返回 (is_fatal, zh_message, is_time_not_allowed)。"""
    text = raw_bytes.split(b"\x00", 1)[0].decode("gb18030", errors="replace").strip()
    if not text:
        return False, "收到空通知", False

    if text.startswith("userid error"):
        code_str = text[len("userid error") :].strip()
        mapping = {
            "1": "账号不存在 (userid error 1)",
            "2": "账号或密码错误 (userid error 2)",
            "3": "账号或密码错误 (userid error 3)",
            "4": "账号可能已欠费/停机 (userid error 4)",
        }
        return True, mapping.get(code_str, f"账号错误: {text}"), False

    if text.startswith("Authentication Fail"):
        err_part = text.split("ErrCode=")[-1].strip() if "ErrCode=" in text else ""
        if err_part == "16":
            return False, "当前时段不允许上网（可能处于夜间断网时段，ErrCode=16）", True
        mapping = {
            "0": "用户名或密码无效 (ErrCode=0)",
            "5": "账号已被暂停使用 (ErrCode=5)",
            "9": "账号余额不足或已停机 (ErrCode=9)",
            "11": "不允许进行 RADIUS 认证 (ErrCode=11)",
            "30": "账号可用时长已用尽 (ErrCode=30)",
            "63": "账号可用时长已用尽 (ErrCode=63)",
        }
        return True, mapping.get(err_part, f"认证失败: {text}"), False

    if "AdminReset" in text:
        return False, f"管理员重置连接: {text}", False
    if "Mac, IP, NASip, PORT" in text:
        return True, "当前 IP/MAC 地址不被允许登录（请检查是否绑定错网卡）", False
    if "flowover" in text:
        return True, "账户流量已达上限 (flowover)", False
    if "In use" in text:
        return False, "该账号当前正在其他设备在线使用 (In use)", False

    return False, text, False


def parse_hex_bytes(hex_str: str) -> bytes:
    """将十六进制字符串（可含空格）转为 bytes。"""
    cleaned = "".join(hex_str.split())
    if not cleaned:
        return bytes.fromhex(DEFAULT_VERSION_HEX)
    return bytes.fromhex(cleaned)
