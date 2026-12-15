"""DrCom Lite 自动化单元测试与全链路集成测试。"""

from __future__ import annotations

import hashlib
import queue
import socket
import struct
import tempfile
import threading
import time
import tkinter as tk
import unittest
from pathlib import Path

from drcom_lite.config import AppConfig, load_config, save_config
from drcom_lite.engine import AuthConfig, AuthState, DrComEngine
from drcom_lite.gui import DrComLiteApp
from drcom_lite.icons import ensure_icons
from drcom_lite.npcap_io import NpcapClosedError, is_npcap_available
from drcom_lite.protocol import (
    BROADCAST_MAC,
    DEFAULT_HASH_LOCAL,
    DEFAULT_VERSION_HEX,
    EAP_FAILURE,
    EAP_REQUEST,
    EAP_RESPONSE,
    EAP_SUCCESS,
    EAP_TYPE_IDENTITY,
    EAP_TYPE_MD5,
    ETH_P_PAE,
    MISC_HB_01,
    MISC_HB_02,
    MISC_HB_03,
    MISC_HB_04,
    MISC_HEART_BEAT,
    MISC_INFO,
    MISC_RESPONSE_FOR_ALIVE,
    MISC_RESPONSE_INFO,
    MISC_START_ALIVE,
    MULTICAST_MAC,
    build_alive_heartbeat,
    build_eap_response_identity,
    build_eap_response_md5,
    build_eapol_logoff,
    build_eapol_start,
    build_misc_hb_01,
    build_misc_hb_03,
    build_misc_info,
    build_misc_start_alive,
    drcom_crc32,
    eap_md5_digest,
    encrypt_drcom_info,
    parse_eap_frame,
    translate_eap_notification,
)
from drcom_lite.win_net import (
    AdapterInfo,
    detect_environment_health,
    dpapi_decrypt,
    dpapi_encrypt,
    list_adapters,
)


class ProtocolVectorTests(unittest.TestCase):
    def test_drcom_crc32(self) -> None:
        # 8 字节数据: 0x04030201 ^ 0x08070605 = 0x0c040404
        sample = bytes([1, 2, 3, 4, 5, 6, 7, 8])
        expected = ((0x04030201 ^ 0x08070605) * 19680126) & 0xFFFFFFFF
        self.assertEqual(drcom_crc32(sample), expected)

    def test_encrypt_drcom_info_all_16_bytes(self) -> None:
        src = bytes(range(1, 17))
        out = encrypt_drcom_info(src)
        self.assertEqual(len(out), 16)
        self.assertEqual(out[0], src[0])  # i=0 shift=0
        self.assertEqual(out[8], src[8])  # i=8 shift=0
        for i in range(16):
            s = i & 7
            exp = src[i] if s == 0 else (((src[i] << s) | (src[i] >> (8 - s))) & 0xFF)
            self.assertEqual(out[i], exp)

    def test_eap_frames_layout(self) -> None:
        local_mac = bytes.fromhex("021122334455")
        srv_mac = bytes.fromhex("001122334455")

        start = build_eapol_start(MULTICAST_MAC, local_mac)
        self.assertEqual(len(start), 96)
        self.assertEqual(start[0:6], MULTICAST_MAC)
        self.assertEqual(start[6:12], local_mac)
        self.assertEqual(start[12:18], b"\x88\x8e\x01\x01\x00\x00")

        logoff = build_eapol_logoff(MULTICAST_MAC, local_mac)
        self.assertEqual(len(logoff), 96)
        self.assertEqual(logoff[12:18], b"\x88\x8e\x01\x02\x00\x00")
        self.assertEqual(logoff[18:], b"\xa5" * (96 - 18))

        ident = build_eap_response_identity(7, srv_mac, local_mac, "202500000001", "10.0.0.100")
        self.assertEqual(len(ident), 96)
        self.assertEqual(ident[16:18], struct.pack("!H", 12 + 14))
        self.assertEqual(ident[18:23], bytes([EAP_RESPONSE, 7]) + struct.pack("!H", 12 + 14) + bytes([EAP_TYPE_IDENTITY]))
        self.assertEqual(ident[23:35], b"202500000001")
        self.assertEqual(ident[35:44], b"\x00\x44\x61\x00\x00" + socket.inet_aton("10.0.0.100"))

        chal = bytes(range(16))
        md5_pkt, digest = build_eap_response_md5(8, chal, srv_mac, local_mac, "202500000001", "secret!", "10.0.0.100")
        self.assertEqual(len(md5_pkt), 96)
        self.assertEqual(digest, hashlib.md5(bytes([8]) + b"secret!" + chal).digest())
        self.assertEqual(md5_pkt[16:18], struct.pack("!H", 12 + 31))
        self.assertEqual(md5_pkt[22:24], bytes([EAP_TYPE_MD5, 0x10]))
        self.assertEqual(md5_pkt[24:40], digest)
        self.assertEqual(md5_pkt[40:52], b"202500000001")
        self.assertEqual(md5_pkt[52:61], b"\x00\x44\x61\x2a\x00" + socket.inet_aton("10.0.0.100"))

    def test_udp_packets_layout(self) -> None:
        self.assertEqual(build_misc_start_alive(), b"\x07\x00\x08\x00\x01\x00\x00\x00")

        local_mac = bytes.fromhex("021122334455")
        pkt, crc4 = build_misc_info(
            username="202500000001",
            hostname="MY-PC",
            local_mac=local_mac,
            local_ip="10.0.0.100",
            dns_ip="10.5.5.5",
            challenge_4=b"\x11\x22\x33\x44",
            version_bytes=bytes.fromhex(DEFAULT_VERSION_HEX),
            dll_hash=DEFAULT_HASH_LOCAL,
        )
        self.assertEqual(len(pkt), 244)
        self.assertEqual(pkt[0:5], b"\x07\x01\xf4\x00\x03")
        self.assertEqual(pkt[5], 12)
        self.assertEqual(pkt[6:12], local_mac)
        self.assertEqual(pkt[12:16], socket.inet_aton("10.0.0.100"))
        self.assertEqual(pkt[20:24], b"\x11\x22\x33\x44")
        self.assertEqual(pkt[24:28], crc4)
        self.assertEqual(pkt[28], 0x00)
        self.assertEqual(pkt[76:80], socket.inet_aton("10.5.5.5"))
        self.assertTrue(pkt[116:125] == bytes.fromhex(DEFAULT_VERSION_HEX))
        self.assertEqual(pkt[180 : 180 + 40], DEFAULT_HASH_LOCAL.encode("ascii"))

        hb1 = build_misc_hb_01(5, b"\xaa\xbb\xcc\xdd")
        self.assertEqual(len(hb1), 40)
        self.assertEqual(hb1[0:8], b"\x07\x05\x28\x00\x0b\x01\xdc\x02")
        self.assertEqual(hb1[16:20], b"\xaa\xbb\xcc\xdd")

        hb3 = build_misc_hb_03(6, b"\x01\x02\x03\x04", "10.0.0.100")
        self.assertEqual(len(hb3), 40)
        self.assertEqual(hb3[0:8], b"\x07\x06\x28\x00\x0b\x03\xdc\x02")
        self.assertEqual(hb3[28:32], socket.inet_aton("10.0.0.100"))

        alive = build_alive_heartbeat(crc4 + b"\x00" * 12, b"\x10" * 16, timestamp=0x1234)
        self.assertEqual(len(alive), 38)
        self.assertEqual(alive[0], 0xFF)
        self.assertEqual(alive[1:5], crc4)
        self.assertEqual(alive[36:38], struct.pack("<H", 0x1234))

    def test_notification_translation(self) -> None:
        fatal, msg, tna = translate_eap_notification(b"Authentication Fail ErrCode=16\x00")
        self.assertFalse(fatal)
        self.assertTrue(tna)
        self.assertIn("夜间", msg)

        fatal2, msg2, _ = translate_eap_notification(b"userid error2\x00")
        self.assertTrue(fatal2)
        self.assertIn("密码", msg2)


class _MockNpcapDevice:
    """模拟交换机 802.1X 交互的内存链路设备。"""

    def __init__(self, switch_mac: bytes, local_mac: bytes, expected_user: str, expected_pwd: str) -> None:
        self.switch_mac = switch_mac
        self.local_mac = local_mac
        self.expected_user = expected_user
        self.expected_pwd = expected_pwd
        self.rx_q: queue.Queue[bytes] = queue.Queue()
        self.closed = False
        self.sent_frames: list[bytes] = []
        self.challenge = b"\x01\x23\x45\x67\x89\xab\xcd\xef\x10\x20\x30\x40\x50\x60\x70\x80"
        self.logoff_count = 0
        self.rechallenge_sent = False

    def open(self, device_name: str, bpf_filter: str | None = None, read_timeout_ms: int = 250) -> None:
        self.closed = False

    def _build_eap_req(self, eap_id: int, eap_type: int, body: bytes) -> bytes:
        eaplen = 5 + len(body)
        pkt = bytearray()
        pkt.extend(self.local_mac)
        pkt.extend(self.switch_mac)
        pkt.extend(ETH_P_PAE)
        pkt.extend(b"\x01\x00")
        pkt.extend(struct.pack("!H", eaplen))
        pkt.append(EAP_REQUEST)
        pkt.append(eap_id)
        pkt.extend(struct.pack("!H", eaplen))
        pkt.append(eap_type)
        pkt.extend(body)
        return bytes(pkt)

    def _build_eap_code(self, code: int, eap_id: int) -> bytes:
        pkt = bytearray()
        pkt.extend(self.local_mac)
        pkt.extend(self.switch_mac)
        pkt.extend(ETH_P_PAE)
        pkt.extend(b"\x01\x00\x00\x04")
        pkt.append(code)
        pkt.append(eap_id)
        pkt.extend(b"\x00\x04")
        return bytes(pkt)

    def send_packet(self, frame: bytes) -> None:
        self.sent_frames.append(frame)
        if frame[12:14] != ETH_P_PAE:
            return
        eapol_type = frame[15]
        if eapol_type == 0x02:  # Logoff
            self.logoff_count += 1
            if self.logoff_count == 1:
                self.rx_q.put(self._build_eap_code(EAP_FAILURE, 1))
            return
        if eapol_type == 0x01:  # Start
            self.rx_q.put(self._build_eap_req(2, EAP_TYPE_IDENTITY, b""))
            return
        if eapol_type == 0x00 and len(frame) >= 23:
            code = frame[18]
            eap_id = frame[19]
            eap_type = frame[22]
            if code == EAP_RESPONSE and eap_type == EAP_TYPE_IDENTITY:
                self.rx_q.put(self._build_eap_req(3, EAP_TYPE_MD5, b"\x10" + self.challenge))
            elif code == EAP_RESPONSE and eap_type == EAP_TYPE_MD5:
                got_digest = frame[24:40]
                exp_digest = eap_md5_digest(eap_id, self.expected_pwd, self.challenge)
                if got_digest == exp_digest and self.expected_user.encode("ascii") in frame[40:]:
                    self.rx_q.put(self._build_eap_code(EAP_SUCCESS, eap_id))
                else:
                    self.rx_q.put(self._build_eap_code(EAP_FAILURE, eap_id))

    def push_rechallenge_identity(self) -> None:
        self.rechallenge_sent = True
        self.rx_q.put(self._build_eap_req(9, EAP_TYPE_IDENTITY, b""))

    def recv_packet(self) -> bytes | None:
        if self.closed:
            raise NpcapClosedError("closed")
        try:
            return self.rx_q.get(timeout=0.05)
        except queue.Empty:
            return None

    def breakloop(self) -> None:
        self.closed = True

    def close(self) -> None:
        self.closed = True


class FullPipelineIntegrationTests(unittest.TestCase):
    def test_full_8021x_and_udp_keepalive_and_rechallenge_and_logoff(self) -> None:
        local_mac = bytes.fromhex("021122334455")
        switch_mac = bytes.fromhex("aabbccddeeff")
        mock_pcap = _MockNpcapDevice(switch_mac, local_mac, "202500000001", "pass1234")

        fake_adapter = AdapterInfo(
            if_index=11,
            if_type=6,
            oper_up=True,
            friendly_name="以太网",
            description="Mock Ethernet Adapter",
            guid="{TEST-GUID}",
            npcap_device=r"\Device\NPF_{TEST-GUID}",
            mac_bytes=local_mac,
            mac_str="02:11:22:33:44:55",
            ipv4_list=["127.0.0.1"],
            gateway_list=["127.0.0.1"],
            dns_list=["10.5.5.5"],
            is_physical_ethernet=True,
            is_tun_or_virtual=False,
        )

        # 启动真实 127.0.0.1 UDP 模拟服务器
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_port = srv_sock.getsockname()[1]
        srv_sock.settimeout(0.1)
        srv_stop = threading.Event()
        udp_events: list[str] = []
        raw_tail = bytes(range(10, 26))
        expected_tail = encrypt_drcom_info(raw_tail)
        expected_crc4: list[bytes] = []
        server_errors: list[str] = []

        def _udp_server() -> None:
            while not srv_stop.is_set():
                try:
                    data, addr = srv_sock.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break

                try:
                    if data[0] == 0x07 and data[4] == MISC_START_ALIVE:
                        udp_events.append("START_ALIVE")
                        resp = bytearray(32)
                        resp[0:5] = b"\x07\x00\x20\x00" + bytes([MISC_RESPONSE_FOR_ALIVE])
                        resp[8:12] = b"\xde\xad\xbe\xef"
                        srv_sock.sendto(bytes(resp), addr)
                    elif data[0] == 0x07 and data[4] == MISC_INFO:
                        udp_events.append("MISC_INFO")
                        self.assertEqual(len(data), 244)
                        expected_crc4.append(data[24:28])
                        resp = bytearray(32)
                        resp[0:5] = b"\x07\x01\x20\x00" + bytes([MISC_RESPONSE_INFO])
                        resp[16:32] = raw_tail
                        srv_sock.sendto(bytes(resp), addr)
                    elif data[0] == 0x07 and data[4] == MISC_HEART_BEAT and data[5] == MISC_HB_01:
                        udp_events.append("HB_01")
                        resp = bytearray(32)
                        resp[0:6] = b"\x07\x02\x20\x00" + bytes([MISC_HEART_BEAT, MISC_HB_02])
                        resp[16:20] = b"\x01\x02\x03\x04"
                        srv_sock.sendto(bytes(resp), addr)
                    elif data[0] == 0x07 and data[4] == MISC_HEART_BEAT and data[5] == MISC_HB_03:
                        udp_events.append("HB_03")
                        resp = bytearray(32)
                        resp[0:6] = b"\x07\x03\x20\x00" + bytes([MISC_HEART_BEAT, MISC_HB_04])
                        srv_sock.sendto(bytes(resp), addr)
                    elif data[0] == 0xFF:
                        udp_events.append("ALIVE_FF")
                        self.assertEqual(len(data), 38)
                        if expected_crc4:
                            self.assertEqual(data[1:5], expected_crc4[0])
                        self.assertEqual(data[20:36], expected_tail)
                        resp = bytearray(32)
                        resp[0:6] = b"\x07\x04\x20\x00" + bytes([MISC_HEART_BEAT, MISC_HB_02])
                        srv_sock.sendto(bytes(resp), addr)
                except Exception as exc:
                    server_errors.append(repr(exc))

        srv_thread = threading.Thread(target=_udp_server, daemon=True)
        srv_thread.start()

        logs: list[str] = []
        engine = DrComEngine(
            on_log=lambda lvl, m: logs.append(f"[{lvl}] {m}"),
            pcap_factory=lambda: mock_pcap,
            adapter_lookup=lambda _g: fake_adapter,
            udp_bind_host="127.0.0.1",
        )
        cfg = AuthConfig(
            username="202500000001",
            password="pass1234",
            adapter_guid="{TEST-GUID}",
            auth_server="127.0.0.1",
            auth_port=srv_port,
            local_udp_port=0,
            heartbeat_interval=0.25,
            heartbeat_timeout=1.5,
            logoff_wait_sec=0.05,
            eap_start_timeout_sec=0.2,
            misc_alive_delay_sec=0.05,
            misc_info_delay_sec=0.05,
        )

        try:
            engine.start(cfg)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                st = engine.get_stats()
                if st.state == AuthState.ONLINE and st.hb_count >= 2:
                    break
                time.sleep(0.05)

            st = engine.get_stats()
            self.assertEqual(st.state, AuthState.ONLINE, msg="\n".join(logs))
            self.assertGreaterEqual(st.hb_count, 2)
            self.assertIn("START_ALIVE", udp_events)
            self.assertIn("MISC_INFO", udp_events)
            self.assertIn("HB_01", udp_events)
            self.assertIn("HB_03", udp_events)
            self.assertIn("ALIVE_FF", udp_events)

            # 在线期间触发交换机重质询
            before_frames = len(mock_pcap.sent_frames)
            mock_pcap.push_rechallenge_identity()
            time.sleep(0.3)
            self.assertGreater(len(mock_pcap.sent_frames), before_frames)

            # 优雅断开应发送 logoff
            before_logoff = mock_pcap.logoff_count
            engine.disconnect(send_logoff=True)
            self.assertFalse(engine.is_running)
            self.assertGreaterEqual(mock_pcap.logoff_count, before_logoff + 2)
            self.assertEqual(server_errors, [])
        finally:
            engine.disconnect(send_logoff=False)
            srv_stop.set()
            srv_sock.close()
            srv_thread.join(timeout=1.0)


class WindowsEnvironmentSmokeTests(unittest.TestCase):
    def test_dpapi_and_config_roundtrip(self) -> None:
        self.assertEqual(dpapi_encrypt(""), "")
        self.assertEqual(dpapi_decrypt(""), "")
        secret = "Abc!@#2026_中文密码"
        enc = dpapi_encrypt(secret)
        self.assertNotIn(secret, enc)
        self.assertEqual(dpapi_decrypt(enc), secret)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            cfg = AppConfig(username="202500000001", password=secret, remember_password=True, adapter_guid="{X}")
            save_config(cfg, p)
            raw_text = p.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw_text)
            loaded = load_config(p)
            self.assertEqual(loaded.password, secret)
            self.assertEqual(loaded.username, "202500000001")

    def test_windows_adapters_npcap_and_health(self) -> None:
        ok, msg = is_npcap_available()
        self.assertTrue(ok, msg=msg)

        ads = list_adapters()
        self.assertGreater(len(ads), 0)
        self.assertTrue(any(a.is_physical_ethernet for a in ads), msg="未识别出物理有线网卡")
        self.assertTrue(any(a.is_tun_or_virtual for a in ads), msg="未识别出 TUN/虚拟网卡")

        health = detect_environment_health()
        self.assertIn("official_processes", health)
        self.assertIn("flclash", health)

    def test_icons_and_gui_smoke(self) -> None:
        icons = ensure_icons()
        self.assertTrue(icons["app"].exists())
        root = tk.Tk()
        root.withdraw()
        app = DrComLiteApp(root, enable_tray=False)
        root.update_idletasks()
        app.cleanup()
        root.destroy()


if __name__ == "__main__":
    unittest.main()
