"""DrCom Lite 命令行调试与体检工具。"""

from __future__ import annotations

import argparse
import getpass
import signal
import sys
import time

from drcom_lite.config import load_config
from drcom_lite.engine import AuthConfig, DrComEngine, run_sniff_diagnostic
from drcom_lite.npcap_io import is_npcap_available
from drcom_lite.protocol import DEFAULT_AUTH_PORT, DEFAULT_AUTH_SERVER
from drcom_lite.win_net import detect_environment_health, get_adapter_by_guid, list_adapters


def _cmd_adapters() -> int:
    adapters = list_adapters()
    if not adapters:
        print("未检测到 IPv4 网络适配器。")
        return 1
    for ad in adapters:
        kind = "物理有线" if ad.is_physical_ethernet else ("TUN/虚拟" if ad.is_tun_or_virtual else "无线/其他")
        status = "UP" if ad.oper_up else "DOWN"
        ips = ", ".join(ad.ipv4_list) or "-"
        gws = ", ".join(ad.gateway_list) or "-"
        print(
            f"[IF {ad.if_index:2d}] [{kind}] [{status:4s}] {ad.friendly_name} | {ad.description}\n"
            f"        GUID={ad.guid} | MAC={ad.mac_str or '-'} | IP={ips} | GW={gws}"
        )
    return 0


def _cmd_doctor(server_ip: str, guid: str) -> int:
    npcap_ok, npcap_msg = is_npcap_available()
    print(f"Npcap 状态: {'可用' if npcap_ok else '不可用'} ({npcap_msg})")

    health = detect_environment_health(auth_server_ip=server_ip, selected_guid=guid or None)
    sel = health["selected_adapter"]
    if sel:
        print(
            f"目标有线网卡: {sel.friendly_name} ({sel.description}) | IF={sel.if_index} | "
            f"状态={'已插线' if sel.oper_up else '未插线'} | IP={sel.usable_ipv4 or '无'} | MAC={sel.mac_str}"
        )
    official = health["official_processes"]
    if official:
        print("原版 Dr.COM 进程: 运行中 -> " + ", ".join(f"{n}(PID {p})" for p, n in official))
    else:
        print("原版 Dr.COM 进程: 未运行")

    tuns = health["active_tun_adapters"]
    if tuns:
        print("活跃 TUN/虚拟网卡: " + ", ".join(f"{a.friendly_name}({a.description}, IF={a.if_index})" for a in tuns))
    else:
        print("活跃 TUN/虚拟网卡: 无")

    best_ad = health["best_interface_adapter"]
    if best_ad:
        print(
            f"当前系统路由到 {server_ip} 的默认出口: {best_ad.friendly_name} (IF={best_ad.if_index}, "
            f"{'TUN!' if health['best_route_is_tun'] else '非TUN'})"
        )

    fl = health["flclash"]
    if fl["found"]:
        print(
            f"FlClash 配置: 已找到 | tun.enable={fl['tun_enabled']} | tun.stack={fl['tun_stack']} | "
            f"route-exclude-address 含 {server_ip}={fl['auth_server_excluded']}"
        )
    else:
        print("FlClash 配置: 未找到")

    occ = health["udp_61440_occupants"]
    if occ:
        print("UDP 61440 占用: " + ", ".join(f"{o['name'] or 'PID '+str(o['pid'])}@{o['ip']}" for o in occ))
    else:
        print("UDP 61440 占用: 未检测到（或受权限限制不可见）")
    return 0


def _cmd_login(args: argparse.Namespace) -> int:
    cfg = load_config()
    username = args.username or cfg.username
    password = args.password or cfg.password
    guid = args.guid or cfg.adapter_guid
    if not username:
        username = input("请输入学号/账号: ").strip()
    if not password:
        password = getpass.getpass("请输入密码: ")
    if not guid:
        print("错误: 未指定网卡 GUID，且未自动发现物理网卡。", file=sys.stderr)
        return 1

    engine = DrComEngine(
        on_log=lambda lvl, msg: print(f"[{lvl}] {msg}", flush=True),
    )
    auth_cfg = AuthConfig(
        username=username,
        password=password,
        adapter_guid=guid,
        auth_server=args.server,
        auth_port=args.port,
        debug_hex=args.debug,
    )

    stopping = False

    def _sig(_s, _f):
        nonlocal stopping
        if not stopping:
            stopping = True
            print("\n正在注销下线...", flush=True)
            engine.disconnect(send_logoff=True)

    signal.signal(signal.SIGINT, _sig)
    engine.start(auth_cfg)
    while engine.is_running and not stopping:
        time.sleep(0.5)
    return 0


def _cmd_logoff(args: argparse.Namespace) -> int:
    cfg = load_config()
    guid = args.guid or cfg.adapter_guid
    if not guid:
        print("错误: 未指定网卡 GUID。", file=sys.stderr)
        return 1
    engine = DrComEngine()
    ok, msg = engine.send_standalone_logoff(guid)
    print(msg)
    return 0 if ok else 1


def _cmd_sniff(args: argparse.Namespace) -> int:
    cfg = load_config()
    guid = args.guid or cfg.adapter_guid
    ad = get_adapter_by_guid(guid) if guid else None
    if ad is None:
        print("错误: 未找到指定网卡。", file=sys.stderr)
        return 1
    out = run_sniff_diagnostic(guid, duration_sec=args.seconds, log_cb=lambda m: print(m, flush=True))
    print(f"抓包完成，文件已保存: {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="drcom-lite", description="DrCom Lite SCUT 802.1X CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("adapters", help="列出所有 Windows 网络适配器")

    p_doc = sub.add_parser("doctor", help="检查 Npcap、原版 Dr.COM 与 FlClash TUN 共存状态")
    p_doc.add_argument("--server", default=DEFAULT_AUTH_SERVER)
    p_doc.add_argument("--guid", default="")

    p_login = sub.add_parser("login", help="前台命令行认证并保活")
    p_login.add_argument("-u", "--username", default="")
    p_login.add_argument("-p", "--password", default="")
    p_login.add_argument("-g", "--guid", default="")
    p_login.add_argument("--server", default=DEFAULT_AUTH_SERVER)
    p_login.add_argument("--port", type=int, default=DEFAULT_AUTH_PORT)
    p_login.add_argument("--debug", action="store_true")

    p_off = sub.add_parser("logoff", help="发送 802.1X 注销帧")
    p_off.add_argument("-g", "--guid", default="")

    p_sniff = sub.add_parser("sniff", help="抓包诊断 802.1X 与 UDP 61440 报文")
    p_sniff.add_argument("-g", "--guid", default="")
    p_sniff.add_argument("-s", "--seconds", type=int, default=20)

    args = parser.parse_args(argv)
    if args.cmd == "adapters":
        return _cmd_adapters()
    if args.cmd == "doctor":
        return _cmd_doctor(args.server, args.guid)
    if args.cmd == "login":
        return _cmd_login(args)
    if args.cmd == "logoff":
        return _cmd_logoff(args)
    if args.cmd == "sniff":
        return _cmd_sniff(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
