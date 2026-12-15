"""使用 Pillow 生成多状态托盘图标与应用程序 ICO 文件（兼容 PyInstaller 打包）。"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from PIL import Image, ImageDraw

from . import CONFIG_DIR_NAME

STATE_COLORS = {
    "online": ("#10B981", "#059669"),     # 翠绿
    "connecting": ("#F59E0B", "#D97706"),  # 琥珀
    "idle": ("#64748B", "#475569"),       # 灰蓝
    "error": ("#EF4444", "#DC2626"),      # 红色
}


def get_assets_dir() -> Path:
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            bundled = Path(meipass) / "assets"
            if bundled.is_dir():
                return bundled
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
        return base / CONFIG_DIR_NAME / "assets"
    return Path(__file__).resolve().parent.parent / "assets"


def _draw_badge_image(size: int, fill_hex: str, border_hex: str) -> Image.Image:
    scale = 4
    w = size * scale
    img = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    pad = int(w * 0.08)
    draw.rounded_rectangle(
        [pad, pad, w - pad, w - pad],
        radius=int(w * 0.24),
        fill=fill_hex,
        outline=border_hex,
        width=max(2, scale),
    )

    cx, cy = w // 2, w // 2
    r_outer = int(w * 0.25)
    stroke = max(3, int(w * 0.075))
    draw.arc(
        [cx - r_outer, cy - r_outer, cx + r_outer, cy + r_outer],
        start=210,
        end=330,
        fill="#FFFFFF",
        width=stroke,
    )
    r_mid = int(w * 0.14)
    draw.arc(
        [cx - r_mid, cy - r_mid, cx + r_mid, cy + r_mid],
        start=210,
        end=330,
        fill="#FFFFFF",
        width=stroke,
    )
    r_dot = max(3, int(w * 0.065))
    dy = int(w * 0.14)
    draw.ellipse([cx - r_dot, cy + dy - r_dot, cx + r_dot, cy + dy + r_dot], fill="#FFFFFF")

    return img.resize((size, size), Image.Resampling.LANCZOS)


def ensure_icons() -> dict[str, Path]:
    """确保运行环境可读取主图标与 4 种状态托盘图标并返回路径映射。"""
    assets = get_assets_dir()
    is_frozen_ro = getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS") and assets == Path(sys._MEIPASS) / "assets"

    app_ico = assets / "drcom_lite.ico"
    if is_frozen_ro and app_ico.exists():
        paths: dict[str, Path] = {"app": app_ico}
        for key in STATE_COLORS:
            p = assets / f"tray_{key}.ico"
            if p.exists():
                paths[key] = p
        if len(paths) == len(STATE_COLORS) + 1:
            return paths
        # 若打包资源缺损，回退到可写的用户目录生成
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
        assets = base / CONFIG_DIR_NAME / "assets"

    assets.mkdir(parents=True, exist_ok=True)
    paths = {}
    app_ico = assets / "drcom_lite.ico"
    if not app_ico.exists():
        img = _draw_badge_image(256, "#2563EB", "#1D4ED8")
        img.save(app_ico, format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128)])
    paths["app"] = app_ico

    for key, (fill_hex, border_hex) in STATE_COLORS.items():
        ico_path = assets / f"tray_{key}.ico"
        if not ico_path.exists():
            img = _draw_badge_image(64, fill_hex, border_hex)
            img.save(ico_path, format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48)])
        paths[key] = ico_path

    return paths
