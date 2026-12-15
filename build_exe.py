"""使用 PyInstaller 打包单文件无控制台版 DrComLite.exe 并生成分发压缩包。"""

from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path

from drcom_lite.icons import ensure_icons


def main() -> int:
    root = Path(__file__).resolve().parent
    icons = ensure_icons()
    icon_path = icons["app"]

    dist_dir = root / "dist"
    exe_path = dist_dir / "DrComLite.exe"
    zip_path = dist_dir / "DrComLite-win64.zip"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        "DrComLite",
        "--icon",
        str(icon_path),
        "--add-data",
        f"{root / 'assets'};assets",
        str(root / "run_gui.pyw"),
    ]
    print("Running:", " ".join(cmd))
    res = subprocess.run(cmd, cwd=root)
    if res.returncode != 0:
        return res.returncode

    if not exe_path.exists():
        print(f"Error: expected output missing: {exe_path}", file=sys.stderr)
        return 1

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(exe_path, arcname="DrComLite.exe")
        for extra in ("README.md", "LICENSE"):
            p = root / extra
            if p.exists():
                zf.write(p, arcname=extra)

    print(f"Built EXE: {exe_path} ({exe_path.stat().st_size:,} bytes)")
    print(f"Built ZIP: {zip_path} ({zip_path.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
