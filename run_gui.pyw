"""DrCom Lite GUI 单实例启动入口（支持 --minimized 参数）。"""

from __future__ import annotations

import ctypes
import sys
import tkinter as tk
from pathlib import Path

from drcom_lite import MUTEX_NAME, WINDOW_TITLE
from drcom_lite.gui import DrComLiteApp, enable_windows_dpi_awareness

ERROR_ALREADY_EXISTS = 183


def _acquire_single_instance_mutex():
    if sys.platform != "win32":
        return None, True
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
    if not handle:
        return None, True
    already = kernel32.GetLastError() == ERROR_ALREADY_EXISTS
    return handle, not already


def _activate_existing_window() -> None:
    if sys.platform != "win32":
        return
    user32 = ctypes.windll.user32
    hwnd = user32.FindWindowW(None, WINDOW_TITLE)
    if hwnd:
        SW_RESTORE = 9
        user32.ShowWindow(hwnd, SW_RESTORE)
        user32.SetForegroundWindow(hwnd)


def main() -> int:
    enable_windows_dpi_awareness()
    smoke_test = "--smoke-test" in sys.argv[1:]
    if smoke_test:
        root = tk.Tk()
        root.withdraw()
        app = DrComLiteApp(
            root,
            enable_tray=True,
            start_minimized=False,
            launcher_script=Path(__file__).resolve(),
        )
        try:
            root.update()
            assert app._icon_paths.get("app") and app._icon_paths["app"].exists()
        finally:
            app.cleanup()
            root.destroy()
        return 0

    mutex, is_first = _acquire_single_instance_mutex()
    if not is_first:
        _activate_existing_window()
        return 0

    start_minimized = "--minimized" in sys.argv[1:]
    root = tk.Tk()
    app = DrComLiteApp(
        root,
        enable_tray=True,
        start_minimized=start_minimized,
        launcher_script=Path(__file__).resolve(),
    )
    try:
        root.mainloop()
    finally:
        app.cleanup()
        if mutex:
            ctypes.windll.kernel32.CloseHandle(mutex)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
