# mail-mcp 独立项目修改（Apache-2.0）：明确同一 Windows 用户下的 DPAPI 安全边界。
"""Windows DPAPI 封装 —— 密文只有同一 Windows 用户能解开。

用 CryptProtectData / CryptUnprotectData 绑定当前用户和用途标记。
用途标记不是密钥，无法隔离以同一 Windows 用户运行的其他程序。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt

CRYPTPROTECT_UI_FORBIDDEN = 0x01


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wt.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _blob(data: bytes) -> _DataBlob:
    buf = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))


def _blob_bytes(b: _DataBlob) -> bytes:
    return ctypes.string_at(b.pbData, b.cbData)


def encrypt(plaintext: bytes, entropy: bytes) -> bytes:
    """CryptProtectData。失败抛 OSError。"""
    out = _DataBlob()
    ok = ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(_blob(plaintext)),
        None,                      # 描述
        ctypes.byref(_blob(entropy)),
        None,                      # reserved
        None,                      # prompt struct
        CRYPTPROTECT_UI_FORBIDDEN,  # 绝不弹系统对话框
        ctypes.byref(out),
    )
    if not ok:
        raise OSError(f"CryptProtectData 失败 (winerror={ctypes.GetLastError()})")
    try:
        return _blob_bytes(out)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def decrypt(ciphertext: bytes, entropy: bytes) -> bytes:
    """CryptUnprotectData。不同用户 / 被篡改 / 换机都会失败。"""
    out = _DataBlob()
    ok = ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(_blob(ciphertext)),
        None,
        ctypes.byref(_blob(entropy)),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out),
    )
    if not ok:
        raise OSError(
            "CryptUnprotectData 失败(密文不属于当前 Windows 用户,或已被篡改)"
        )
    try:
        return _blob_bytes(out)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)
