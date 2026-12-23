"""Talk to the AirPort: is it alive, what is it called, reboot it."""

from __future__ import annotations

import ctypes
import ctypes.util
import struct
import sys
import time

from ._acp import acp
from ._acp.modern import parse_property_record, read_property
from ._acp.session import open_encrypted_transport


class OpenSSLAES:
    """AES-128-ECB on one block with libcrypto, where CommonCrypto (macOS) is missing."""

    def __init__(self):
        lib = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so.3")
        ptr, num, buf = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
        lib.EVP_CIPHER_CTX_new.restype = ptr
        lib.EVP_aes_128_ecb.restype = ptr
        lib.EVP_EncryptInit_ex.argtypes = [ptr, ptr, ptr, buf, buf]
        lib.EVP_CIPHER_CTX_set_padding.argtypes = [ptr, num]
        lib.EVP_EncryptUpdate.argtypes = [ptr, buf, ctypes.POINTER(num), buf, num]
        lib.EVP_CIPHER_CTX_free.argtypes = [ptr]
        self.lib = lib

    def encrypt_block(self, key: bytes, block: bytes) -> bytes:
        if len(key) != 16 or len(block) != 16:
            raise ValueError("AES key and block must both be 16 bytes")
        lib, out, size = self.lib, ctypes.create_string_buffer(32), ctypes.c_int(0)
        ctx = lib.EVP_CIPHER_CTX_new()
        try:
            ok = lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_128_ecb(), None, key, None)
            lib.EVP_CIPHER_CTX_set_padding(ctx, 0)
            ok = ok and lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(size), block, 16)
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)
        if not ok or size.value != 16:
            raise RuntimeError("AES encryption failed")
        return out.raw[:16]


if sys.platform != "darwin":
    acp.CommonCryptoAES = OpenSSLAES


def connect(host: str, password: str, attempts: int = 5):
    """Open an encrypted session. The SRP handshake fails at random now and then, so retry."""
    for attempt in range(attempts):
        try:
            return open_encrypted_transport(host, password)
        except (OSError, EOFError, RuntimeError, ValueError) as exc:
            error = exc
            if attempt < attempts - 1:
                time.sleep(2 + attempt)
    raise RuntimeError(f"cannot log in to the AirPort: {error}")


def name(host: str, password: str) -> str:
    sock, transport = connect(host, password)
    with sock:
        return read_property(transport, "syNm").decode(errors="replace")


def reboot(host: str, password: str) -> None:
    sock, transport = connect(host, password)
    with sock:
        send_reboot(transport)


def send_reboot(transport) -> None:
    """Write the acRB property as a stream, the way AirPort Utility does."""
    transport.send_stream_header(flags=0, command=0x15)
    header, _ = transport.recv()
    if header.status:
        raise RuntimeError(f"reboot refused, ACP status {header.status}")
    record = acp.ACP_PROPERTY_HEADER
    transport.send_encrypted_stream(record.pack(b"acRB", 0, 0))
    transport.send_encrypted_stream(record.pack(bytes(4), 0, 4) + bytes(4))
    while True:
        prop, flags, size = parse_property_record(transport.recv_decrypted(record.size))
        value = transport.recv_decrypted(size)
        status = struct.unpack(">i", value)[0] if size == 4 else 0
        if flags & 1 or status:
            raise RuntimeError(f"reboot refused, ACP status {status}")
        if prop is None:
            return
