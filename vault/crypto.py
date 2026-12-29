# -*- coding: utf-8 -*-
"""vault.crypto —— 主密码派生与逐条加密。

设计（对齐 Bitwarden 的最小可用版）:
    * 主密码**从不落盘**，只落 salt + 校验值；
    * scrypt(password, salt, N=32768, r=8, p=1) → 32 字节主密钥；
    * 校验值 = HMAC-SHA256(主密钥, 固定串)，用于判断主密码对不对（不用试解密）；
    * 每条凭据 = AES-256-GCM(主密钥, 随机 12 字节 nonce)，AAD 绑定条目 id，
      防止把 A 条目的密文挪到 B 条目上；
    * 密文布局 = nonce(12) || ciphertext+tag。

为什么用 scrypt 不用 PBKDF2:
    同样耗时下更抗 GPU/ASIC 暴力破解，且是 Python 标准库自带（hashlib.scrypt），
    不引入额外依赖。AES-GCM 用 `cryptography`，该库本来就是本项目的证书依赖。

@author 国华
"""
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KDF_NAME = "scrypt"
SCRYPT_N = 1 << 15      # 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024
KEY_LEN = 32            # AES-256
SALT_LEN = 32
NONCE_LEN = 12
VERIFY_PEER = b"deepworks-vault-verify-v1"


def new_salt():
    return os.urandom(SALT_LEN)


def derive_key(password, salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P):
    """主密码 → 32 字节主密钥。password 允许 str 或 bytes。"""
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p,
                          dklen=KEY_LEN, maxmem=SCRYPT_MAXMEM)


def make_verifier(key):
    """主密码校验值（不泄露密钥本身）。"""
    return hmac.new(key, VERIFY_PEER, hashlib.sha256).hexdigest()


def check_verifier(key, verifier):
    """常量时间比较，避免时序侧信道。"""
    return hmac.compare_digest(make_verifier(key), verifier)


def seal(key, plaintext, aad=b""):
    """加密 → nonce || ciphertext+tag。"""
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def open_sealed(key, blob, aad=b""):
    """解密；密文被篡改或主密码不对都会抛异常。"""
    if len(blob) <= NONCE_LEN:
        raise ValueError("密文长度异常")
    nonce, ciphertext = blob[:NONCE_LEN], blob[NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
