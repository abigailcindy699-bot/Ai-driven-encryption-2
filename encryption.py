"""
Dynamic AES Encryption Module
Handles AES encryption/decryption with dynamically selected key lengths:
  AES-128 (16-byte key), AES-192 (24-byte key), AES-256 (32-byte key)
Uses CBC mode with a random IV for each encryption operation.
"""

import os
import base64
import hashlib
import json
import datetime
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


def derive_key(passphrase: str, key_length_bytes: int) -> bytes:
    """
    Derive a fixed-length key from a passphrase using SHA-256.
    key_length_bytes: 16 (AES-128), 24 (AES-192), 32 (AES-256)
    """
    raw = hashlib.sha256(passphrase.encode()).digest()  # 32 bytes
    return raw[:key_length_bytes]


def encrypt_data(
    plaintext: str,
    passphrase: str,
    key_length_bytes: int,
    encryption_label: str
) -> dict:
    """
    Encrypt plaintext using AES-CBC with the specified key length.
    Returns a dict with all encryption metadata.
    """
    key = derive_key(passphrase, key_length_bytes)
    iv = get_random_bytes(16)  # AES block size is always 16 bytes
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded = pad(plaintext.encode('utf-8'), AES.block_size)
    ciphertext = cipher.encrypt(padded)

    # Encode as base64 for display/storage
    iv_b64 = base64.b64encode(iv).decode()
    ct_b64 = base64.b64encode(ciphertext).decode()

    return {
        "status": "success",
        "encryption_type": encryption_label,
        "key_length_bits": key_length_bytes * 8,
        "mode": "AES-CBC",
        "iv": iv_b64,
        "ciphertext": ct_b64,
        "original_length": len(plaintext),
        "encrypted_length": len(ciphertext),
        "timestamp": datetime.datetime.now().isoformat()
    }


def decrypt_data(
    ciphertext_b64: str,
    iv_b64: str,
    passphrase: str,
    key_length_bytes: int
) -> dict:
    """
    Decrypt AES-CBC encrypted data.
    Returns dict with decrypted plaintext or error.
    """
    try:
        key = derive_key(passphrase, key_length_bytes)
        iv = base64.b64decode(iv_b64)
        ciphertext = base64.b64decode(ciphertext_b64)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        padded = cipher.decrypt(ciphertext)
        plaintext = unpad(padded, AES.block_size).decode('utf-8')
        return {
            "status": "success",
            "plaintext": plaintext,
            "timestamp": datetime.datetime.now().isoformat()
        }
    except Exception as e:
        return {
            "status": "error",
            "message": str(e),
            "timestamp": datetime.datetime.now().isoformat()
        }


def compute_security_score(encryption_label: str, threat_level: str, sensitivity_score: float) -> dict:
    """
    Compute a qualitative security score for compliance reporting.
    """
    base_scores = {"AES-128": 60, "AES-192": 80, "AES-256": 100}
    threat_penalty = {"Normal": 0, "Elevated": -5, "Critical": -10}

    base = base_scores.get(encryption_label, 60)
    penalty = threat_penalty.get(threat_level, 0)
    sensitivity_bonus = sensitivity_score * 0.5  # up to +5

    final = min(100, base + penalty + sensitivity_bonus)

    # Compliance check
    gdpr_compliant = final >= 70
    hipaa_compliant = final >= 75

    return {
        "security_score": round(final, 1),
        "gdpr_compliant": gdpr_compliant,
        "hipaa_compliant": hipaa_compliant,
        "compliance_level": "High" if final >= 85 else "Medium" if final >= 70 else "Low"
    }
