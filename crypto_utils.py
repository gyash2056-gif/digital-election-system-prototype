"""Cryptographic helpers for the Digital Election System.

Hybrid ballot protection (as described in the project report):
  * AES-256-GCM encrypts the ballot payload (confidentiality + integrity).
  * RSA-3072 / OAEP(SHA-256) wraps the one-time AES key for the election authority.
  * SHA-256 is used for the hash-chained audit log (see audit.py).
"""
import json
import os
import secrets
import hmac
import hashlib

from werkzeug.security import generate_password_hash
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BALLOT_VERSION = 1
PUBLIC_KEY_FILE = "rsa_public.pem"
PRIVATE_KEY_FILE = "rsa_private.enc.pem"


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _aad(election_id: int) -> bytes:
    # Binds a ballot to one election so it cannot be replayed into another.
    return f"election:{int(election_id)}|v{BALLOT_VERSION}".encode()


# ----------------------------------------------------------------- key management
def _write_private(path, data: bytes):
    with open(path, "wb") as f:
        f.write(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def generate_key_material(keydir: str, passphrase: str):
    """Create RSA key pair (private key encrypted with passphrase) and symmetric secrets."""
    os.makedirs(keydir, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    _write_private(
        os.path.join(keydir, PRIVATE_KEY_FILE),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase.encode()),
        ),
    )
    with open(os.path.join(keydir, PUBLIC_KEY_FILE), "wb") as f:
        f.write(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    for name in ("seal.key", "voterref.key", "flask_secret.key"):
        _write_private(os.path.join(keydir, name), secrets.token_hex(32).encode())


def keys_exist(keydir: str) -> bool:
    return all(os.path.exists(os.path.join(keydir, n)) for n in
               (PUBLIC_KEY_FILE, PRIVATE_KEY_FILE, "seal.key", "voterref.key", "flask_secret.key"))


def read_secret(keydir: str, name: str) -> bytes:
    with open(os.path.join(keydir, name), "rb") as f:
        return f.read().strip()


def load_public_key(keydir: str):
    with open(os.path.join(keydir, PUBLIC_KEY_FILE), "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_private_key(keydir: str, passphrase: str):
    """Raises ValueError/TypeError when the passphrase is wrong."""
    with open(os.path.join(keydir, PRIVATE_KEY_FILE), "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=passphrase.encode())


# ------------------------------------------------------------------- ballot crypto
def encrypt_ballot(public_key, election_id: int, candidate_id: int) -> dict:
    payload = json.dumps(
        {"v": BALLOT_VERSION, "election_id": int(election_id), "candidate_id": int(candidate_id),
         "salt": secrets.token_hex(8)},
        separators=(",", ":"),
    ).encode()
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)                       # unique 96-bit nonce per ballot
    sealed = AESGCM(aes_key).encrypt(nonce, payload, _aad(election_id))
    ciphertext, tag = sealed[:-16], sealed[-16:]
    wrapped = public_key.encrypt(aes_key, _oaep())
    return {"ciphertext": ciphertext, "wrapped_key": wrapped, "nonce": nonce, "tag": tag,
            "version": BALLOT_VERSION}


def decrypt_ballot(private_key, election_id: int, row) -> dict:
    """Returns the payload dict. Raises on any tampering (bad tag / wrong election)."""
    aes_key = private_key.decrypt(bytes(row["wrapped_key"]), _oaep())
    plain = AESGCM(aes_key).decrypt(
        bytes(row["nonce"]), bytes(row["ciphertext"]) + bytes(row["tag"]), _aad(election_id))
    return json.loads(plain)


# ------------------------------------------------------------------------ hashing
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode(), hashlib.sha256).hexdigest()


def hash_password(password: str) -> str:
    """scrypt (memory-hard) when available, otherwise PBKDF2-SHA256 with a high iteration count."""
    method = "scrypt" if hasattr(hashlib, "scrypt") else "pbkdf2:sha256:600000"
    return generate_password_hash(password, method=method)
