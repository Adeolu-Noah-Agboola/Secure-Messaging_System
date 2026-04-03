from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import socket
import struct
import os

# Generate client keypair and write to disk
def gen_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    with open("client_priv_key.pem", "wb") as key_file:
        key_file.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(b"password"),
            )
        )

    with open("client_pub_key.pem", "wb") as key_file:
        key_file.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    return private_key, public_key

# Load server PUBLIC key and client PRIVATE key
def read_key():
    with open("serv_pub_key.pem", "rb") as f:
        server_public = serialization.load_pem_public_key(f.read())

    with open("client_priv_key.pem", "rb") as f:
        client_private = serialization.load_pem_private_key(f.read(), password=b"password")

    return server_public, client_private

# RSA-OAEP encrypt (for the session key)
def rsa_encrypt_key(public_key, raw_key: bytes) -> bytes:
    return public_key.encrypt(
        raw_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

# Signing the Message
def sign_msg(private_key, message: bytes) -> bytes:
    return private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

SERVER_HOST = "localhost"
SERVER_PORT = 12345

if __name__ == "__main__":
    # Ensure client keys exist, and server pub key is present
    try:
        serv_pub, client_priv = read_key()
    except Exception:
        gen_keys()
        serv_pub, client_priv = read_key()

    # The plaintext to protect
    message = b"Hello from the client!"

    # Part 2: AES

    # 1) Generate an AES-256 session key and nonce
    aes_key = os.urandom(32)      # 256-bit key
    nonce   = os.urandom(12)      # 96-bit nonce recommended for GCM

    # 2) Sign the plaintext (sender auth + integrity)
    signature = sign_msg(client_priv, message)

    # 3) Build inner plaintext = [4B sig_len][signature][message] and AES-GCM encrypt it
    inner_plain = struct.pack("!I", len(signature)) + signature + message
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, inner_plain, None)  # associated_data=None

    # 4) Encrypt the AES key with the server's RSA public key (key transport)
    enc_key = rsa_encrypt_key(serv_pub, aes_key)

    # 5) Frame & send: [ek_len][nonce_len][ct_len][enc_key][nonce][ciphertext]
    header = struct.pack("!III", len(enc_key), len(nonce), len(ciphertext))
    payload = header + enc_key + nonce + ciphertext

    with socket.create_connection((SERVER_HOST, SERVER_PORT)) as s:
        s.sendall(payload)
        reply = s.recv(4096)

    print(f"Sent: enc_key={len(enc_key)}B, nonce={len(nonce)}B, ct={len(ciphertext)}B")
    print(f"Server replied: {reply!r}")
