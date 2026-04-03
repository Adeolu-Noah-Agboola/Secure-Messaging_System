
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
import socket
import struct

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

# RSA-OAEP encrypt
def encrypt_msg(public_key, message: bytes) -> bytes:
    ciphertext = public_key.encrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return ciphertext

# RSA-PSS sign
def sign_msg(private_key, message: bytes) -> bytes:
    sig = private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return sig

SERVER_HOST = "localhost"
SERVER_PORT = 12345

if __name__ == "__main__":
    # Ensure client keys exist, and server pub key is present
    try:
        serv_pub, client_priv = read_key()
    except Exception:
        gen_keys()
        serv_pub, client_priv = read_key()

    message = b"Hello from the client!"

    # Sign (auth+integrity) and Encrypt (confidentiality)
    signature = sign_msg(client_priv, message)
    ciphertext = encrypt_msg(serv_pub, message)

    # Frame: [4B sig_len][4B ct_len][signature][ciphertext]
    header = struct.pack("!II", len(signature), len(ciphertext))
    payload = header + signature + ciphertext

    with socket.create_connection((SERVER_HOST, SERVER_PORT)) as s:
        s.sendall(payload)
        reply = s.recv(4096)

    print(f"Sent {len(signature)}-byte signature and {len(ciphertext)}-byte ciphertext")
    print(f"Server replied: {reply!r}")



