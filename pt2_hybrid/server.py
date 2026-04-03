from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import socket
import struct

# Generate server keypair (public and private Keys)
def gen_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    with open("serv_priv_key.pem", "wb") as key_file:
        key_file.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(b"password"),
            )
        )

    with open("serv_pub_key.pem", "wb") as key_file:
        key_file.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    return private_key, public_key

# Read server private and client public keys
def read_key():
    with open("serv_priv_key.pem", "rb") as file:
        server_private = serialization.load_pem_private_key(
            file.read(),
            password=b"password",
        )

    with open("client_pub_key.pem", "rb") as file:
        client_public = serialization.load_pem_public_key(file.read())

    return server_private, client_public

# RSA-OAEP decrypt (for the session key)
def rsa_decrypt_key(private_key, ciphertext: bytes) -> bytes:
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

# recv exactly n bytes (helper)
def _recv_exact(sock, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Socket closed while receiving data")
        data += chunk
    return data

if __name__ == "__main__":
    try:
        serv_priv, client_pub = read_key()
    except Exception:
        gen_keys()
        serv_priv, client_pub = read_key()

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind(("localhost", 12345))
    server_socket.listen(1)
    print("Server listening on localhost:12345")

    while True:
        client_socket, addr = server_socket.accept()
        with client_socket:
            # Header: 3 x uint32 (encKey_len, nonce_len, ct_len)
            header = _recv_exact(client_socket, 12)
            ek_len, nonce_len, ct_len = struct.unpack("!III", header)

            enc_key    = _recv_exact(client_socket, ek_len)
            nonce      = _recv_exact(client_socket, nonce_len)
            ciphertext = _recv_exact(client_socket, ct_len)

            # Recover AES key with RSA
            aes_key = rsa_decrypt_key(serv_priv, enc_key)

            # Decrypt inner payload with AES-GCM
            aesgcm = AESGCM(aes_key)
            inner_plain = aesgcm.decrypt(nonce, ciphertext, None)

            # Parse inner payload = [4B sig_len][signature][message]
            if len(inner_plain) < 4:
                raise ValueError("Inner payload too short")
            (sig_len,) = struct.unpack("!I", inner_plain[:4])
            if len(inner_plain) < 4 + sig_len:
                raise ValueError("Signature length mismatch in inner payload")

            signature = inner_plain[4:4+sig_len]
            message   = inner_plain[4+sig_len:]

            # Verify signature (auth + integrity) over the plaintext message
            client_pub.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )

            print(f"\n--- New Message Received ---")
            try:
                print("Decrypted message:", message.decode())
            except UnicodeDecodeError:
                print("Decrypted message (bytes):", message)
            print("Signature verified.")
            print(f"From client: {addr}\n")

            client_socket.sendall(b"ACK")