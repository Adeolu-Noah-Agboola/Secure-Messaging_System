
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
import socket
import struct

# Generate server keypair and write to disk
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


# RSA-OAEP decrypt
def decrypt_key(private_key, ciphertext: bytes) -> bytes:
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return plaintext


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
            # Read header: [4B sig_len][4B ct_len] (big-endian)
            header = _recv_exact(client_socket, 8)
            sig_len, ct_len = struct.unpack("!II", header)

            # Read signature and ciphertext
            signature = _recv_exact(client_socket, sig_len)
            ciphertext = _recv_exact(client_socket, ct_len)

            # Decrypt to recover plaintext
            message = decrypt_key(serv_priv, ciphertext)

            # Verify signature (auth + integrity)
            client_pub.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )

            #Print and verify message
            print(f"\n--- New Message Received ---")
            print(f"Decrypted message: {message.decode(errors='ignore')}")
            expected_message = b"Hello from the client!"
            if message == expected_message:
                print("Message integrity verified – plaintext matches expected.")
            else:
                print("⚠️ Decrypted message does NOT match the expected plaintext.")
            print(f"From client: {addr}\n")

            client_socket.sendall(b"ACK")
