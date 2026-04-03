NET4005 – Secure Message Assignment (Part 1 & Part 2)
----------------------------------------------------

Student: Adeolu Agboola
Course: NET4005 – Secure Network Applications
Assignment: Programming Assignment 4 (Secure Message)
Language: Python 3.11+
Library: cryptography

----------------------------------------------------
OVERVIEW
----------------------------------------------------
This project implements secure message transmission between a CLIENT and a SERVER using RSA and AES encryption.
The work is divided into two parts:

PART 1 – RSA-Only Encryption and Signing
PART 2 – Hybrid RSA + AES-GCM Encryption (Confidentiality, Integrity, Authentication)

----------------------------------------------------
REQUIREMENTS
----------------------------------------------------
- Python 3.11 or newer
- cryptography library

To install the required package, run:
    pip install cryptography

----------------------------------------------------
FILES
----------------------------------------------------
Part 1:
    - client.py
    - server.py

Part 2:
    - client.py
    - server.py

Both the client and server communicate using TCP sockets on localhost:12345.

----------------------------------------------------
PART 1 – RSA-Only Secure Messaging
----------------------------------------------------
Security Features:
- Confidentiality: Message encrypted using RSA public key.
- Authentication: Message signed using RSA-PSS with SHA-256.
- Integrity: Receiver verifies signature with sender’s public key.

How to Run:
1. Open a terminal and start the server:
       python server.py
   (Output: "Server listening on localhost:12345")

2. In another terminal, run the client:
       python client.py
Note: the first time running these files might cause some errors but this is fine as 
long as the key files are generated

3. The client sends an encrypted, signed message.
   The server decrypts it and verifies the signature.

Expected Output on Server:
    Decrypted message: Hello from the client!
    Signature verified.

----------------------------------------------------
PART 2 – Hybrid RSA + AES-GCM Secure Messaging
----------------------------------------------------
Security Features:
- AES-256 GCM encrypts both the message and its digital signature.
- RSA-OAEP encrypts the AES session key.
- RSA-PSS with SHA-256 ensures message authenticity and integrity.

How to Run:
1. Start the server:
       python server.py

2. Run the client:
       python client.py

3. The client generates a random AES key, encrypts message + signature, and sends them.
   The server decrypts with its RSA private key and verifies the client signature.

Expected Output on Server:
    --- New Message Received ---
    Decrypted message: Hello from the client!
    Signature verified.

Expected Output on Client:
    Sent: enc_key=256B, nonce=12B, ct=...
    Server replied: b'ACK'

----------------------------------------------------
KEY FILES GENERATED
----------------------------------------------------
- serv_priv_key.pem   (Server RSA Private Key)
- serv_pub_key.pem    (Server RSA Public Key)
- client_priv_key.pem (Client RSA Private Key)
- client_pub_key.pem  (Client RSA Public Key)

----------------------------------------------------
VERIFYING DECRYPTION
----------------------------------------------------
The server verifies the signature on the decrypted plaintext.
If no exception occurs and “Signature verified.” prints, the transmission was secure.

----------------------------------------------------
CLEANUP
----------------------------------------------------
To delete generated keys and restart:
    rm *_key.pem

"""