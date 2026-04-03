# 🔐 Secure Client-Server Messaging System (Python)

## Overview

This project implements a secure messaging system between a client and server, built in Python. It demonstrates how secure communication is achieved using cryptographic techniques such as encryption, hashing, and digital signatures.

The project was developed in two stages. The first focuses on asymmetric encryption fundamentals, while the second introduces a hybrid encryption model to improve efficiency for real-world use.

---

## 🚀 Project Evolution

### Part 1 – Asymmetric Encryption (RSA)

The initial implementation focuses entirely on public key cryptography.

* Messages are encrypted using **RSA (2048-bit)**
* **Digital signatures** are used to verify the sender’s identity
* **SHA-256 hashing** ensures message integrity
* The server decrypts the message and verifies both the signature and hash

This stage demonstrates the core principles behind secure communication, including confidentiality, authentication, and integrity.

---

### Part 2 – Hybrid Encryption (RSA + AES)

The second stage improves the system by introducing symmetric encryption.

* The client generates a **random symmetric key (AES)**
* The message and signature are encrypted using **AES-GCM**
* The symmetric key is encrypted using the server’s **RSA public key**
* The server decrypts the symmetric key, then decrypts and verifies the message

This approach is significantly more efficient and reflects how real-world secure protocols (such as TLS and SSH) operate.

---

## 🔑 Key Security Features

* **Confidentiality**: Messages are encrypted before transmission
* **Authentication**: Digital signatures verify sender identity
* **Integrity**: SHA-256 hashing ensures messages are not altered
* **Secure Key Exchange**: RSA is used to protect symmetric keys

---

## 📡 Communication Flow

### Part 2 (Final Implementation)

```
Client                                Server
  |                                     |
  |-- Encrypt Message (AES-GCM) -------->|
  |-- Encrypt AES Key (RSA Public Key) ->|
  |                                     |
  |                         Decrypt AES Key (RSA Private Key)
  |                         Decrypt Message
  |                         Verify Signature + Integrity
```

---

## 🛠️ Technologies Used

* Python
* `cryptography` library
* RSA (2048-bit)
* AES-GCM (symmetric encryption)
* SHA-256

---

## 📂 Project Structure

```
secure-messaging-system/
│── part1-asymmetric/
│   ├── client.py
│   ├── server.py
│
│── part2-hybrid/
│   ├── client.py
│   ├── server.py
│
│── README.md
│── requirements.txt
```

---

## ▶️ How to Run

### 1. Install dependencies

```
pip install -r requirements.txt
```

### 2. Run Part 2 (recommended)

```
cd part2-hybrid
python server.py
python client.py
```

### 3. (Optional) Run Part 1

```
cd part1-asymmetric
python server.py
python client.py
```

---

## 🔍 Security Concepts Demonstrated

* Public key encryption (RSA)
* Hybrid encryption (RSA + AES)
* Digital signatures
* Message integrity verification (SHA-256)
* Secure client-server communication design

---

## ⚠️ Limitations

* Designed for a **controlled/local environment**
* Key management is simplified for demonstration purposes
* Does not include full TLS-style handshake or certificate validation

---

## 🚀 Future Improvements

* Implement TLS-like handshake and certificate validation
* Add bi-directional communication
* Extend to multi-machine network environments
* Improve key management and storage practices

---

## 📌 Author

Adeolu Agboola
