 **🔐 ZK Vault – Zero-Knowledge Secure File Storage**

A secure file storage application designed to protect sensitive files through client-side encryption, cryptographic verification, and secure key management.

ZK Vault is a JavaScript-based secure vault application that focuses on privacy, confidentiality, and data integrity. It implements a zero-knowledge-inspired security model in which files are encrypted in the browser before being transmitted to the backend, ensuring that plaintext files and raw encryption keys are not uploaded to the server.


📌 Table of Contents

- Project Overview
- Key Features
- Technology Stack
- Security Architecture
- How It Works
- Installation and Setup
- Environment Configuration
- Security Considerations
- Project Structure
- My Contribution
- Limitations and Future Improvements
- Acknowledgements


📖 Project Overview

Traditional cloud storage systems may expose sensitive user information if their storage infrastructure or backend systems are compromised.
       ZK Vault addresses this concern by implementing client-side encryption and cryptographic integrity verification.
      The application uses browser-based cryptographic operations to encrypt files before uploading them to the backend. It also incorporates cryptographic proof mechanisms to support file integrity verification and tamper-evident audit records.
      The primary objective is to provide a secure file storage environment where user privacy and data confidentiality are prioritized.

## ✨ Key Features

- **Client-Side File Encryption:** Files are encrypted in the browser before being transmitted to the backend.
- **AES-GCM Encryption:** Uses authenticated encryption to protect file confidentiality and integrity.
- **PBKDF2 Key Wrapping:** Uses password-based key derivation for wrapping file encryption keys.
- **Secure File Sharing:** Supports recipient-specific wrapped encryption key material.
- **SHA-256 Proof Hashes:** Generates cryptographic hashes of encrypted payloads.
- **Merkle Proof Verification:** Supports cryptographic verification of proof records.
- **Tamper-Evident Audit Chain:** Maintains hash-linked audit records to help identify record modifications.
- **JWT Authentication:** Uses token-based authentication for application access.
- **Database Integration:** Uses MongoDB and Mongoose for backend data management.

 🛠️ Technology Stack
## 🛠️ Technology Stack

**Frontend**
- React.js
- Vite
- Tailwind CSS
- Framer Motion
- Recharts
- Lucide React
- ShadCN-style UI

**Backend**
- Node.js
- Express.js

**Database**
- MongoDB
- Mongoose

**Authentication & Validation**
- JSON Web Tokens (JWT)
- bcryptjs
- express-validator

**Cryptography & Security**
- Web Crypto API
- AES-GCM
- PBKDF2
- SHA-256
- Merkle Proofs

 🔒 Security Architecture

ZK Vault incorporates multiple security mechanisms to protect stored files and support data integrity.

# 1. AES-GCM Encryption

The application uses AES-GCM (Advanced Encryption Standard – Galois/Counter Mode) for client-side file encryption.

- Generates a random per-file encryption key.
- Encrypts files within the browser.
- Provides confidentiality and authenticated encryption.
- Prevents plaintext files from being directly uploaded to the backend.

# 2. PBKDF2 Key Wrapping

PBKDF2 (Password-Based Key Derivation Function 2) is used to derive key material from a user-entered passphrase.

The derived key is used to wrap the randomly generated file encryption key before it is sent to the backend.

# 3. SHA-256 Integrity Verification

SHA-256 cryptographic hashes are generated from encrypted file payloads.

These hashes serve as proof records that can be used to detect changes to the encrypted payload.

# 4. Merkle Proofs

Merkle proofs provide a mechanism for verifying that a particular hash belongs to a larger collection of cryptographic records.

# 5. Tamper-Evident Audit Hash Chain

The application maintains hash-linked audit records designed to make unauthorized modifications to recorded audit history detectable.

# 6. Zero-Knowledge Boundary

The application follows a zero-knowledge-inspired architecture:

- Plaintext files are encrypted in the browser.
- Raw file encryption keys are not uploaded to the backend.
- The backend stores encrypted payloads and associated security records.
- File-sharing operations use recipient-specific wrapped key material.

**Note:** The zero-knowledge security boundary depends on correct implementation of client-side encryption, key handling, and the application delivery infrastructure.

# ⚙️ How It Works

The general file protection workflow is:

1. A user selects a file for secure storage.
2. The browser generates a random AES-GCM encryption key.
3. The selected file is encrypted locally.
4. The encryption key is wrapped using passphrase-derived key material.
5. The encrypted payload and wrapped key material are transmitted to the backend.
6. The backend stores the encrypted data and associated security records.
7. SHA-256 hashes and proof mechanisms support integrity verification.

For file sharing, recipient-specific wrapped key material is generated so that the recipient can access the shared file through the application's supported sharing workflow.

# 🚀 Installation and Setup

# Prerequisites

Make sure the following are installed:

- Node.js
- npm
- MongoDB
- Git

# Step 1: Clone the Repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd ZK_vault
```

# Step 2: Install Dependencies

```bash
npm install
```

# Step 3: Configure Environment Variables

Copy the example environment file:

```bash
cp server/.env.example server/.env
```

Configure the required values in `server/.env`.

# Step 4: Start the Application

Start the frontend and backend together:

```bash
npm run dev
```

To start only the backend:

```bash
cd server
npm start
```

Follow the terminal output for the application URLs and server status.

# 🔧 Environment Configuration

Configure the following variables in `server/.env`:

```env
MONGO_URI=mongodb://127.0.0.1:27017/secure-valt
JWT_SECRET=your-strong-jwt-secret
PORT=4000
CORS_ORIGIN=http://localhost:5173
JSON_LIMIT=35mb
```

For a custom API URL, configure `VITE_API_BASE` in `client/.env`:

```env
VITE_API_BASE=http://localhost:4000
```

**Important:** Never commit actual credentials, JWT secrets, or sensitive environment configuration files to a public repository. Use the provided example environment file for documentation.

## 🛡️ Security Considerations

Although ZK Vault incorporates several cryptographic security mechanisms, a secure application requires more than encryption alone.

Important considerations include:

- Secure management of encryption keys and passphrases.
- Proper authentication and authorization.
- Secure handling of environment variables.
- Input validation and backend request protection.
- Appropriate cryptographic parameter selection.
- Protection against unauthorized access.
- Verification of audit records and cryptographic proofs.

The project uses application timestamps for proof records. It does not currently implement an external trusted timestamp authority. Therefore, application timestamps should not be interpreted as independently verified timestamps.

## 📁 Project Structure

The application is organized into frontend and backend components.

```text
ZK_vault/
│
├── client/
│   ├── src/
│   ├── public/
│   └── .env
│
├── server/
│   ├── .env.example
│   └── ...
│
├── package.json
└── README.md
```

*Note: This is a simplified structural overview. Refer to the repository for the complete directory structure.*

## 👩‍💻 My Contribution

My contribution to the ZK Vault project primarily focuses on project documentation, technical research, and explaining the security concepts behind the application.

Areas of contribution include:

- Preparing and improving project documentation.
- Researching and documenting cybersecurity concepts used in the application.
- Organizing technical explanations of encryption and data protection mechanisms.
- Improving the clarity and accessibility of technical information.

**Focus:** Technical documentation, cybersecurity research, and project knowledge organization.

## 🔭 Limitations and Future Improvements

Potential areas for further development include:

- Independent security audits and cryptographic implementation reviews.
- Integration with an external trusted timestamp authority.
- Additional authentication and access-control improvements.
- Enhanced key recovery and key lifecycle management.
- Comprehensive automated security testing.
- Improved monitoring and audit verification.
- Expanded security documentation and deployment guidance.

## 🤝 Acknowledgements /👥 Team & Contributions

ZK Vault is a collaborative academic group project.

- **Development:** Core application design and coding were primarily handled by another team member.
- **My Contribution:** Project documentation, technical research, and explanations of cybersecurity concepts.

This repository is a personal fork maintained for learning, documentation improvements, and further exploration.

**Credits:** Acknowledgement to all team members for their contributions.



**ZK Vault – Privacy by Design. Security Through Cryptography.** 🔐
