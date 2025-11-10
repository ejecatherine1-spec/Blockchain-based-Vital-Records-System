# 📜 Immutable Vital Records on Blockchain

Welcome to a revolutionary system for issuing and verifying birth and death certificates on the blockchain! This Web3 project addresses the real-world problem of fraudulent, lost, or unverifiable vital records by leveraging the Stacks blockchain and Clarity smart contracts. Traditional systems often suffer from tampering, bureaucratic delays, and cross-agency silos, leading to issues in inheritance, immigration, and identity verification. Our solution provides immutable, transparent, and verifiable certificates that can be instantly checked by any authorized agency worldwide, reducing fraud and streamlining processes.

## ✨ Features
- 🔒 Immutable issuance of birth and death certificates with cryptographic proofs.
- 🌍 Cross-agency verification: Any authorized entity can verify records without intermediaries.
- 📅 Timestamped records secured by Bitcoin's finality via Stacks.
- 👥 Role-based access: Citizens, officials, and agencies have defined permissions.
- 🔄 Amendments and linkages: Handle corrections or link related records (e.g., birth to death).
- 🚫 Fraud prevention: Unique hashes and duplicate checks ensure integrity.
- 🔍 Query and audit trails: Securely search and log accesses for compliance.

## 🛠 Smart Contracts Overview
This project is built with Clarity on the Stacks blockchain and involves 8 smart contracts for modularity, security, and scalability. Each contract handles a specific aspect to ensure separation of concerns:

1. **UserRegistry.clar**: Registers citizens and assigns unique identifiers (e.g., based on hashed personal info). Manages user profiles and consent for data sharing.
2. **AuthorityRegistry.clar**: Onboards and verifies issuing agencies/officials. Stores public keys and roles to control who can issue certificates.
3. **BirthIssuer.clar**: Handles birth certificate creation. Requires authority approval, stores details like name, date, place, and parent info as hashed metadata.
4. **DeathIssuer.clar**: Manages death certificate issuance. Links to existing birth records, includes cause, date, and verifier info.
5. **Verification.clar**: Provides functions to verify certificate authenticity using hashes and timestamps. Anyone can query, but sensitive details require authorization.
6. **Amendment.clar**: Allows authorized amendments (e.g., name corrections) while preserving the original record via versioning and audit logs.
7. **Linkage.clar**: Connects related records, such as linking a death certificate to a birth one, for inheritance or statistical purposes.
8. **AuditLog.clar**: Logs all interactions (issuances, verifications, amendments) for transparency and regulatory compliance.

These contracts interact via public functions, ensuring data flows securely (e.g., BirthIssuer calls UserRegistry to validate identities).

## 🚀 How It Works
**For Issuing Authorities (e.g., Hospitals or Registries)**
- Register your agency in AuthorityRegistry.
- For a birth: Call BirthIssuer's `issue-birth` function with user ID (from UserRegistry), details hash, and timestamp. The contract checks permissions and emits an immutable record.
- For a death: Use DeathIssuer's `issue-death` with linked birth ID, details, and proof. It verifies the birth record exists via Linkage.

**For Citizens**
- Register in UserRegistry to get a unique ID.
- View your records via Verification (e.g., `get-certificate-details` with your ID and hash).
- Consent to amendments through Amendment contract.

**For Verifiers (e.g., Immigration Agencies or Banks)**
- Call Verification's `verify-certificate` with the certificate hash and ID.
- Check linkages or audits if needed (e.g., confirm death for inheritance claims).
- All verifications are logged in AuditLog for traceability.

Boom! Records are now tamper-proof and verifiable in seconds, eliminating paperwork and fraud risks.

## 🧰 Tech Stack
- **Blockchain**: Stacks (secured by Bitcoin).
- **Language**: Clarity (functional, secure smart contract language).
- **Integration Ideas**: Build a frontend dApp with Hiro Wallet for user interactions, or APIs for agency integrations.
- **Deployment**: Use Stacks' testnet for development, then mainnet for production.

This setup scales to handle millions of records while maintaining privacy (store sensitive data off-chain, hash on-chain). Start building today to make vital records truly reliable!