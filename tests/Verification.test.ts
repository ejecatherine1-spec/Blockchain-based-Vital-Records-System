// verification.test.ts
import { describe, it, expect, beforeEach } from "vitest";
import {
  buffCV,
  uintCV,
  someCV,
  noneCV,
  trueCV,
  falseCV,
} from "@stacks/transactions";

const ERR_NOT_FOUND = 404;
const ERR_UNAUTHORIZED = 401;
const ERR_INVALID_HASH = 400;
const ERR_INVALID_USER_ID = 402;
const ERR_CERTIFICATE_REVOKED = 410;
const ERR_LINKAGE_FAILURE = 411;
const ERR_ACCESS_DENIED = 413;
const ERR_INVALID_CERT_TYPE = 414;
const ERR_DUPLICATE_ENTRY = 415;
const CERT_TYPE_BIRTH = 1;
const CERT_TYPE_DEATH = 2;

interface Certificate {
  certHash: Buffer;
  userId: bigint;
  certType: bigint;
  issuedAt: bigint;
  issuer: string;
  linkedId: bigint | null;
  revoked: boolean;
  metadataHash: Buffer;
}

interface VerifyBirthResult {
  exists: boolean;
  certId: bigint | undefined;
  userId: bigint;
  issuedAt: bigint;
  issuer: string;
  metadataHash: Buffer;
  verified: boolean;
}

interface VerifyDeathResult {
  exists: boolean;
  deathId: bigint;
  birthId: bigint;
  issuedAt: bigint;
  verified: boolean;
}

class VerificationMock {
  state: {
    nextCertificateId: bigint;
    certificates: Map<bigint, Certificate>;
    certHashIndex: Map<string, bigint>;
    userCertificates: Map<string, bigint[]>;
    authorizedVerifiers: Set<string>;
    admin: string;
  } = {
    nextCertificateId: BigInt(0),
    certificates: new Map(),
    certHashIndex: new Map(),
    userCertificates: new Map(),
    authorizedVerifiers: new Set(),
    admin: "ST1ADMIN",
  };

  blockHeight: bigint = BigInt(100);
  caller: string = "ST1ADMIN";

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      nextCertificateId: BigInt(0),
      certificates: new Map(),
      certHashIndex: new Map(),
      userCertificates: new Map(),
      authorizedVerifiers: new Set(),
      admin: "ST1ADMIN",
    };
    this.blockHeight = BigInt(100);
    this.caller = "ST1ADMIN";
  }

  private hashToKey(hash: Buffer): string {
    return hash.toString("hex");
  }

  private userKey(userId: bigint, certType: bigint): string {
    return `${userId.toString()}-${certType.toString()}`;
  }

  registerCertificate(
    certHash: Buffer,
    userId: bigint,
    certType: bigint,
    linkedId: bigint | null,
    metadataHash: Buffer
  ): { ok: boolean; value: bigint | number } {
    if (this.caller !== this.state.admin)
      return { ok: false, value: ERR_UNAUTHORIZED };
    if (certHash.length !== 32) return { ok: false, value: ERR_INVALID_HASH };
    if (userId <= BigInt(0)) return { ok: false, value: ERR_INVALID_USER_ID };
    if (
      certType !== BigInt(CERT_TYPE_BIRTH) &&
      certType !== BigInt(CERT_TYPE_DEATH)
    ) {
      return { ok: false, value: ERR_INVALID_CERT_TYPE };
    }
    if (metadataHash.length !== 32)
      return { ok: false, value: ERR_INVALID_HASH };
    const hashKey = this.hashToKey(certHash);
    if (this.state.certHashIndex.has(hashKey))
      return { ok: false, value: ERR_DUPLICATE_ENTRY };

    const certId = this.state.nextCertificateId;
    const cert: Certificate = {
      certHash,
      userId,
      certType,
      issuedAt: this.blockHeight,
      issuer: this.caller,
      linkedId,
      revoked: false,
      metadataHash,
    };

    this.state.certificates.set(certId, cert);
    this.state.certHashIndex.set(hashKey, certId);
    const userKey = this.userKey(userId, certType);
    const list = this.state.userCertificates.get(userKey) || [];
    if (list.length >= 100) return { ok: false, value: ERR_ACCESS_DENIED };
    list.push(certId);
    this.state.userCertificates.set(userKey, list);
    this.state.nextCertificateId = certId + BigInt(1);

    return { ok: true, value: certId };
  }

  revokeCertificate(certId: bigint): { ok: boolean; value: boolean | number } {
    const cert = this.state.certificates.get(certId);
    if (!cert) return { ok: false, value: ERR_NOT_FOUND };
    if (this.caller !== this.state.admin)
      return { ok: false, value: ERR_UNAUTHORIZED };
    if (cert.revoked) return { ok: false, value: ERR_CERTIFICATE_REVOKED };
    cert.revoked = true;
    this.state.certificates.set(certId, cert);
    return { ok: true, value: true };
  }

  addVerifier(verifier: string): { ok: boolean; value: boolean } {
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    this.state.authorizedVerifiers.add(verifier);
    return { ok: true, value: true };
  }

  removeVerifier(verifier: string): { ok: boolean; value: boolean } {
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    this.state.authorizedVerifiers.delete(verifier);
    return { ok: true, value: true };
  }

  verifyBirth(
    certHash: Buffer,
    userId: bigint
  ): { ok: boolean; value: VerifyBirthResult | number } {
    const hashKey = this.hashToKey(certHash);
    const certId = this.state.certHashIndex.get(hashKey);
    if (!certId) return { ok: false, value: ERR_NOT_FOUND };
    const cert = this.state.certificates.get(certId)!;
    if (
      cert.userId !== userId ||
      cert.certType !== BigInt(CERT_TYPE_BIRTH) ||
      cert.revoked
    ) {
      return { ok: false, value: ERR_ACCESS_DENIED };
    }
    return {
      ok: true,
      value: {
        exists: true,
        certId,
        userId: cert.userId,
        issuedAt: cert.issuedAt,
        issuer: cert.issuer,
        metadataHash: cert.metadataHash,
        verified: true,
      },
    };
  }

  verifyDeath(
    certHash: Buffer,
    linkedBirthId: bigint
  ): { ok: boolean; value: VerifyDeathResult | number } {
    const hashKey = this.hashToKey(certHash);
    const deathId = this.state.certHashIndex.get(hashKey);
    if (!deathId) return { ok: false, value: ERR_NOT_FOUND };
    const deathCert = this.state.certificates.get(deathId)!;
    if (deathCert.certType !== BigInt(CERT_TYPE_DEATH) || deathCert.revoked) {
      return { ok: false, value: ERR_ACCESS_DENIED };
    }
    if (!deathCert.linkedId || deathCert.linkedId !== linkedBirthId) {
      return { ok: false, value: ERR_LINKAGE_FAILURE };
    }
    const birthCert = this.state.certificates.get(linkedBirthId);
    if (
      !birthCert ||
      birthCert.certType !== BigInt(CERT_TYPE_BIRTH) ||
      birthCert.revoked
    ) {
      return { ok: false, value: ERR_LINKAGE_FAILURE };
    }
    return {
      ok: true,
      value: {
        exists: true,
        deathId,
        birthId: linkedBirthId,
        issuedAt: deathCert.issuedAt,
        verified: true,
      },
    };
  }

  getCertificateCount(): { ok: boolean; value: bigint } {
    return { ok: true, value: this.state.nextCertificateId };
  }
}

describe("Verification Contract", () => {
  let contract: VerificationMock;

  const hash1 = Buffer.from(
    "1111111111111111111111111111111111111111111111111111111111111111",
    "hex"
  );
  const hash2 = Buffer.from(
    "2222222222222222222222222222222222222222222222222222222222222222",
    "hex"
  );
  const meta1 = Buffer.from(
    "3333333333333333333333333333333333333333333333333333333333333333",
    "hex"
  );

  beforeEach(() => {
    contract = new VerificationMock();
    contract.reset();
  });

  it("registers a birth certificate successfully", () => {
    const result = contract.registerCertificate(
      hash1,
      BigInt(1001),
      BigInt(CERT_TYPE_BIRTH),
      null,
      meta1
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(BigInt(0));
    const count = contract.getCertificateCount();
    expect(count.value).toBe(BigInt(1));
  });

  it("rejects registration with invalid hash length", () => {
    const shortHash = Buffer.from("a".repeat(60), "hex");
    const result = contract.registerCertificate(
      shortHash,
      BigInt(1001),
      BigInt(CERT_TYPE_BIRTH),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_HASH);
  });

  it("rejects registration with zero user ID", () => {
    const result = contract.registerCertificate(
      hash1,
      BigInt(0),
      BigInt(CERT_TYPE_BIRTH),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_USER_ID);
  });

  it("rejects registration with invalid cert type", () => {
    const result = contract.registerCertificate(
      hash1,
      BigInt(1001),
      BigInt(99),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_CERT_TYPE);
  });

  it("prevents duplicate certificate hash", () => {
    contract.registerCertificate(
      hash1,
      BigInt(1001),
      BigInt(CERT_TYPE_BIRTH),
      null,
      meta1
    );
    const result = contract.registerCertificate(
      hash1,
      BigInt(1002),
      BigInt(CERT_TYPE_BIRTH),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_DUPLICATE_ENTRY);
  });

  it("rejects registration by non-admin", () => {
    contract.caller = "ST2USER";
    const result = contract.registerCertificate(
      hash1,
      BigInt(1001),
      BigInt(CERT_TYPE_BIRTH),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_UNAUTHORIZED);
  });

  it("rejects death verification with invalid linkage", () => {
    contract.registerCertificate(
      hash1,
      BigInt(1001),
      BigInt(CERT_TYPE_BIRTH),
      null,
      meta1
    );
    contract.registerCertificate(
      hash2,
      BigInt(1001),
      BigInt(CERT_TYPE_DEATH),
      BigInt(99),
      meta1
    );
    const result = contract.verifyDeath(hash2, BigInt(0));
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_LINKAGE_FAILURE);
  });

  it("revokes a certificate successfully", () => {
    contract.registerCertificate(
      hash1,
      BigInt(1001),
      BigInt(CERT_TYPE_BIRTH),
      null,
      meta1
    );
    const result = contract.revokeCertificate(BigInt(0));
    expect(result.ok).toBe(true);
  });

  it("rejects double revocation", () => {
    contract.registerCertificate(
      hash1,
      BigInt(1001),
      BigInt(CERT_TYPE_BIRTH),
      null,
      meta1
    );
    contract.revokeCertificate(BigInt(0));
    const result = contract.revokeCertificate(BigInt(0));
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_CERTIFICATE_REVOKED);
  });

  it("adds and removes authorized verifier", () => {
    contract.addVerifier("ST2VERIFIER");
    expect(contract.state.authorizedVerifiers.has("ST2VERIFIER")).toBe(true);
    contract.removeVerifier("ST2VERIFIER");
    expect(contract.state.authorizedVerifiers.has("ST2VERIFIER")).toBe(false);
  });

  it("tracks certificate count accurately", () => {
    contract.registerCertificate(
      hash1,
      BigInt(1001),
      BigInt(CERT_TYPE_BIRTH),
      null,
      meta1
    );
    contract.registerCertificate(
      hash2,
      BigInt(1002),
      BigInt(CERT_TYPE_DEATH),
      null,
      meta1
    );
    const count = contract.getCertificateCount();
    expect(count.value).toBe(BigInt(2));
  });
});
