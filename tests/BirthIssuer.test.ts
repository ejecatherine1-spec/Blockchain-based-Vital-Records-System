// tests/BirthIssuer.test.ts
import { describe, it, expect, beforeEach } from "vitest";

const ERR_UNAUTHORIZED = 401;
const ERR_INVALID_HASH = 400;
const ERR_INVALID_USER_ID = 402;
const ERR_INVALID_PARENT_ID = 403;
const ERR_CERTIFICATE_EXISTS = 415;
const ERR_VERIFICATION_FAILED = 420;
const ERR_INVALID_BIRTH_DATE = 421;
const ERR_INVALID_PLACE = 422;
const ERR_ISSUER_NOT_REGISTERED = 423;
const BIRTH_TYPE = 1;

interface BirthRecord {
  certHash: Buffer;
  userId: bigint;
  birthDate: bigint;
  birthPlace: string;
  parent1Id: bigint;
  parent2Id: bigint | null;
  issuedAt: bigint;
  issuer: string;
  metadataHash: Buffer;
}

class BirthIssuerMock {
  state: {
    nextBirthId: bigint;
    birthRecords: Map<bigint, BirthRecord>;
    birthHashIndex: Map<string, bigint>;
    issuerRegistry: Set<string>;
    admin: string;
  } = {
    nextBirthId: BigInt(0),
    birthRecords: new Map(),
    birthHashIndex: new Map(),
    issuerRegistry: new Set(),
    admin: "ST1ADMIN",
  };

  blockHeight: bigint = BigInt(1000);
  caller: string = "ST1HOSPITAL";

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      nextBirthId: BigInt(0),
      birthRecords: new Map(),
      birthHashIndex: new Map(),
      issuerRegistry: new Set(),
      admin: "ST1ADMIN",
    };
    this.blockHeight = BigInt(1000);
    this.caller = "ST1HOSPITAL";
  }

  private hashToKey(hash: Buffer): string {
    return hash.toString("hex");
  }

  registerIssuer(issuer: string): { ok: boolean; value: boolean | number } {
    if (this.caller !== this.state.admin)
      return { ok: false, value: ERR_UNAUTHORIZED };
    this.state.issuerRegistry.add(issuer);
    return { ok: true, value: true };
  }

  removeIssuer(issuer: string): { ok: boolean; value: boolean } {
    if (this.caller !== this.state.admin) return { ok: false, value: false };
    this.state.issuerRegistry.delete(issuer);
    return { ok: true, value: true };
  }

  issueBirth(
    certHash: Buffer,
    userId: bigint,
    birthDate: bigint,
    birthPlace: string,
    parent1Id: bigint,
    parent2Id: bigint | null,
    metadataHash: Buffer
  ): { ok: boolean; value: bigint | number } {
    if (!this.state.issuerRegistry.has(this.caller))
      return { ok: false, value: ERR_ISSUER_NOT_REGISTERED };
    if (certHash.length !== 32) return { ok: false, value: ERR_INVALID_HASH };
    if (userId <= BigInt(0)) return { ok: false, value: ERR_INVALID_USER_ID };
    if (birthDate > this.blockHeight || birthDate < BigInt(0))
      return { ok: false, value: ERR_INVALID_BIRTH_DATE };
    if (birthPlace.length === 0 || birthPlace.length > 100)
      return { ok: false, value: ERR_INVALID_PLACE };
    if (parent1Id <= BigInt(0))
      return { ok: false, value: ERR_INVALID_PARENT_ID };
    if (parent2Id !== null && parent2Id <= BigInt(0))
      return { ok: false, value: ERR_INVALID_PARENT_ID };
    if (metadataHash.length !== 32)
      return { ok: false, value: ERR_INVALID_HASH };

    const hashKey = this.hashToKey(certHash);
    if (this.state.birthHashIndex.has(hashKey))
      return { ok: false, value: ERR_CERTIFICATE_EXISTS };

    const birthId = this.state.nextBirthId;
    const record: BirthRecord = {
      certHash,
      userId,
      birthDate,
      birthPlace,
      parent1Id,
      parent2Id,
      issuedAt: this.blockHeight,
      issuer: this.caller,
      metadataHash,
    };
    this.state.birthRecords.set(birthId, record);
    this.state.birthHashIndex.set(hashKey, birthId);
    this.state.nextBirthId = birthId + BigInt(1);
    return { ok: true, value: birthId };
  }

  getBirthCount(): { ok: boolean; value: bigint } {
    return { ok: true, value: this.state.nextBirthId };
  }
}

describe("BirthIssuer Contract", () => {
  let contract: BirthIssuerMock;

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
    contract = new BirthIssuerMock();
    contract.reset();
    contract.caller = "ST1ADMIN";
    contract.registerIssuer("ST1HOSPITAL");
    contract.caller = "ST1HOSPITAL";
  });

  it("issues a birth certificate successfully", () => {
    const result = contract.issueBirth(
      hash1,
      BigInt(1001),
      BigInt(900),
      "Lagos General",
      BigInt(2001),
      BigInt(2002),
      meta1
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(BigInt(0));
    expect(contract.getBirthCount().value).toBe(BigInt(1));
  });

  it("rejects issue by unregistered issuer", () => {
    contract.caller = "ST2CLINIC";
    const result = contract.issueBirth(
      hash1,
      BigInt(1001),
      BigInt(900),
      "Clinic",
      BigInt(2001),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_ISSUER_NOT_REGISTERED);
  });

  it("rejects invalid certificate hash", () => {
    const shortHash = Buffer.from("a".repeat(60), "hex");
    const result = contract.issueBirth(
      shortHash,
      BigInt(1001),
      BigInt(900),
      "Lagos",
      BigInt(2001),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_HASH);
  });

  it("rejects zero user ID", () => {
    const result = contract.issueBirth(
      hash1,
      BigInt(0),
      BigInt(900),
      "Lagos",
      BigInt(2001),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_USER_ID);
  });

  it("rejects future birth date", () => {
    const result = contract.issueBirth(
      hash1,
      BigInt(1001),
      BigInt(2000),
      "Lagos",
      BigInt(2001),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_BIRTH_DATE);
  });

  it("rejects empty birth place", () => {
    const result = contract.issueBirth(
      hash1,
      BigInt(1001),
      BigInt(900),
      "",
      BigInt(2001),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_PLACE);
  });

  it("rejects invalid parent1 ID", () => {
    const result = contract.issueBirth(
      hash1,
      BigInt(1001),
      BigInt(900),
      "Lagos",
      BigInt(0),
      null,
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_PARENT_ID);
  });

  it("allows optional parent2", () => {
    const result = contract.issueBirth(
      hash1,
      BigInt(1001),
      BigInt(900),
      "Lagos",
      BigInt(2001),
      null,
      meta1
    );
    expect(result.ok).toBe(true);
  });

  it("rejects duplicate certificate hash", () => {
    contract.issueBirth(
      hash1,
      BigInt(1001),
      BigInt(900),
      "Lagos",
      BigInt(2001),
      null,
      meta1
    );
    const result = contract.issueBirth(
      hash1,
      BigInt(1002),
      BigInt(910),
      "Abuja",
      BigInt(2003),
      BigInt(2004),
      meta1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_CERTIFICATE_EXISTS);
  });

  it("tracks birth count correctly", () => {
    contract.issueBirth(
      hash1,
      BigInt(1001),
      BigInt(900),
      "Lagos",
      BigInt(2001),
      null,
      meta1
    );
    contract.issueBirth(
      hash2,
      BigInt(1002),
      BigInt(910),
      "Abuja",
      BigInt(2003),
      BigInt(2004),
      meta1
    );
    expect(contract.getBirthCount().value).toBe(BigInt(2));
  });

  it("admin can register and remove issuers", () => {
    contract.caller = "ST1ADMIN";
    contract.registerIssuer("ST3CLINIC");
    contract.caller = "ST3CLINIC";
    const result = contract.issueBirth(
      hash1,
      BigInt(1001),
      BigInt(900),
      "Clinic",
      BigInt(2001),
      null,
      meta1
    );
    expect(result.ok).toBe(true);
    contract.caller = "ST1ADMIN";
    contract.removeIssuer("ST3CLINIC");
    contract.caller = "ST3CLINIC";
    const result2 = contract.issueBirth(
      hash2,
      BigInt(1002),
      BigInt(910),
      "Clinic",
      BigInt(2003),
      null,
      meta1
    );
    expect(result2.ok).toBe(false);
    expect(result2.value).toBe(ERR_ISSUER_NOT_REGISTERED);
  });
});
