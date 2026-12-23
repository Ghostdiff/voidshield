import { createHmac, randomBytes } from "node:crypto";

export interface KeyChainOptions {
  masterSecret: Uint8Array;
  hardwareId: Uint8Array;
  slotDuration: number;    // milliseconds
  executionThreshold: number;
  totalSlots: number;
}

export interface DerivedKey {
  slot: number;
  key: Uint8Array;
  expiresAt: number;
}

export interface KeyChain {
  current(): DerivedKey;
  rotate(): DerivedKey;
  forSlot(slot: number): DerivedKey;
  shouldRotate(executionCount: number): boolean;
}

export function deriveKeyChain(options: KeyChainOptions): KeyChain {
  const { masterSecret, hardwareId, slotDuration, executionThreshold, totalSlots } = options;
  let currentSlot = computeCurrentSlot(slotDuration);
  let lastRotationExec = 0;

  function deriveForSlot(slot: number): DerivedKey {
    // HKDF-like derivation: HMAC(master, hardware_id || slot)
    const info = new Uint8Array(hardwareId.length + 4);
    info.set(hardwareId);
    info[hardwareId.length] = (slot >>> 24) & 0xff;
    info[hardwareId.length + 1] = (slot >>> 16) & 0xff;
    info[hardwareId.length + 2] = (slot >>> 8) & 0xff;
    info[hardwareId.length + 3] = slot & 0xff;

    const hmac = createHmac("sha256", masterSecret);
    hmac.update(info);
    const key = new Uint8Array(hmac.digest());

    return {
      slot,
      key,
      expiresAt: (slot + 1) * slotDuration,
    };
  }

  return {
    current(): DerivedKey {
      const slot = computeCurrentSlot(slotDuration);
      if (slot !== currentSlot) {
        currentSlot = slot;
      }
      return deriveForSlot(currentSlot % totalSlots);
    },

    rotate(): DerivedKey {
      currentSlot++;
      return deriveForSlot(currentSlot % totalSlots);
    },

    forSlot(slot: number): DerivedKey {
      return deriveForSlot(slot % totalSlots);
    },

    shouldRotate(executionCount: number): boolean {
      const timeSlot = computeCurrentSlot(slotDuration);
      if (timeSlot !== currentSlot) return true;
      if (executionCount - lastRotationExec >= executionThreshold) {
        lastRotationExec = executionCount;
        return true;
      }
      return false;
    },
  };
}

function computeCurrentSlot(slotDuration: number): number {
  return Math.floor(Date.now() / slotDuration);
}

export function generateMasterSecret(): Uint8Array {
  return new Uint8Array(randomBytes(32));
}

export async function deriveHardwareId(): Promise<Uint8Array> {
  const os = await import("node:os");
  const id = `${os.hostname()}:${os.platform()}:${os.arch()}`;
  const hmac = createHmac("sha256", "voidshield-hw-id");
  hmac.update(id);
  return new Uint8Array(hmac.digest());
}
