import { createHash, createHmac, randomBytes } from "node:crypto";
import { hostname, cpus, arch, platform, userInfo, networkInterfaces, totalmem, homedir } from "node:os";
import { execSync } from "node:child_process";

export function collectBuildFingerprint(): Uint8Array {
  const parts: string[] = [];

  try { parts.push(hostname()); } catch {}
  try { parts.push(userInfo().username); } catch {}
  try { parts.push(cpus()[0]?.model ?? ""); } catch {}
  try { parts.push(String(cpus().length)); } catch {}
  try { parts.push(arch()); } catch {}
  try { parts.push(platform()); } catch {}
  try { parts.push(String(totalmem())); } catch {}
  try { parts.push(homedir()); } catch {}
  try { parts.push(process.versions.node); } catch {}
  try { parts.push(String(process.pid)); } catch {}
  try { parts.push(String(Date.now())); } catch {}

  // MAC addresses from all interfaces
  try {
    const ifaces = networkInterfaces();
    for (const name of Object.keys(ifaces)) {
      for (const iface of ifaces[name]!) {
        if (iface.mac && iface.mac !== "00:00:00:00:00:00") {
          parts.push(iface.mac);
        }
      }
    }
  } catch {}

  // Hardware-bound: attempt platform-specific secure identifiers
  try {
    if (process.platform === "darwin") {
      // macOS: hardware UUID from IOKit (read-only, doesn't store anything)
      const hw = execSync("ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk '/IOPlatformUUID/{print $3}'", { timeout: 2000 }).toString().trim().replace(/"/g, "");
      if (hw) parts.push(hw);
    } else if (process.platform === "linux") {
      // Linux: machine-id (systemd) or product_uuid (requires root)
      try {
        const mid = execSync("cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null", { timeout: 1000 }).toString().trim();
        if (mid) parts.push(mid);
      } catch {}
    } else if (process.platform === "win32") {
      // Windows: MachineGuid from registry
      try {
        const guid = execSync("reg query HKLM\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid 2>nul", { timeout: 2000 }).toString();
        const m = guid.match(/MachineGuid\s+REG_SZ\s+(\S+)/);
        if (m) parts.push(m[1]);
      } catch {}
    }
  } catch {}

  // Hardware entropy
  try { parts.push(randomBytes(32).toString("hex")); } catch {}

  const combined = parts.join("|");
  const hash = createHash("sha256").update(combined).digest();
  return new Uint8Array(hash);
}

export function mixSeeds(userSeed: Uint8Array, machineSalt: Uint8Array): Uint8Array {
  const combined = Buffer.concat([
    Buffer.from(userSeed),
    Buffer.from(machineSalt),
  ]);
  const hash = createHash("sha256").update(combined).digest();
  return new Uint8Array(hash);
}

/**
 * HKDF-SHA256: derive key material from input key, salt, and info.
 * Used to bind the AES server key to build-machine hardware identity.
 */
export function hkdfDerive(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  // HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
  const prk = createHmac("sha256", salt).update(ikm).digest();

  // HKDF-Expand: OKM = T(1) || T(2) || ...
  const n = Math.ceil(length / 32);
  const okm = Buffer.alloc(n * 32);
  let prev = Buffer.alloc(0);
  for (let i = 1; i <= n; i++) {
    prev = createHmac("sha256", prk)
      .update(prev)
      .update(info)
      .update(Buffer.from([i]))
      .digest();
    prev.copy(okm, (i - 1) * 32);
  }
  return new Uint8Array(okm.subarray(0, length));
}
