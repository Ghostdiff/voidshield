import { createHash, randomBytes } from "node:crypto";
import { hostname, cpus, arch, platform, userInfo, networkInterfaces, totalmem, homedir } from "node:os";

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
