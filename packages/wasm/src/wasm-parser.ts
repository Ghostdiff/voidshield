// WASM binary format parser/serializer
// Reference: https://webassembly.github.io/spec/core/binary/

export const WASM_MAGIC = new Uint8Array([0x00, 0x61, 0x73, 0x6d]); // \0asm
export const WASM_VERSION = new Uint8Array([0x01, 0x00, 0x00, 0x00]);

export enum SectionId {
  Custom = 0,
  Type = 1,
  Import = 2,
  Function = 3,
  Table = 4,
  Memory = 5,
  Global = 6,
  Export = 7,
  Start = 8,
  Element = 9,
  Code = 10,
  Data = 11,
  DataCount = 12,
}

export interface WasmSection {
  id: number;
  payload: Uint8Array;
}

export interface WasmModule {
  sections: WasmSection[];
}

export function parseModule(bytes: Uint8Array): WasmModule {
  let offset = 0;

  // Magic number
  for (let i = 0; i < 4; i++) {
    if (bytes[offset++] !== WASM_MAGIC[i]) throw new Error("Invalid WASM magic");
  }
  // Version
  for (let i = 0; i < 4; i++) {
    if (bytes[offset++] !== WASM_VERSION[i]) throw new Error("Invalid WASM version");
  }

  const sections: WasmSection[] = [];
  while (offset < bytes.length) {
    const id = bytes[offset++];
    const { value: size, bytesRead } = readLEB128(bytes, offset);
    offset += bytesRead;
    const payload = bytes.slice(offset, offset + size);
    offset += size;
    sections.push({ id, payload });
  }

  return { sections };
}

export function serializeModule(mod: WasmModule): Uint8Array {
  const parts: Uint8Array[] = [WASM_MAGIC, WASM_VERSION];

  for (const section of mod.sections) {
    parts.push(new Uint8Array([section.id]));
    parts.push(encodeLEB128(section.payload.length));
    parts.push(section.payload);
  }

  const totalLen = parts.reduce((sum, p) => sum + p.length, 0);
  const result = new Uint8Array(totalLen);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

// WASM uses unsigned LEB128 for sizes
export function readLEB128(bytes: Uint8Array, offset: number): { value: number; bytesRead: number } {
  let result = 0;
  let shift = 0;
  let bytesRead = 0;
  while (true) {
    const byte = bytes[offset + bytesRead];
    bytesRead++;
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return { value: result, bytesRead };
}

// Signed LEB128 for i32.const values
export function readSignedLEB128(bytes: Uint8Array, offset: number): { value: number; bytesRead: number } {
  let result = 0;
  let shift = 0;
  let bytesRead = 0;
  let byte: number;
  do {
    byte = bytes[offset + bytesRead];
    bytesRead++;
    result |= (byte & 0x7f) << shift;
    shift += 7;
  } while ((byte & 0x80) !== 0);

  if (shift < 32 && (byte & 0x40) !== 0) {
    result |= -(1 << shift);
  }
  return { value: result, bytesRead };
}

export function encodeLEB128(value: number): Uint8Array {
  const bytes: number[] = [];
  let v = value;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (v !== 0);
  return new Uint8Array(bytes);
}

export function encodeSignedLEB128(value: number): Uint8Array {
  const bytes: number[] = [];
  let v = value;
  let more = true;
  while (more) {
    let byte = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0)) {
      more = false;
    } else {
      byte |= 0x80;
    }
    bytes.push(byte);
  }
  return new Uint8Array(bytes);
}
