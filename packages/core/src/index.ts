export { transformSource, type TransformOptions, type TransformResult } from "./transform.js";
export { generateVariants, type VariantOptions } from "./variants/generate.js";
export {
  deriveKeyChain,
  generateMasterSecret,
  deriveHardwareId,
  type KeyChainOptions,
} from "./keychain/derive.js";
export {
  applyTransforms,
  DEFAULT_PIPELINE,
  type TransformPipeline,
} from "./variants/transforms.js";
export {
  encryptVariant,
  decryptVariant,
  serializeEncrypted,
  deserializeEncrypted,
  type EncryptedVariant,
} from "./crypto/encrypt.js";
export { fingerprint, type FingerprintOptions } from "./fingerprint/stamp.js";
