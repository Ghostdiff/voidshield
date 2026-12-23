export { protectApk, type ApkProtectOptions, type ApkVariant } from "./apk-protect.js";
export {
  parseSmaliClass,
  serializeSmaliClass,
  type SmaliClass,
  type SmaliMethod,
  type SmaliInstruction,
} from "./smali-parser.js";
export {
  transformMethod,
  type SmaliPipeline,
  DEFAULT_SMALI_PIPELINE,
} from "./smali-transforms.js";
