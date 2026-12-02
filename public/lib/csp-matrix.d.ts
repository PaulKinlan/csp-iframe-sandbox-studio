export type SandboxFlag =
  | "allow-scripts"
  | "allow-same-origin"
  | "allow-forms"
  | "allow-popups"
  | "allow-popups-to-escape-sandbox"
  | "allow-top-navigation"
  | "allow-top-navigation-by-user-activation"
  | "allow-modals"
  | "allow-downloads";

export type TopologyId =
  | "single-same-origin-srcdoc"
  | "single-cross-origin"
  | "double-iframe-same-buffer"
  | "double-iframe-cross-origin-buffer";

export type CspDeliveryMode = "http" | "meta" | "cspee";
export type ConnectionAllowlistMode = "off" | "none" | "response-origin";

export interface CspDirectives {
  defaultSrc: string;
  scriptSrc: string;
  frameSrc: string;
  connectSrc: string;
  imgSrc: string;
  styleSrc: string;
  workerSrc: string;
  formAction: string;
  baseUri: string;
  httpSandbox: boolean;
  trustedTypes: boolean;
}

export interface StudioConfig {
  presetId: string;
  topology: TopologyId;
  cspDelivery: CspDeliveryMode;
  sandboxFlags: string[];
  directives: CspDirectives;
  cspeeEnabled: boolean;
  cspeePolicy: string;
  connectionAllowlist: ConnectionAllowlistMode;
  permissionsPolicy: string;
  coop: string;
  coep: string;
  corp: string;
  reportingEnabled: boolean;
  uncontrolled3p: boolean;
  allowCspFrom: boolean;
  injectMetaTamper: boolean;
}

export interface StudioPreset {
  id: string;
  number: number;
  name: string;
  shortTag: string;
  hypothesis: string;
  config: StudioConfig;
}

export interface ConfigWarning {
  severity: "danger" | "warn" | "info";
  code: string;
  title: string;
  detail: string;
}

export interface CompiledIframeAttributes {
  sandbox: string;
  allow: string;
  csp: string;
  targetSrc: string;
  htmlSnippet: string;
}

export const DEFAULT_HOST_ORIGIN: string;
export const DEFAULT_BUFFER_ORIGIN: string;
export const SANDBOX_FLAGS: ReadonlyArray<{
  flag: SandboxFlag;
  label: string;
  summary: string;
  risk: string;
}>;
export const TOPOLOGIES: ReadonlyArray<{
  id: TopologyId;
  label: string;
  frames: number;
  crossOrigin: boolean;
  description: string;
}>;
export const VECTORS: ReadonlyArray<{
  id: string;
  label: string;
  category: string;
  mechanism: string;
}>;
export const PRESETS: ReadonlyArray<StudioPreset>;

export function createDefaultConfig(): StudioConfig;
export function sanitizeHeaderValue(value: string): string;
export function compileCspHeader(
  config: StudioConfig,
  options?: {
    runId?: string;
    hostOrigin?: string;
    frameAncestors?: string;
    includeReporting?: boolean;
  }
): string;
export function compileResponseHeaders(
  config: StudioConfig,
  options?: {
    runId?: string;
    hostOrigin?: string;
    frameAncestors?: string;
  }
): Record<string, string>;
export function compileIframeAttributes(
  config: StudioConfig,
  options?: {
    hostOrigin?: string;
    bufferOrigin?: string;
  }
): CompiledIframeAttributes;
export function evaluateConfigWarnings(
  config: StudioConfig,
  features?: { cspeeSupported?: boolean }
): ConfigWarning[];
export function getPresetById(id: string): StudioPreset | null;
export function clonePresetConfig(id: string): StudioConfig;
