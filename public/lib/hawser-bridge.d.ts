export const FORBIDDEN: Set<string>;

export class LinkClosedError extends Error {
  constructor(message?: string);
}

export function step(object: unknown, key: string): unknown;
export function normalizeAllowList(
  allow: ReadonlyArray<string | ReadonlyArray<string>>
): string[][];
export function permitted(
  lists: ReadonlyArray<ReadonlyArray<ReadonlyArray<string>>>,
  path: ReadonlyArray<string>
): boolean;

export interface CapabilityHandle {
  closed: Promise<Error>;
  isClosed(): boolean;
  close(): void;
  revoke(reason?: Error): void;
}

export interface CapabilityClient {
  call(
    path: string[],
    args?: unknown[],
    options?: { signal?: AbortSignal }
  ): Promise<unknown>;
  get(path: string[]): Promise<unknown>;
  isClosed(): boolean;
  close(): void;
}

export function exposeCapability(
  target: object,
  port: MessagePort,
  options?: {
    allow?: ReadonlyArray<string | ReadonlyArray<string>>;
    signal?: AbortSignal;
    onAudit?: (entry: Record<string, unknown>) => void;
  }
): CapabilityHandle;

export function wrapCapability(
  port: MessagePort,
  options?: { timeout?: number; signal?: AbortSignal }
): CapabilityClient;

export function exposeUnfilteredProxy(
  target: unknown,
  port: MessagePort,
  options?: { onAudit?: (entry: Record<string, unknown>) => void }
): { close(): void };

export function wrapUnfilteredProxy(port: MessagePort): {
  call(path: string[], args?: unknown[]): Promise<unknown>;
  get(path: string[]): Promise<unknown>;
  close(): void;
};

export class DemoVault {
  read(name: string): string;
  write(name: string, content: string): { written: string; bytes: number };
  slowRead(name: string, signal?: AbortSignal): Promise<string>;
  snapshot(): Record<string, string>;
}

export function createDemoVault(): DemoVault;
