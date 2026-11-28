export class IdentityLockManager {
  normalizeKey(rawKey: string): string;
  registerAlias(primaryKey: string, aliasKey: string): void;
  resolveCanonical(key: string): string;
  runLocked<T>(key: string, fn: () => Promise<T>): Promise<T>;
  readonly activeCount: number;
  getStats(): Record<string, number>;
  clear(): void;
}

export class SessionIntegrityGuard {
  constructor(options?: { maxPreviousStates?: number });
  isValidSessionPayload(payload: unknown): boolean;
  safeDeserializeSession(payload: unknown): unknown;
  sanitizeSessionForStore(payload: unknown): unknown;
  isValidSenderKeyPayload(payload: unknown): boolean;
  getStats(): Record<string, number>;
}

export function createResilientKeyStore(
  store: { get: Function; set: Function; clear?: Function },
  options?: {
    logger?: unknown;
    maxCacheEntries?: number;
    ttlMs?: number;
    maxPreviousStates?: number;
  }
): any;

export class DecryptStabilizer {
  constructor(options?: { autoRepairThreshold?: number; failureWindowMs?: number });
  classifyError(error: unknown): string;
  isRecoverableCategory(category: string): boolean;
  recordDecryptSuccess(jid: string): void;
  recordDecryptFailure(jid: string, error: unknown): { category: string; count: number; shouldRepair: boolean };
  getStats(): Record<string, number>;
}

export function hydrateProtoBuffers<T = unknown>(value: T): T;
export function serializeProtoBuffers<T = unknown>(value: T): T;

export interface SignalWWROptions {
  baseMakeSignalRepository?: Function;
  baseRepository?: any;
  autoRepairThreshold?: number;
  failureWindowMs?: number;
  maxPreviousStates?: number;
  maxCacheEntries?: number;
  ttlMs?: number;
  enableKeyStoreGuard?: boolean;
  onSessionRepair?: (info: Record<string, unknown>) => void;
}

export function makeSignalWWRRepository(options?: SignalWWROptions): (auth: any, logger?: any, pnToLIDFunc?: any) => any;
export const createSignalRepository: typeof makeSignalWWRRepository;
