import type {
  Cipher as SdkCipher,
  CipherView as SdkCipherView,
  Folder as SdkFolder,
  FolderView as SdkFolderView,
  Kdf,
} from "@bitwarden/sdk-internal";

export type { Kdf, SdkCipher, SdkCipherView, SdkFolder, SdkFolderView };

/**
 * Unbrands type-fest Tagged string types (CipherId, FolderId, OrganizationId, EncString)
 * into plain strings for ergonomic UI code while preserving full structural compatibility.
 */
type Unbrand<T> = T extends string
  ? string
  : T extends number | boolean | null | undefined
    ? T
    : T extends Array<infer U>
      ? Array<Unbrand<U>>
      : T extends object
        ? Extract<keyof T, string> extends never
          ? string
          : { [K in keyof T]: Unbrand<T[K]> }
        : T;

export type Cipher = Unbrand<SdkCipher>;
export type CipherView = Unbrand<SdkCipherView>;
export type Folder = Unbrand<SdkFolder>;
export type FolderView = Unbrand<SdkFolderView>;

export interface PreloginResponse {
  kdf: number; // 0 = PBKDF2_SHA256, 1 = Argon2id
  kdfIterations: number;
  kdfMemory?: number | null;
  kdfParallelism?: number | null;
}

export interface TokenResponse {
  access_token: string;
  expires_in: number;
  token_type: string;
  refresh_token?: string;
  Key: string;
  PrivateKey?: string | null;
  Kdf: number;
  KdfIterations: number;
  KdfMemory?: number | null;
  KdfParallelism?: number | null;
  ForcePasswordReset?: boolean;
  TwoFactorToken?: string;
  UserDecryptionOptions?: unknown;
}

export interface TwoFactorChallenge {
  required: true;
  providers: number[];
  providersData: Record<string, Record<string, unknown> | null>;
  errorDescription?: string;
}

export interface SyncProfileOrganization {
  id: string;
  name: string;
  key?: string | null;
  enabled?: boolean;
  status?: number;
}

export interface SyncProfile {
  id: string;
  name?: string | null;
  email: string;
  emailVerified?: boolean;
  key: string;
  privateKey?: string | null;
  twoFactorEnabled?: boolean;
  organizations?: SyncProfileOrganization[];
}

export interface RawSyncResponse {
  profile: SyncProfile;
  folders?: Array<Record<string, unknown>>;
  ciphers?: Array<Record<string, unknown>>;
  collections?: Array<Record<string, unknown>>;
}

export interface VaultState {
  profile: SyncProfile;
  ciphers: CipherView[];
  rawCiphersById: Map<string, Record<string, unknown>>;
  failedCiphers: Cipher[];
  folders: FolderView[];
  lastSyncedAt: Date;
}
