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

export interface WebAuthnPrfOptionRaw {
  EncryptedPrivateKey?: string;
  EncryptedUserKey?: string;
  encryptedPrivateKey?: string;
  encryptedUserKey?: string;
  credentialId?: string;
  transports?: string[];
}

export interface MasterPasswordUnlockRaw {
  kdf?: {
    kdfType?: number;
    KdfType?: number;
    iterations?: number;
    Iterations?: number;
    memory?: number | null;
    Memory?: number | null;
    parallelism?: number | null;
    Parallelism?: number | null;
  };
  Kdf?: {
    kdfType?: number;
    KdfType?: number;
    iterations?: number;
    Iterations?: number;
    memory?: number | null;
    Memory?: number | null;
    parallelism?: number | null;
    Parallelism?: number | null;
  };
  masterKeyEncryptedUserKey?: string;
  MasterKeyEncryptedUserKey?: string;
  masterKeyWrappedUserKey?: string;
  MasterKeyWrappedUserKey?: string;
  salt?: string;
  Salt?: string;
}

export interface V2UpgradeTokenRaw {
  wrapped_user_key_1?: string;
  wrapped_user_key_2?: string;
  wrappedUserKey1?: string;
  wrappedUserKey2?: string;
  WrappedUserKey1?: string;
  WrappedUserKey2?: string;
}

export interface UserDecryptionOptionsRaw {
  hasMasterPassword?: boolean;
  HasMasterPassword?: boolean;
  masterPasswordUnlock?: MasterPasswordUnlockRaw | null;
  MasterPasswordUnlock?: MasterPasswordUnlockRaw | null;
  WebAuthnPrfOption?: WebAuthnPrfOptionRaw | null;
  webAuthnPrfOption?: WebAuthnPrfOptionRaw | null;
  webAuthnPrfOptions?: WebAuthnPrfOptionRaw[];
  v2UpgradeToken?: V2UpgradeTokenRaw | null;
  V2UpgradeToken?: V2UpgradeTokenRaw | null;
}

export interface AccountKeysRaw {
  publicKeyEncryptionKeyPair?: {
    wrappedPrivateKey?: string | null;
    WrappedPrivateKey?: string | null;
    publicKey?: string | null;
    PublicKey?: string | null;
    signedPublicKey?: string | null;
    SignedPublicKey?: string | null;
  } | null;
  PublicKeyEncryptionKeyPair?: {
    wrappedPrivateKey?: string | null;
    WrappedPrivateKey?: string | null;
    publicKey?: string | null;
    PublicKey?: string | null;
    signedPublicKey?: string | null;
    SignedPublicKey?: string | null;
  } | null;
  signatureKeyPair?: {
    wrappedSigningKey?: string | null;
    WrappedSigningKey?: string | null;
    verifyingKey?: string | null;
    VerifyingKey?: string | null;
  } | null;
  SignatureKeyPair?: {
    wrappedSigningKey?: string | null;
    WrappedSigningKey?: string | null;
    verifyingKey?: string | null;
    VerifyingKey?: string | null;
  } | null;
  securityState?: {
    securityState?: string | null;
    SecurityState?: string | null;
    securityVersion?: number | null;
    SecurityVersion?: number | null;
  } | null;
  SecurityState?: {
    securityState?: string | null;
    SecurityState?: string | null;
    securityVersion?: number | null;
    SecurityVersion?: number | null;
  } | null;
}

export interface TokenResponse {
  access_token: string;
  expires_in: number;
  token_type: string;
  refresh_token?: string;
  Key?: string;
  PrivateKey?: string | null;
  Kdf?: number;
  KdfIterations?: number;
  KdfMemory?: number | null;
  KdfParallelism?: number | null;
  ForcePasswordReset?: boolean;
  TwoFactorToken?: string;
  AccountKeys?: AccountKeysRaw | null;
  UserDecryptionOptions?: UserDecryptionOptionsRaw | null;
}

export interface WebAuthnCredentialItem {
  id: string;
  name: string;
  /** 0 = Enabled (PRF active), 1 = Supported (PRF available, not yet enabled), 2 = Unsupported */
  prfStatus: 0 | 1 | 2;
  encryptedUserKey?: string | null;
  encryptedPublicKey?: string | null;
}

export interface WebAuthnOptionsResponse {
  options: Record<string, unknown>;
  token: string;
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
  accountKeys?: AccountKeysRaw | null;
  twoFactorEnabled?: boolean;
  organizations?: SyncProfileOrganization[];
}

export interface RawSyncResponse {
  profile: SyncProfile;
  userDecryption?: UserDecryptionOptionsRaw | null;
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
