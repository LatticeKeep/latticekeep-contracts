use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VaultError {
    InvalidThreshold = 2001,
    InvalidTimelock = 2002,
    InvalidGuardianConfig = 2003,
    TooManySigners = 2004,
    DuplicateSigner = 2005,
    SignerNotFound = 2006,
    LockoutPrevented = 2007,
    TooManyInitialPolicies = 2008,
    DuplicateInitialAsset = 2009,
    TooManyInitialAllowlistEntries = 2010,
    ArithmeticOverflow = 2011,

    EmptySignatures = 2101,
    DuplicateOrUnsortedSigner = 2102,
    UnknownSigner = 2103,
    RoleMismatch = 2104,
    InvalidEd25519SigLength = 2105,
    MlDsaVerificationFailed = 2106,
    MlDsaKindMismatch = 2107,
    InsufficientEd25519Threshold = 2108,
    InsufficientMlDsaThreshold = 2109,
    InsufficientGuardianThreshold = 2110,
    MissingMlDsaGuardian = 2111,

    EmptyAuthContexts = 2201,
    UnauthorizedContext = 2202,
    MixedContextTier = 2203,
    AssetNotConfigured = 2204,
    DestinationNotAllowlisted = 2205,
    InvalidTransferAmount = 2206,
    SpendingLimitExceeded = 2207,
    InvalidPolicy = 2208,

    ProposalNotFound = 2301,
    ProposalNotPending = 2302,
    TimelockNotElapsed = 2303,
    ProposalExpired = 2304,
    RecoveryDisabled = 2305,
    RecoveryNotFound = 2306,
    InvalidRecoveryOwners = 2307,
}
