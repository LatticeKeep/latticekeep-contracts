use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VerifierError {
    InvalidContextLength = 1001,
    NotInitialized = 1002,
    InvalidKeyDataLength = 1003,
    MalformedSignatureData = 1004,
    InvalidKeyOrSignatureLength = 1005,
}
