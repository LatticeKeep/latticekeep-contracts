use soroban_sdk::{contractevent, Bytes};

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierInitialized {
    pub context: Bytes,
}
