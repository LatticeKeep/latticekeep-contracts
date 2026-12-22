#![no_std]

use soroban_sdk::contract;

pub mod errors;
pub mod events;
pub mod policy;
pub mod storage;
pub mod types;

#[contract]
pub struct HybridVault;
