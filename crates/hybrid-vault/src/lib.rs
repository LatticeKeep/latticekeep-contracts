#![no_std]

use soroban_sdk::contract;

pub mod auth;
pub mod errors;
pub mod events;
pub mod governance;
pub mod policy;
pub mod recovery;
pub mod storage;
pub mod types;

#[contract]
pub struct HybridVault;
