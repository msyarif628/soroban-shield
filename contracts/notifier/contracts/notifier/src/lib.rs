#![no_std]
//! Notifier — a minimal helper contract for the Soroban Shield demo.
//! The escrow contracts call `notify()` as an external cross-contract call.
//! In the vulnerable escrow the call happens BEFORE the state update
//! (reentrancy pattern); in the fixed escrow it happens AFTER.
use soroban_sdk::{contract, contractimpl, symbol_short, Env, Symbol};

const COUNT: Symbol = symbol_short!("COUNT");

#[contract]
pub struct NotifierContract;

#[contractimpl]
impl NotifierContract {
    pub fn notify(env: Env) {
        let count: u32 = env.storage().instance().get(&COUNT).unwrap_or(0);
        env.storage().instance().set(&COUNT, &(count + 1));
    }

    pub fn count(env: Env) -> u32 {
        env.storage().instance().get(&COUNT).unwrap_or(0)
    }
}

mod test;
