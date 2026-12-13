#![no_std]
//! Vulnerable escrow — intentionally flawed, for Soroban Shield demo purposes.
//! DO NOT use this contract with real funds. Every flaw below is deliberate
//! and is flagged by the Soroban Shield scanner (see shield/ in the repo).
use soroban_sdk::{contract, contractimpl, contracttype, symbol_short, vec, Address, Env, Symbol};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Escrow {
    pub buyer: Address,
    pub seller: Address,
    pub arbiter: Address,
    pub notifier: Address,
    pub amount: i128,
    pub fee: i128,
    pub deadline: u64,
    pub funded: bool,
    pub released: bool,
    pub refunded: bool,
    pub disputed: bool,
}

const STATE: Symbol = symbol_short!("ESCROW");

#[contract]
pub struct EscrowContract;

#[contractimpl]
impl EscrowContract {
    // FLAW: no check that initialize runs only once — anyone can
    // re-initialize and overwrite buyer/seller/arbiter/amount.
    pub fn initialize(
        env: Env,
        buyer: Address,
        seller: Address,
        arbiter: Address,
        notifier: Address,
        amount: i128,
        fee: i128,
        deadline: u64,
    ) {
        let state = Escrow {
            buyer,
            seller,
            arbiter,
            notifier,
            amount,
            fee,
            deadline,
            funded: false,
            released: false,
            refunded: false,
            disputed: false,
        };
        env.storage().instance().set(&STATE, &state);
    }

    // FLAW: anyone can mark the escrow funded — no buyer authorization.
    pub fn deposit(env: Env) {
        let mut state: Escrow = env.storage().instance().get(&STATE).unwrap();
        state.funded = true;
        env.storage().instance().set(&STATE, &state);
    }

    // FLAW: anyone can release the funds — no require_auth at all.
    // FLAW: external call (notifier) happens BEFORE the state update.
    // FLAW: unchecked arithmetic on amount + fee.
    pub fn release(env: Env) {
        let mut state: Escrow = env.storage().instance().get(&STATE).unwrap();
        let total = state.amount + state.fee;
        // External call before state update (reentrancy pattern).
        let _: () = env.invoke_contract(&state.notifier, &symbol_short!("notify"), vec![&env]);
        state.released = true;
        env.storage().instance().set(&STATE, &state);
        let _ = total;
    }

    // FLAW: anyone can trigger a refund — no require_auth.
    // FLAW: unchecked arithmetic on amount - fee.
    pub fn refund(env: Env) {
        let mut state: Escrow = env.storage().instance().get(&STATE).unwrap();
        let _net = state.amount - state.fee;
        state.refunded = true;
        env.storage().instance().set(&STATE, &state);
    }

    // FLAW: anyone can resolve a dispute — no arbiter authorization.
    pub fn resolve(env: Env, to_seller: bool) {
        let mut state: Escrow = env.storage().instance().get(&STATE).unwrap();
        if to_seller {
            state.released = true;
        } else {
            state.refunded = true;
        }
        state.disputed = false;
        env.storage().instance().set(&STATE, &state);
    }

    // FLAW: anyone can replace the arbiter — no authorization.
    pub fn set_arbiter(env: Env, new_arbiter: Address) {
        let mut state: Escrow = env.storage().instance().get(&STATE).unwrap();
        state.arbiter = new_arbiter;
        env.storage().instance().set(&STATE, &state);
    }

    // FLAW: anyone can open a dispute — no authorization.
    pub fn dispute(env: Env) {
        let mut state: Escrow = env.storage().instance().get(&STATE).unwrap();
        state.disputed = true;
        env.storage().instance().set(&STATE, &state);
    }

    // FLAW: deadline enforced with a raw ledger timestamp, no grace window.
    // FLAW: no authorization — anyone can claim after the deadline.
    pub fn claim_after_deadline(env: Env) {
        let mut state: Escrow = env.storage().instance().get(&STATE).unwrap();
        if env.ledger().timestamp() > state.deadline {
            state.released = true;
            env.storage().instance().set(&STATE, &state);
        }
    }

    pub fn get_state(env: Env) -> Escrow {
        env.storage().instance().get(&STATE).unwrap()
    }

    pub fn get_balance(env: Env) -> i128 {
        let state: Escrow = env.storage().instance().get(&STATE).unwrap();
        state.amount + state.fee
    }
}

mod test;
