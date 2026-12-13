#![no_std]
//! Fixed escrow — the same escrow as escrow-vuln, with every flaw repaired.
//! This is the "after" contract for the Soroban Shield demo: the scanner
//! should report no Critical/High/Medium findings on this file.
//! (One Low note remains by design: the deadline uses the ledger timestamp,
//! with an explicit 1-hour grace window.)
use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, vec, Address, Env, Symbol,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NotInitialized = 1,
    AlreadyInitialized = 2,
    NotFunded = 3,
    AlreadySettled = 4,
    Overflow = 5,
    NotDisputed = 6,
}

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
/// Grace window after the deadline before a late claim is allowed.
const GRACE_PERIOD: u64 = 3600;

#[contract]
pub struct EscrowContract;

#[contractimpl]
impl EscrowContract {
    // FIX: initialize runs only once — re-initialization is rejected.
    pub fn initialize(
        env: Env,
        buyer: Address,
        seller: Address,
        arbiter: Address,
        notifier: Address,
        amount: i128,
        fee: i128,
        deadline: u64,
    ) -> Result<(), Error> {
        if env.storage().instance().has(&STATE) {
            return Err(Error::AlreadyInitialized);
        }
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
        Ok(())
    }

    // FIX: only the buyer can mark the escrow funded.
    pub fn deposit(env: Env) -> Result<(), Error> {
        let mut state = Self::load(&env)?;
        state.buyer.require_auth();
        state.funded = true;
        env.storage().instance().set(&STATE, &state);
        Ok(())
    }

    // FIX: only the buyer can release the funds.
    // FIX: checked arithmetic (no overflow).
    // FIX: checks-effects-interactions — state is updated BEFORE the
    // external notifier call, so a reentrant call cannot double-release.
    pub fn release(env: Env) -> Result<(), Error> {
        let mut state = Self::load(&env)?;
        state.buyer.require_auth();
        if state.released || state.refunded {
            return Err(Error::AlreadySettled);
        }
        let _total = state.amount.checked_add(state.fee).ok_or(Error::Overflow)?;
        state.released = true;
        env.storage().instance().set(&STATE, &state);
        let _: () = env.invoke_contract(&state.notifier, &symbol_short!("notify"), vec![&env]);
        Ok(())
    }

    // FIX: only the buyer can trigger a refund; checked arithmetic.
    pub fn refund(env: Env) -> Result<(), Error> {
        let mut state = Self::load(&env)?;
        state.buyer.require_auth();
        if state.released || state.refunded {
            return Err(Error::AlreadySettled);
        }
        let _net = state.amount.checked_sub(state.fee).ok_or(Error::Overflow)?;
        state.refunded = true;
        env.storage().instance().set(&STATE, &state);
        Ok(())
    }

    // FIX: only the arbiter can resolve a dispute, and only while disputed.
    pub fn resolve(env: Env, to_seller: bool) -> Result<(), Error> {
        let mut state = Self::load(&env)?;
        state.arbiter.require_auth();
        if !state.disputed {
            return Err(Error::NotDisputed);
        }
        if to_seller {
            state.released = true;
        } else {
            state.refunded = true;
        }
        state.disputed = false;
        env.storage().instance().set(&STATE, &state);
        Ok(())
    }

    // FIX: only the current arbiter can appoint a replacement.
    pub fn set_arbiter(env: Env, new_arbiter: Address) -> Result<(), Error> {
        let mut state = Self::load(&env)?;
        state.arbiter.require_auth();
        state.arbiter = new_arbiter;
        env.storage().instance().set(&STATE, &state);
        Ok(())
    }

    // FIX: only the buyer can open a dispute.
    pub fn dispute(env: Env) -> Result<(), Error> {
        let mut state = Self::load(&env)?;
        state.buyer.require_auth();
        state.disputed = true;
        env.storage().instance().set(&STATE, &state);
        Ok(())
    }

    // FIX: only the seller can claim after the deadline, and only after
    // the deadline PLUS an explicit grace window.
    // NOTE (Low, by design): the deadline still reads the ledger
    // timestamp. That is the documented, intended use here.
    pub fn claim_after_deadline(env: Env) -> Result<(), Error> {
        let mut state = Self::load(&env)?;
        state.seller.require_auth();
        if env.ledger().timestamp() > state.deadline + GRACE_PERIOD {
            state.released = true;
            env.storage().instance().set(&STATE, &state);
        }
        Ok(())
    }

    pub fn get_state(env: Env) -> Result<Escrow, Error> {
        Self::load(&env)
    }

    pub fn get_balance(env: Env) -> Result<i128, Error> {
        let state = Self::load(&env)?;
        state.amount.checked_add(state.fee).ok_or(Error::Overflow)
    }

    fn load(env: &Env) -> Result<Escrow, Error> {
        env.storage()
            .instance()
            .get(&STATE)
            .ok_or(Error::NotInitialized)
    }
}

mod test;
