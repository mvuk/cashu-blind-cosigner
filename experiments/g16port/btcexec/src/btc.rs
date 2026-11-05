// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bitcoin jet environment: libsimplicity's C Bitcoin application (btc/Csrc).
//!
//! Glue adapted from lane simplicity-engine's `wasm-btc-evaluator` (2026-10-17):
//! the same raw-transaction marshalling, plus the VTXO's internal key in the
//! control block and the `SMPL` envelope. The C library does everything else:
//! decode, type inference, static cost and memory bounds, the CMR check
//! against the tap environment's script CMR, anti-DoS (pruning) checks, and
//! the Bit Machine with the native Bitcoin jets. Nothing here is shimmed:
//! every jet sees the real Bitcoin transaction.

use crate::{decode_envelope, Error, Prevout};
use bitcoin::{consensus::Decodable, hashes::Hash};
use std::alloc::{alloc, dealloc, Layout};
use std::os::raw::{c_int, c_uchar, c_void};

/// Static budget for one evaluation, in weight units (the C API's unit).
/// Equal to [`crate::COST_CEILING_MWU`] / 1000.
pub const BUDGET_WU: i64 = (crate::COST_CEILING_MWU / 1000) as i64;

#[repr(C)] struct Buf { buf: *const c_uchar, len: u32 }
#[repr(C)] struct Out { value: u64, spk: Buf }
#[repr(C)] struct In { annex: *const Buf, prev_txid: *const c_uchar, txo: Out, script_sig: Buf, prev_ix: u32, sequence: u32 }
#[repr(C)] struct RawTx { txid: *const c_uchar, input: *const In, output: *const Out, n_in: u32, n_out: u32, version: u32, lock_time: u32 }
#[repr(C)] struct RawTap { control_block: *const c_uchar, script_cmr: *const c_uchar, path_len: c_uchar }

extern "C" {
    fn simplicity_bitcoin_mallocTransaction(raw: *const RawTx) -> *mut c_void;
    fn simplicity_bitcoin_freeTransaction(tx: *mut c_void);
    fn simplicity_bitcoin_mallocTapEnv(raw: *const RawTap) -> *mut c_void;
    fn simplicity_bitcoin_freeTapEnv(e: *mut c_void);
    fn simplicity_bitcoin_execSimplicity(
        err: *mut c_int, ihr: *mut c_uchar, tx: *const c_void, ix: u32, tap: *const c_void,
        min_cost: i64, budget: i64, amr: *const c_uchar,
        prog: *const c_uchar, pl: usize, wit: *const c_uchar, wl: usize,
    ) -> bool;
}

// libsimplicity allocator hooks (btc/Csrc/simplicity_alloc.h). Size-prefixed
// so free() knows the layout.
#[no_mangle]
pub extern "C" fn rust_malloc(n: usize) -> *mut c_void {
    unsafe {
        let Ok(l) = Layout::from_size_align(n + 16, 16) else { return std::ptr::null_mut() };
        let p = alloc(l);
        if p.is_null() { return p as _; }
        *(p as *mut usize) = n + 16;
        p.add(16) as _
    }
}
#[no_mangle]
pub extern "C" fn rust_calloc(a: usize, b: usize) -> *mut c_void {
    let n = a.saturating_mul(b);
    let p = rust_malloc(n);
    if !p.is_null() { unsafe { std::ptr::write_bytes(p as *mut u8, 0, n) } }
    p
}
#[no_mangle]
pub extern "C" fn rust_free(p: *mut c_void) {
    if p.is_null() { return; }
    unsafe {
        let base = (p as *mut u8).sub(16);
        let n = *(base as *mut usize);
        dealloc(base, Layout::from_size_align(n, 16).unwrap())
    }
}

/// libsimplicity error code → our verdict.
pub fn verdict(err: c_int) -> Result<(), Error> {
    match err {
        0 => Ok(()),
        -32 => Err(Error::Rejected("redeem program CMR != committed CMR (SIMPLICITY_ERR_CMR)".into())),
        -38 => Err(Error::Rejected("a jet failed (assertion/verify) (SIMPLICITY_ERR_EXEC_JET)".into())),
        -40 => Err(Error::Rejected("assertion failed / hidden branch reached (SIMPLICITY_ERR_EXEC_ASSERT)".into())),
        -42 => Err(Error::Rejected("program not pruned for this transaction (SIMPLICITY_ERR_ANTIDOS)".into())),
        -34 | -36 | -48 => Err(Error::OverBudget(format!("libsimplicity error {err}"))),
        e => Err(Error::Malformed(format!("libsimplicity error {e}"))),
    }
}

/// Bitcoin-environment evaluation. Same contract as `crate::evaluate_view`
/// (minus the genesis separator, which the Bitcoin env does not have).
pub fn evaluate_view_btc(
    commitment: &[u8; 32],
    tx: &[u8],
    prevouts: &[Prevout],
    ix: u32,
    internal_key: [u8; 32],
    witness: &[u8],
) -> Result<(), Error> {
    let (prog, wit) = decode_envelope(witness)?;
    verdict(exec(commitment, tx, prevouts, ix, internal_key, prog, wit, 0, BUDGET_WU)?)
}

/// The static cost bound of the program an envelope presents, in
/// milliweight, rounded **up** to a whole weight unit (the C API's
/// resolution). Never executes the program.
///
/// libsimplicity checks the bound against the half-open interval
/// `(min_cost, budget]` (in WU) right after type inference and before
/// execution. Asking with `min_cost == budget == m` makes that interval
/// empty, so the answer is always `OVERWEIGHT` (bound <= m) or
/// `EXEC_BUDGET` (bound > m), and a binary search over m finds the bound.
/// Any other error (bad envelope, CMR mismatch) comes back as the error.
pub fn cost_bound_btc(commitment: &[u8; 32], witness: &[u8]) -> Result<u64, Error> {
    let (prog, wit) = decode_envelope(witness)?;
    // Any well-formed one-input transaction will do: nothing executes.
    let tx = bitcoin::consensus::serialize(&bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn::default()],
        output: vec![bitcoin::TxOut::NULL],
    });
    let prevouts = [(0u64, Vec::new())];
    let probe = |m: i64| -> Result<bool, Error> {
        match exec(commitment, &tx, &prevouts, 0, [0x79; 32], prog, wit, m, m)? {
            -48 => Ok(true),   // SIMPLICITY_ERR_OVERWEIGHT: bound <= m WU
            -34 => Ok(false),  // SIMPLICITY_ERR_EXEC_BUDGET: bound > m WU
            e => verdict(e).map(|()| unreachable!("an empty cost interval cannot accept")),
        }
    };
    const BUDGET_MAX_WU: i64 = 4_000_050; // libsimplicity's BUDGET_MAX
    if !probe(BUDGET_MAX_WU)? {
        return Err(Error::OverBudget(format!("cost bound above {BUDGET_MAX_WU} WU")));
    }
    let (mut lo, mut hi) = (0i64, BUDGET_MAX_WU); // bound in (lo, hi] WU
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if probe(mid)? { hi = mid } else { lo = mid }
    }
    Ok(hi as u64 * 1000)
}

/// Run `simplicity_bitcoin_execSimplicity` on raw program and witness
/// bytes; returns libsimplicity's error code (0 = accept).
#[allow(clippy::too_many_arguments)]
pub fn exec(
    commitment: &[u8; 32],
    tx: &[u8],
    prevouts: &[Prevout],
    ix: u32,
    internal_key: [u8; 32],
    prog: &[u8],
    wit: &[u8],
    min_cost_wu: i64,
    budget_wu: i64,
) -> Result<c_int, Error> {
    let tx = bitcoin::Transaction::consensus_decode(&mut &tx[..])
        .map_err(|e| Error::Malformed(format!("transaction: {e}")))?;
    if prevouts.len() != tx.input.len() {
        return Err(Error::Malformed(format!("{} prevouts for {} inputs", prevouts.len(), tx.input.len())));
    }
    if ix as usize >= tx.input.len() {
        return Err(Error::Malformed(format!("input index {ix} out of range")));
    }
    if !(0 <= min_cost_wu && min_cost_wu <= budget_wu) {
        return Err(Error::Malformed("cost interval".into()));
    }
    let txid = tx.compute_txid().to_byte_array();
    let prev_txids: Vec<[u8; 32]> = tx.input.iter().map(|i| i.previous_output.txid.to_byte_array()).collect();
    let ins: Vec<In> = tx.input.iter().enumerate().map(|(n, i)| In {
        annex: std::ptr::null(),
        prev_txid: prev_txids[n].as_ptr(),
        txo: Out { value: prevouts[n].0, spk: Buf { buf: prevouts[n].1.as_ptr(), len: prevouts[n].1.len() as u32 } },
        script_sig: Buf { buf: i.script_sig.as_bytes().as_ptr(), len: i.script_sig.len() as u32 },
        prev_ix: i.previous_output.vout,
        sequence: i.sequence.0,
    }).collect();
    let outs: Vec<Out> = tx.output.iter().map(|t| Out {
        value: t.value.to_sat(),
        spk: Buf { buf: t.script_pubkey.as_bytes().as_ptr(), len: t.script_pubkey.len() as u32 },
    }).collect();
    let raw = RawTx {
        txid: txid.as_ptr(), input: ins.as_ptr(), output: outs.as_ptr(),
        n_in: ins.len() as u32, n_out: outs.len() as u32,
        version: tx.version.0 as u32, lock_time: tx.lock_time.to_consensus_u32(),
    };
    // Tap env: Simplicity leaf version 0xbe, the VTXO's internal key, no path;
    // script CMR = the committed program, which the C exec checks.
    let mut cb = [0u8; 33];
    cb[0] = 0xbe;
    cb[1..].copy_from_slice(&internal_key);
    let tap = RawTap { control_block: cb.as_ptr(), script_cmr: commitment.as_ptr(), path_len: 0 };
    unsafe {
        let t = simplicity_bitcoin_mallocTransaction(&raw);
        let e = simplicity_bitcoin_mallocTapEnv(&tap);
        if t.is_null() || e.is_null() {
            if !t.is_null() { simplicity_bitcoin_freeTransaction(t) }
            if !e.is_null() { simplicity_bitcoin_freeTapEnv(e) }
            return Err(Error::Malformed("libsimplicity malloc failed".into()));
        }
        let mut err: c_int = 0;
        let mut ihr = [0u8; 32];
        let ok = simplicity_bitcoin_execSimplicity(
            &mut err, ihr.as_mut_ptr(), t, ix, e, min_cost_wu, budget_wu, std::ptr::null(),
            prog.as_ptr(), prog.len(), wit.as_ptr(), wit.len(),
        );
        simplicity_bitcoin_freeTransaction(t);
        simplicity_bitcoin_freeTapEnv(e);
        if !ok {
            return Err(Error::Malformed("libsimplicity malloc failed".into()));
        }
        Ok(err)
    }
}
