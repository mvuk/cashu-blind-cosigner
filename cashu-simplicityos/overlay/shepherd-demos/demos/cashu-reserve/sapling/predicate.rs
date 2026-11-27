// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! SaplingOS 🌱 program for `cashu-reserve` (cashu-simplicityos): a Cashu
//! mint's reserve as one RECUR coin. The same rules as the SimplicityOS 🌸
//! program (simplicity-runner/src/demos/cashu_reserve.rs), forked from
//! custody-policy's SaplingOS program. The change after a melt or a sweep
//! continues under the same module with the carried velocity state (RECUR,
//! derived in-guest).
//!
//! Parameters: RECUR header, policy:bytes, state (16 bytes):
//!   melted_in_window:u64 window_start:u64
//! policy = mint_id[32] Q[32] Op[32] L[32] K[32]
//!   melt_cap velocity_cap window_len liab_max_age (u64 each)
//!   cold_vault:bytes
//!
//! Witness: self record, expiry:u32, kind:u8, K clock (t:u64 sig), then
//!   1 MELT   qid[32] Q-sig over tagged('CashuReserve/melt/v1',
//!            mint_id || sha256(view) || qid), x <= melt_cap
//!   2 SWEEP  Op-sig over tagged('CashuReserve/sweep/v1', mint_id || sha256(view)),
//!            liab:u64 lt:u64 L-sig over tagged('CashuReserve/liabilities/v1',
//!            mint_id || u64le(liab) || u64le(lt)); dest = cold_vault,
//!            now <= lt + liab_max_age, liab <= bal - x
//!   5 RENEW  same value, same script
//! Both MELT and SWEEP: outputs = [(x, dest), (bal - x, next state)],
//! 0 < x < bal, the window rolls when now >= start + window_len, and the
//! melted amount in the window stays <= velocity_cap.
#![no_std]

#[path = "../../../sapling-runner/guest/common.rs"]
mod common;
use common::*;

#[no_mangle]
pub extern "C" fn sapio_evaluate_v2(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32, g: u32, h: u32) -> i32 {
    evaluate([a, b, c, d, e, f, g, h], run)
}

fn run(args: Arguments<'_>) -> Option<bool> {
    let params = args.parameters;
    let mut p = Reader::new(params);
    let recur = Recur::read(&mut p)?;
    let policy = p.bytes()?;
    let spent = p.u64()?;
    let window_start = p.u64()?;
    if !p.is_finished() {
        return None;
    }
    let mut q = Reader::new(policy);
    let mint = q.array::<32>()?;
    let quote_key = q.array::<32>()?;
    let operator = q.array::<32>()?;
    let attestor = q.array::<32>()?;
    let clock = q.array::<32>()?;
    let melt_cap = q.u64()?;
    let velocity_cap = q.u64()?;
    let window_len = q.u64()?;
    let liab_max_age = q.u64()?;
    let cold_vault = q.bytes()?;
    if !q.is_finished() {
        return None;
    }
    let server_x: &[u8; 32] = recur.server[1..].try_into().ok()?;
    let view = View::parse(args.view)?;
    let mut w = Reader::new(args.witness);
    let (_e, kind) = match header(&view, server_x, &mut w)? {
        Err(approved) => return Some(approved),
        Ok(h) => h,
    };
    if kind == 5 {
        let ok = renews(&view);
        return if w.is_finished() { Some(ok) } else { None };
    }
    if view.n_in != 1 {
        return Some(false);
    }
    let bal = view.input().value;
    let view_hash = sha(view.raw)?;
    let (now, clock_ok) = clock_record(&mut w, clock)?;
    let mut buf = [Out { value: 0, spk: &[] }; MAX_OUTPUTS];
    let outs = view.payload(&mut buf)?;
    let rule_ok = match kind {
        1 => {
            let qid = w.array::<32>()?;
            let quote_ok = signed(&mut w, quote_key, b"CashuReserve/melt/v1", &[mint, &view_hash, qid])?;
            quote_ok && outs.len() == 2 && outs[0].value <= melt_cap
        }
        2 => {
            let op_ok = signed(&mut w, operator, b"CashuReserve/sweep/v1", &[mint, &view_hash])?;
            let liab = w.u64()?;
            let lt = w.u64()?;
            let liab_ok = signed(&mut w, attestor, b"CashuReserve/liabilities/v1", &[mint, &liab.to_le_bytes(), &lt.to_le_bytes()])?;
            op_ok && liab_ok && outs.len() == 2
                && outs[0].spk == cold_vault
                && now <= lt.saturating_add(liab_max_age)
                && liab <= bal.saturating_sub(outs[0].value)
        }
        _ => return None,
    };
    if !w.is_finished() {
        return None;
    }
    if !(rule_ok && clock_ok) {
        return Some(false);
    }
    // Common to both paths: the amount, the velocity window and the successor.
    let x = outs[0].value;
    let (new_spent, new_start) = if now >= window_start.saturating_add(window_len) { (x, now) } else { (spent.checked_add(x)?, window_start) };
    let mut state = [0u8; 16];
    state[..8].copy_from_slice(&new_spent.to_le_bytes());
    state[8..].copy_from_slice(&new_start.to_le_bytes());
    Some(x > 0 && x < bal && new_spent <= velocity_cap && outs[1].value == bal - x && {
        let g = fast::table(&fast::G);
        recur.pays_state_fast(&g, params, &state, None, outs[1].spk)
    })
}
