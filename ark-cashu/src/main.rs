//! ark-cashu: a minimal Cashu wallet over the `arkoor` custom payment method.
//!
//!   ark-cashu <dir> <mint-url> mint <sats> --pay <cmd>   mint quote, run `<cmd> <ark-address> <sats>`, wait, mint
//!   ark-cashu <dir> <mint-url> balance
//!   ark-cashu <dir> <mint-url> melt <ark-address> <sats>  melt quote + melt
//!
//! One JSON object on stdout. The wallet seed and database live in <dir>.
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use cdk::nuts::{CurrencyUnit, PaymentMethod};
use cdk::wallet::Wallet;
use cdk::Amount;
use serde_json::json;

const METHOD: &str = "arkoor";

#[tokio::main]
async fn main() {
	match run().await {
		Ok(v) => println!("{v}"),
		Err(e) => {
			println!("{}", json!({"error": format!("{e:#}")}));
			std::process::exit(3);
		}
	}
}

async fn run() -> Result<serde_json::Value> {
	let a: Vec<String> = std::env::args().collect();
	if a.len() < 4 {
		bail!("usage: ark-cashu <dir> <mint-url> mint <sats> --pay <cmd> | balance | melt <ark-address> <sats>");
	}
	let dir = std::path::PathBuf::from(&a[1]);
	std::fs::create_dir_all(&dir)?;
	let seed_file = dir.join("seed.hex");
	let seed: [u8; 64] = if seed_file.exists() {
		hex::decode(std::fs::read_to_string(&seed_file)?.trim())?.try_into().map_err(|_| anyhow::anyhow!("seed length"))?
	} else {
		let s: [u8; 64] = rand::random();
		std::fs::write(&seed_file, hex::encode(s))?;
		s
	};
	let db = cdk_sqlite::wallet::WalletSqliteDatabase::new(dir.join("wallet.sqlite")).await?;
	let wallet = Wallet::new(&a[2], CurrencyUnit::Sat, Arc::new(db), seed, None)?;
	let method = PaymentMethod::Custom(METHOD.into());
	match a[3].as_str() {
		"balance" => Ok(json!({"balance_sat": u64::from(wallet.total_balance().await?)})),
		"mint" => {
			let sats: u64 = a.get(4).context("sats")?.parse()?;
			let pay = a.iter().position(|x| x == "--pay").and_then(|i| a.get(i + 1)).context("--pay <cmd>")?;
			let quote = wallet.mint_quote(method, Some(Amount::from(sats)), None, None).await?;
			eprintln!("ark-cashu: mint quote {} pays {}", quote.id, quote.request);
			let st = tokio::process::Command::new(pay).arg(&quote.request).arg(sats.to_string()).status().await?;
			if !st.success() {
				// the mint decides whether the quote is paid; keep waiting
				eprintln!("ark-cashu: pay command exited {st}; waiting for the mint anyway");
			}
			let proofs = wallet.wait_and_mint_quote(quote.clone(), Default::default(), Default::default(), Duration::from_secs(180)).await?;
			let minted: u64 = proofs.iter().map(|p| u64::from(p.amount)).sum();
			Ok(json!({"quote": quote.id, "ark_address": quote.request, "minted_sat": minted, "balance_sat": u64::from(wallet.total_balance().await?)}))
		}
		"melt" => {
			let addr = a.get(4).context("ark address")?;
			let sats: u64 = a.get(5).context("sats")?.parse()?;
			let quote = wallet.melt_quote(method, addr, None, Some(json!({"amount_sat": sats}).to_string())).await?;
			eprintln!("ark-cashu: melt quote {} for {} sat (fee reserve {})", quote.id, quote.amount, quote.fee_reserve);
			let prepared = wallet.prepare_melt(&quote.id, std::collections::HashMap::new()).await?;
			let done = prepared.confirm().await?;
			Ok(json!({"quote": quote.id, "state": format!("{:?}", done.state()), "amount_sat": u64::from(done.amount()),
				"fee_paid_sat": u64::from(done.fee_paid()), "balance_sat": u64::from(wallet.total_balance().await?)}))
		}
		c => bail!("unknown command {c}"),
	}
}
