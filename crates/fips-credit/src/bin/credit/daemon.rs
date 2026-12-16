use fips_core::{Config, FipsEndpoint, Identity, PeerIdentity, config::resolve_identity};
use fips_credit::service::RelayCredit;
use fips_credit_link::{
    AutoCashout, CreditLink, InvoiceQuote, LinkPolicy,
    wallet::{ConnectedWallet, detect_wallet},
};
use peer_payments::{
    Account, AccountStore, Book, Buyer, Keypair, Limits, SpendingLimits, TrialPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::{BufRead, Write},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    fips_config: PathBuf,
    state_dir: PathBuf,
    price_sat: u64,
    per_bytes: u64,
    #[serde(default)]
    trust: Vec<String>,
    #[serde(default)]
    seller: Limits,
    #[serde(default)]
    buyer: SpendingLimits,
    trial: Option<TrialPolicy>,
    #[serde(default)]
    routing: LinkPolicy,
    receive_wallet_rpc: Option<PathBuf>,
    auto_cashout: Option<AutoCashout>,
}
#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Balance,
    Quote {
        invoice: String,
    },
    Confirm {
        invoice: String,
        quote: InvoiceQuote,
        cashout: bool,
    },
    Status {
        hash: String,
        cashout: bool,
    },
    Offer {
        peer: String,
    },
    Buy {
        peer: String,
        destination: String,
        bytes: u64,
        max_sat: u64,
    },
    Reopen {
        id: String,
    },
    Close {
        id: String,
    },
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn priv_dir(path: &Path, create: bool) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("state_dir must be absolute".into());
    }
    if create && !path.exists() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(err)?
    }
    let md = std::fs::symlink_metadata(path).map_err(err)?;
    if !md.is_dir() || md.mode() & 0o077 != 0 || md.uid() != rustix::process::geteuid().as_raw() {
        return Err(
            "state_dir must be a private directory (0700) owned by the current user".into(),
        );
    }
    Ok(())
}
fn identity(cfg: &Settings) -> Result<(Config, Keypair, PeerIdentity), String> {
    let mut native = Config::load_file(&cfg.fips_config).map_err(err)?;
    if !native.node.identity.persistent && !native.has_identity() {
        return Err("configure a persistent FIPS identity for the wallet".into());
    }
    let resolved =
        resolve_identity(&native, std::slice::from_ref(&cfg.fips_config)).map_err(err)?;
    let id = Identity::from_secret_str(&resolved.nsec).map_err(err)?;
    let key =
        Keypair::from_seckey_slice(&secp256k1::Secp256k1::new(), &id.keypair().secret_bytes())
            .map_err(err)?;
    native.node.identity.nsec = Some(resolved.nsec);
    Ok((native, key, PeerIdentity::from_pubkey(id.pubkey())))
}
async fn execute(
    cmd: Command,
    app: &RelayCredit,
    link: &CreditLink,
    receive: Option<&Path>,
) -> Result<Value, String> {
    match cmd {
        Command::Balance => {
            let s = app.store.try_lock().map_err(|_| "credit account busy")?;
            let claims: Vec<_> = s
                .book()
                .available_claims()
                .map(|(a, n)| json!({"peer":a.payer,"agreement":a.id,"available_sat":n}))
                .collect();
            let owed: Vec<_> = s
                .book()
                .available_debts()
                .map(|(a, n)| json!({"peer":a.provider,"agreement":a.id,"owed_sat":n}))
                .collect();
            let revenue = s.book().conversion_earnings().map_err(err)?;
            Ok(
                json!({"earned_credit":claims,"owed":owed,"forwarding_fee_sat":revenue.forwarding_fee_sat,"payout_fee_sat":revenue.terminal_fee_sat,"lightning_fee_msat":revenue.network_fee_msat}),
            )
        }
        Command::Quote { invoice } => {
            serde_json::to_value(link.quote_invoice(&invoice).await?).map_err(err)
        }
        Command::Confirm {
            invoice,
            quote,
            cashout,
        } => {
            let state = if cashout {
                link.confirm_cashout(
                    &invoice,
                    &quote,
                    receive.ok_or("configure receive_wallet_rpc for verified cash out")?,
                )
                .await?
            } else {
                link.confirm_invoice(&invoice, &quote).await?
            };
            Ok(json!({"state":state,"payment_hash":quote.payment_hash}))
        }
        Command::Status { hash, cashout } => {
            let state = if cashout {
                link.resume_cashout(&hash, receive.ok_or("receiving wallet unavailable")?)
                    .await?
            } else {
                link.resume_invoice(&hash).await?
            };
            Ok(json!({"state":state,"payment_hash":hash}))
        }
        Command::Offer { peer } => {
            link.offer_payout(
                &PeerIdentity::from_npub(&peer)
                    .map_err(err)?
                    .pubkey()
                    .to_string(),
            )
            .await?;
            Ok(json!("offered"))
        }
        Command::Buy {
            peer,
            destination,
            bytes,
            max_sat,
        } => Ok(
            json!({"agreement":app.buy(link,PeerIdentity::from_npub(&peer).map_err(err)?,*PeerIdentity::from_npub(&destination).map_err(err)?.node_addr(),bytes,max_sat).await?}),
        ),
        Command::Reopen { id } => {
            app.retry_open(link, &id).await?;
            Ok(json!("open"))
        }
        Command::Close { id } => Ok(json!({"earned_sat":app.close(link,&id).await?})),
    }
}
// Length-delimited local IPC; bounded before allocation on both sides.
async fn read<T: serde::de::DeserializeOwned>(s: &mut UnixStream) -> Result<T, String> {
    let n = s.read_u32().await.map_err(err)? as usize;
    if n > 64 * 1024 {
        return Err("wallet message too large".into());
    }
    let mut buf = vec![0; n];
    s.read_exact(&mut buf).await.map_err(err)?;
    serde_json::from_slice(&buf).map_err(err)
}
async fn write<T: Serialize>(s: &mut UnixStream, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(err)?;
    if bytes.len() > 64 * 1024 {
        return Err("wallet response too large".into());
    }
    s.write_u32(bytes.len() as u32).await.map_err(err)?;
    s.write_all(&bytes).await.map_err(err)
}
async fn call(socket: &Path, cmd: &Command) -> Result<Value, String> {
    let mut conn = UnixStream::connect(socket).await.map_err(err)?;
    write(&mut conn, cmd).await?;
    read::<Result<Value, String>>(&mut conn).await?
}
async fn serve(cfg: Settings) -> Result<(), String> {
    let (native, key, peer) = identity(&cfg)?;
    let db = cfg.state_dir.join("credit.db");
    let mut store = AccountStore::open(&db, &peer.pubkey().to_string()).map_err(err)?;
    if store.book().seller().trial_policy() != cfg.trial {
        store
            .transact(|a| a.set_trial_policy(cfg.trial))
            .map_err(err)?;
    }
    let store = Arc::new(Mutex::new(store));
    let app = Arc::new(RelayCredit::new(
        store.clone(),
        key,
        &peer,
        cfg.price_sat,
        cfg.per_bytes,
    )?);
    let endpoint = Arc::new(
        FipsEndpoint::builder()
            .config(native)
            .forwarding_policy(app.policy.clone())
            .originated_session_observer(app.sent.clone())
            .bind()
            .await
            .map_err(err)?,
    );
    let link =
        CreditLink::bind(endpoint.clone(), store, key, cfg.routing, Some(app.clone())).await?;
    let saved = cfg.state_dir.join("receiving-node.json");
    let selected: Option<ConnectedWallet> = match std::fs::File::open(saved) {
        Ok(f) => Some(serde_json::from_reader(f).map_err(err)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(err(e)),
    };
    let receive = cfg
        .receive_wallet_rpc
        .or_else(|| selected.as_ref().map(|n| n.rpc_socket.clone()));
    let auto = if let Some(policy) = cfg.auto_cashout {
        let path = receive
            .clone()
            .ok_or("connect your receiving wallet before enabling automatic withdrawals")?;
        let actual = tokio::task::spawn_blocking(move || detect_wallet(Some(&path)))
            .await
            .map_err(err)??;
        if selected
            .as_ref()
            .is_some_and(|s| s.network != actual.network || s.node_id != actual.node_id)
        {
            return Err("saved receiving node identity has changed".into());
        }
        Some(link.start_auto_cashout(actual.rpc_socket, policy)?)
    } else {
        None
    };
    let socket = cfg.state_dir.join("wallet.sock");
    // The open journal exclusively owns this private directory's wallet socket.
    if let Ok(md) = std::fs::symlink_metadata(&socket) {
        if !md.file_type().is_socket() {
            return Err("unexpected wallet socket path".into());
        }
        std::fs::remove_file(&socket).map_err(err)?;
    }
    let listener = UnixListener::bind(&socket).map_err(err)?;
    let limit = Arc::new(tokio::sync::Semaphore::new(8));
    let netting = tokio::spawn({
        let app = app.clone();
        let link = link.clone();
        let endpoint = endpoint.clone();
        async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                if let Ok(peers) = endpoint.peers().await {
                    let connected = peers
                        .into_iter()
                        .filter(|p| p.connected)
                        .filter_map(|p| {
                            PeerIdentity::from_npub(&p.npub)
                                .ok()
                                .map(|id| id.pubkey().to_string())
                        })
                        .collect::<Vec<_>>();
                    let _ = app.net_connected(&link, &connected).await;
                }
            }
        }
    });
    let mut terminate =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(err)?;
    loop {
        let mut stream = tokio::select! {_ = tokio::signal::ctrl_c()=>break, _=terminate.recv()=>break,v=listener.accept()=>v.map_err(err)?.0};
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let (app, link, receive) = (app.clone(), link.clone(), receive.clone());
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(Ok(cmd)) =
                tokio::time::timeout(Duration::from_secs(5), read(&mut stream)).await
            {
                let result = execute(cmd, &app, &link, receive.as_deref()).await;
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), write(&mut stream, &result)).await;
            }
        });
    }
    netting.abort();
    if let Some(task) = auto {
        task.abort();
    }
    drop(listener);
    std::fs::remove_file(socket).map_err(err)?;
    endpoint.shutdown().await.map_err(err)
}
pub async fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [mode, config, rest @ ..] = args.as_slice() else {
        return Err("usage: fips-credit init|run|balance|pay|cashout|status|offer|buy|close|reopen|ctl CONFIG [arguments]".into());
    };
    let cfg: Settings =
        serde_json::from_reader(std::fs::File::open(config).map_err(err)?).map_err(err)?;
    priv_dir(&cfg.state_dir, mode == "init")?;
    let socket = cfg.state_dir.join("wallet.sock");
    let value = match (mode.as_str(), rest) {
        ("init", []) => {
            let (_, _, peer) = identity(&cfg)?;
            let pk = peer.pubkey().to_string();
            let accepted = cfg
                .trust
                .iter()
                .map(|v| {
                    PeerIdentity::from_npub(v)
                        .map(|p| p.pubkey().to_string())
                        .map_err(err)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut account = Account::new(
                Book::new(&pk, cfg.seller, accepted).map_err(err)?,
                Buyer::new(&pk, cfg.buyer).map_err(err)?,
            )
            .map_err(err)?;
            account.set_trial_policy(cfg.trial).map_err(err)?;
            AccountStore::create(cfg.state_dir.join("credit.db"), account).map_err(err)?;
            json!({"wallet":peer.npub()})
        }
        ("connect-lightning", args) if args.len() <= 1 => {
            let chosen = args
                .first()
                .map(Path::new)
                .or(cfg.receive_wallet_rpc.as_deref());
            let node = detect_wallet(chosen)?;
            let mut file = tempfile::NamedTempFile::new_in(&cfg.state_dir).map_err(err)?;
            serde_json::to_writer(&mut file, &node).map_err(err)?;
            file.as_file().sync_all().map_err(err)?;
            file.persist(cfg.state_dir.join("receiving-node.json"))
                .map_err(err)?;
            std::fs::File::open(&cfg.state_dir)
                .and_then(|d| d.sync_all())
                .map_err(err)?;
            json!({"network":node.network,"node_id":node.node_id,"saved":true,"applies_on_restart":true})
        }
        ("run", []) => return serve(cfg).await,
        ("balance", []) => call(&socket, &Command::Balance).await?,
        ("pay" | "cashout", []) => {
            eprint!("Lightning invoice: ");
            std::io::stderr().flush().map_err(err)?;
            let mut stdin = std::io::stdin().lock().lines();
            let invoice = stdin
                .next()
                .ok_or("missing invoice")?
                .map_err(err)?
                .trim()
                .to_owned();
            let quote: InvoiceQuote = serde_json::from_value(
                call(
                    &socket,
                    &Command::Quote {
                        invoice: invoice.clone(),
                    },
                )
                .await?,
            )
            .map_err(err)?;
            if quote.fee_sat > 0 {
                eprintln!(
                    "Invoice {} sat · conversion fee {} sat",
                    quote.amount_sat, quote.fee_sat
                );
            }
            eprint!("Use {} sat of earned credit? [y/N] ", quote.debit_sat()?);
            std::io::stderr().flush().map_err(err)?;
            if stdin
                .next()
                .transpose()
                .map_err(err)?
                .as_deref()
                .is_none_or(|s| !s.trim().eq_ignore_ascii_case("y"))
            {
                return Ok(());
            }
            call(
                &socket,
                &Command::Confirm {
                    invoice,
                    quote,
                    cashout: mode == "cashout",
                },
            )
            .await?
        }
        ("status" | "cashout-status", [hash]) => {
            call(
                &socket,
                &Command::Status {
                    hash: hash.clone(),
                    cashout: mode == "cashout-status",
                },
            )
            .await?
        }
        ("offer", [peer]) => call(&socket, &Command::Offer { peer: peer.clone() }).await?,
        ("buy", [peer, destination, bytes, max]) => {
            call(
                &socket,
                &Command::Buy {
                    peer: peer.clone(),
                    destination: destination.clone(),
                    bytes: bytes.parse().map_err(err)?,
                    max_sat: max.parse().map_err(err)?,
                },
            )
            .await?
        }
        ("close", [id]) => call(&socket, &Command::Close { id: id.clone() }).await?,
        ("reopen", [id]) => call(&socket, &Command::Reopen { id: id.clone() }).await?,
        ("ctl", []) => {
            use std::io::Read;
            let mut input = Vec::new();
            std::io::stdin()
                .lock()
                .take(16_385)
                .read_to_end(&mut input)
                .map_err(err)?;
            if input.len() > 16_384 {
                return Err("command too large".into());
            }
            call(&socket, &serde_json::from_slice(&input).map_err(err)?).await?
        }
        _ => return Err("unknown wallet command or arguments".into()),
    };
    println!("{}", serde_json::to_string(&value).map_err(err)?);
    Ok(())
}
