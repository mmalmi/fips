use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixListener,
    path::Path,
};

pub struct Fixture {
    pub invoice: String,
    path: std::path::PathBuf,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::os::unix::net::UnixStream::connect(&self.path);
        if let Some(task) = self.worker.take() {
            let _ = task.join();
        }
    }
}
pub fn start(path: &Path) -> Fixture {
    let key: peer_payments::Keypair = "66".repeat(32).parse().unwrap();
    let preimage = [23; 32];
    let hash = format!("{:x}", Sha256::digest(preimage));
    let invoice = InvoiceBuilder::new(Currency::Regtest)
        .description("Private credit test".into())
        .duration_since_epoch(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap(),
        )
        .min_final_cltv_expiry_delta(18)
        .payment_hash(hash.parse().unwrap())
        .payment_secret(PaymentSecret([7; 32]))
        .amount_milli_satoshis(5000)
        .build_signed(|msg| {
            secp256k1::Secp256k1::new().sign_ecdsa_recoverable(msg, &key.secret_key())
        })
        .unwrap()
        .to_string();
    let listener = UnixListener::bind(path).unwrap();
    let bill = invoice.clone();
    let worker = std::thread::spawn(move || {
        let mut label = None;
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(&stream);
            if reader.read_line(&mut line).unwrap() == 0 {
                break;
            }
            let mut delimiter = String::new();
            reader.read_line(&mut delimiter).unwrap();
            assert_eq!(delimiter, "\n");
            let req: Value = serde_json::from_str(&line).unwrap();
            let params = &req["params"];
            let result = match req["method"].as_str().unwrap() {
                "getinfo" => json!({"id": key.public_key().to_string(),"network":"regtest"}),
                "listinvoices" => {
                    assert_eq!(params["payment_hash"], hash);
                    json!({"invoices":[{"bolt11":bill,"payment_hash":hash,"amount_msat":5000,"amount_received_msat":5000,"payment_preimage":hex::encode(preimage),"status":if label.is_some(){"paid"}else{"unpaid"}}]})
                }
                "listpays" => {
                    assert_eq!(params["payment_hash"], hash);
                    let rows = if let Some(l) = &label {
                        vec![
                            json!({"label":l,"bolt11":bill,"status":"complete","payment_hash":hash,"preimage":hex::encode(preimage),"amount_msat":5000,"amount_sent_msat":5001}),
                        ]
                    } else {
                        vec![]
                    };
                    json!({"pays":rows})
                }
                "pay" => {
                    assert_eq!(params["bolt11"], bill);
                    assert_eq!(params["maxfee"], 2);
                    assert!(label.replace(params["label"].clone()).is_none());
                    // The wallet paid, then the first RPC response was lost. Recovery must query its stable label.
                    continue;
                }
                other => panic!("unexpected method {other}"),
            };
            writeln!(
                stream,
                "{}\n",
                json!({"jsonrpc":"2.0","id":req["id"],"result":result})
            )
            .unwrap();
        }
    });
    Fixture {
        invoice,
        path: path.to_owned(),
        worker: Some(worker),
    }
}
