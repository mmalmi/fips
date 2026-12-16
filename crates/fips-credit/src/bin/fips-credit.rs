#[cfg(unix)]
#[path = "credit/daemon.rs"]
mod daemon;
#[cfg(unix)]
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    if let Err(e) = daemon::run().await {
        eprintln!("fips-credit: {e}");
        std::process::exit(1);
    }
}
#[cfg(not(unix))]
fn main() {
    eprintln!("fips-credit local wallet requires Unix");
    std::process::exit(1);
}
