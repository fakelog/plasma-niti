#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    niti_daemon::run().await
}
