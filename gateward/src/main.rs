pub mod cfg;
pub mod core;
pub mod daemon;
pub mod ipset;
pub mod scanner;

fn main() -> anyhow::Result<()> {
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    path.push("assets/log4rs.yaml");

    log4rs::init_file(path, Default::default()).expect("init log4rs error!");

    log::info!("app start.");

    daemon::run();

    Ok(())
}
