mod proxy;

fn main() {
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    path.push("assets/log4rs.yaml");

    log4rs::init_file(path, Default::default()).expect("init log4rs error!");

    log::info!("app start.");

    let sock_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/run/guard/ipset.sock".to_string());

    if let Err(e) = proxy::run(&sock_path) {
        log::error!("ipset-proxy exited with error: {e}");
        std::process::exit(1);
    }
}
