//! `bastion-plugin-rdp-agent`: the process the host spawns. All logic is in
//! the library; see `lib.rs`.

fn main() {
    bastion_plugin_sdk::process::run(bastion_plugin_rdp_agent::Plugin::new())
}
