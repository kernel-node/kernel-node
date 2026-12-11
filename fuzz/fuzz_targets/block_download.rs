#![no_main]

use kernel_node::net::peer::fuzz::block_download;
use libfuzzer_sys::fuzz_target;

fuzz_target!(init: env_logger::init(), |data: &[u8]| block_download(data));
