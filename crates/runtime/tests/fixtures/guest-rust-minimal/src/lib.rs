wit_bindgen::generate!({
    path: "wit",
    world: "advance-host",
});

use advance::runtime::types::{ActionResult, ComponentConfig, Message};
use exports::advance::runtime::message_driven::Guest as MessageDrivenGuest;

struct MinimalAgent;

impl MessageDrivenGuest for MinimalAgent {
    fn init(config: ComponentConfig) -> Result<Vec<u8>, String> {
        if let Some(data) = &config.config_data {
            if let Some(n_str) = core::str::from_utf8(data).ok().and_then(|s| s.strip_prefix("grow:")) {
                if let Ok(n) = n_str.parse::<u32>() {
                    let prev = core::arch::wasm32::memory_grow(0, n as usize);
                    return Ok((prev as i32).to_le_bytes().to_vec());
                }
            }
            if data.as_slice() == b"loop" {
                loop {
                    core::hint::spin_loop();
                }
            }
        }
        Ok(vec![0xAD, 0x11, 0xCE, 0x01])
    }

    fn handle_message(msg: Message, state: Vec<u8>) -> Result<ActionResult, String> {
        let mut new_state = state;
        new_state.extend_from_slice(&msg.payload);
        Ok(ActionResult {
            new_state,
            actions: vec![],
        })
    }
}

export!(MinimalAgent with_types_in crate);
