#![no_std]
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop {} }

extern "C" {
    fn aegis_set_output(ptr: *const u8, len: i32);
}

#[no_mangle]
pub extern "C" fn main() -> i32 {
    let msg = b"HELLO_FROM_RUST_WASM_IN_EL2!";
    unsafe { aegis_set_output(msg.as_ptr(), msg.len() as i32); }
    1337
}
