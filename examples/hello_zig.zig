extern "env" fn aegis_set_output(ptr: [*]const u8, len: i32) void;

export fn main() i32 {
    const msg = "HELLO_FROM_ZIG_WASM_IN_EL2!";
    aegis_set_output(msg.ptr, @intCast(msg.len));
    return 2026;
}
