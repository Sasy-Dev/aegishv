__attribute__((import_module("env"), import_name("aegis_set_output")))
extern void aegis_set_output(const char *ptr, int len);

int main(void) {
    const char *msg = "HELLO_FROM_C_WASM_IN_EL2!";
    aegis_set_output(msg, 25);
    return 1001;
}
