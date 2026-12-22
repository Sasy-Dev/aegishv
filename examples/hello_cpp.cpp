extern "C" __attribute__((import_module("env"), import_name("aegis_set_output")))
void aegis_set_output(const char *ptr, int len);

struct LinearLayer {
    double w, b;
    double forward(double x) const { return w * x + b; }
};

extern "C" int main() {
    LinearLayer layer{2.5, 1.5};
    int result = static_cast<int>(layer.forward(4.0) * 100.0);
    const char *msg = "HELLO_FROM_CPP_WASM_IN_EL2!";
    aegis_set_output(msg, 27);
    return result;
}
