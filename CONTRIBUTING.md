Contributing to AegisHV
Thanks for your interest in AegisHV!
Fork the repository and create a branch from main.
Make sure make clean && make builds cleanly with zero errors.
Keep EL1 guest code (wasm_rt.c, sandbox_agents.c) strictly self-contained inside .sandbox_rx (no calls into EL2 symbols).
Open a Pull Request describing what you changed and how you tested it.
