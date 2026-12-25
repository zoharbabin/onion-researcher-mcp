## What

## Checks

- [ ] `make verify` passes locally
- [ ] Controls touched are updated in `compliance/controls.toml` and the matrix (`python3 -I scripts/check-docs.py --write`)
- [ ] Docs match the change
- [ ] No real onion address, leaked data, secret or operator config in the diff
