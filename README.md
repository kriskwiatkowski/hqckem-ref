# Minimal Rust implementation of HQC

A very small but complete implementation of HQC, matching the KATs of the
HQC **v5.1.1** reference implementation for HQC-128, HQC-192 and HQC-256.

The decapsulation key is the compressed 32-byte KEM master seed, as of HQC
v5.1.0.

## Testing

`cargo test` validates against a vendored subset of the reference KAT vectors
under `test/kat/vectors`. To run the full 100-vector files instead:

```sh
HQC_KAT_DIR=/path/to/hqc-ref/kats/ref cargo test --release
```

## Security

None. This implementation is for educational purposes only and provides no security guarantees.
