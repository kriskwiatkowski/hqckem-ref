# Minimal Rust implementation of HQC

A very small but complete implementation of HQC, matching the KATs of the
HQC **v5.1.1** reference implementation for HQC-128, HQC-192 and HQC-256.

The decapsulation key is the compressed 32-byte KEM master seed, as of HQC
v5.1.0.

## Testing

KAT validation runs through [katwalk](https://github.com/kriskwiatkowski/katwalk)
against the ACVP vectors:

```sh
cargo xtask kat
```

This builds the `hqckem_wrapper` ACVP module wrapper and drives it over the
`keyGen` and `encapDecap` vector sets.

## Security

None. This implementation is for educational purposes only and provides no security guarantees.
