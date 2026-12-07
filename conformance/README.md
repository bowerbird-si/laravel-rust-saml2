# Conformance

PHP is the oracle. The pinned PHP project in `php/` runs every case in `cases/` through
scaler-tech/laravel-saml2 and writes the results to `fixtures/`. The Rust tests compare the package's
output with those fixtures.

```text
conformance/
├── cases/       inputs, one case per call or scenario, each with a stable id
├── php/         the Composer project that pins scaler-tech/laravel-saml2 2.7.2
├── fixtures/    PHP's output, generated and committed, with provenance
└── generate.sh  the regeneration command named in parity.toml
```

Regenerate in the pinned image (`[environment] image` in `parity.toml`), then compare:

```sh
scripts/kit parity regenerate
scripts/kit parity check     # fails if the committed fixtures differ from what PHP generates
```

Regeneration is byte-for-byte reproducible: `php/generate.php` signs with a fixed, published
test-only RSA key and certificate, uses a fixed clock (`FIXED_NOW`), and derives request IDs from
the case ids, so `scripts/kit parity check` sees no diff unless PHP's behaviour changed.

Never edit a fixture by hand. The php-parity skill describes cases, diffs and differences from PHP.
