# As in CI.
export RUSTFLAGS := "-D warnings"

default: ci

# Everything CI gates on, runnable locally.
ci: test lint house deny

# The full test suite, including the reference corpus.
test:
    cargo test --workspace --features "cli,backend-openssl"

# Every feature combination, and the two targets that are not this machine.
matrix:
    for f in "std" "std,verify,curve-p256" "std,verify,curves-pure" "full" "cli,backend-openssl"; do \
        echo "── $f"; cargo test -q -p ocmf --no-default-features --features "$f"; \
    done
    cargo build -p ocmf --no-default-features \
        --features alloc,verify,curve-p256,curve-bp256,curve-bp384,sign,session,ocpp \
        --target thumbv7em-none-eabihf
    cargo build -p ocmf --features full --target wasm32-unknown-unknown

lint:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --features "cli,backend-openssl"
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p ocmf --features full

# The house rules: no floats, corpus statistics, and the conformance suite.
house:
    cargo xtask no-floats
    cargo xtask corpus-report
    cargo xtask deps
    cargo xtask conformance-gen
    git diff --exit-code conformance/suite.json
    cargo run -q -p ocmf --features cli,backend-openssl -- conformance conformance/suite.json

# Licences and advisories, over both locks with every feature.
deny:
    cargo deny --workspace --all-features check
    cargo deny --manifest-path fuzz/Cargo.toml --all-features check advisories

# Benchmarks: where the time goes.
bench:
    cargo bench -p ocmf --features "full,backend-openssl" --bench parse

# Mutation testing where a surviving mutant is a wrong answer about money.
mutants:
    cargo mutants --package ocmf -- --features full,backend-openssl

# Re-fetch the pinned specs and check every table value exists in the code.
spec:
    cargo xtask spec-sync
    cargo xtask spec-coverage

msrv:
    cargo +1.88.0 check -p ocmf --features cli

# What `release.yml` checks before it publishes, on the working tree.
release-check:
    cargo publish -p ocmf --dry-run --locked --allow-dirty --features cli
    cargo build -p ocmf --release --features cli,vendored-openssl
    ./target/release/ocmf curves
    ./target/release/ocmf conformance conformance/suite.json

# The website: http://127.0.0.1:1111, with live reload.
site:
    zola --root site serve

# What CI checks before deploying: dead links, then a full build.
site-check:
    zola --root site check
    zola --root site build

# Explain a record.
explain FILE:
    cargo run -q -p ocmf --features cli -- explain {{FILE}}
