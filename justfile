set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Build Rust FFI library, generate UniFFI Swift bindings, and create XCFramework (debug)
build-core:
    ./scripts/build-rust-core.sh

# Build optimized release Rust core and XCFramework
build-core-release:
    ./scripts/build-rust-core.sh --release

# Generate OhMyMac.xcodeproj from project.yml via XcodeGen
gen-xcode:
    xcodegen generate --spec project.yml

# Full bootstrap: build Rust core + generate Xcode project
bootstrap: build-core gen-xcode

# Build macOS app via xcodebuild (unsigned local build)
build-app: bootstrap
    xcodebuild -project OhMyMac.xcodeproj -scheme OhMyMac -configuration Debug -destination 'platform=macOS,arch=arm64' CODE_SIGNING_ALLOWED=NO build

# Run Rust workspace tests
test-rust:
    cd rust && cargo test --workspace

# Run Swift package tests (requires core built first)
test-swift: build-core
    cd apple/Packages/OhMyMacCore && swift test

# Run visual scenario tests, refresh zero-jitter test, and export PNG snapshots to build/visual-tests/
visual-test: build-core
    cd apple/Packages/OhMyMacShell && swift test

# Run all tests (Rust + Swift + Visual)
test: test-rust test-swift visual-test

# Run the shared-core omm CLI (example: `just cli scan --limit 10`)
cli *ARGS:
    cd rust && cargo run --quiet --bin omm -- {{ARGS}}

# Clean generated artifacts
clean:
    cd rust && cargo clean
    rm -rf OhMyMac.xcodeproj apple/Packages/OhMyMacCore/Generated apple/Packages/OhMyMacCore/Frameworks
