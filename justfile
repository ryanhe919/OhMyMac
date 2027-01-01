set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Install local Git pre-commit enterprise quality gate hook
install-hooks:
    ./scripts/install-hooks.sh

# Format Swift and Rust code per enterprise style guides
format:
    ./scripts/format-all.sh

# Run full enterprise static quality, comment, architecture, security, style & Clippy gate
lint:
    ./scripts/check-style.sh

# Fast static quality gate (naming, comments, line limits, nesting, architecture, security)
lint-fast:
    python3 scripts/check_code_quality.py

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

# Build macOS app via xcodebuild and run bundle E2E smoke verification
build-app: bootstrap
    xcodebuild -project OhMyMac.xcodeproj -scheme OhMyMac -configuration Debug -destination 'platform=macOS,arch=arm64' -derivedDataPath build/DerivedData CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
    ./scripts/verify-app-bundle.sh build/DerivedData/Build/Products/Debug/OhMyMac.app

# Package a release .dmg + .sha256 installer locally (example: `just package-dmg 0.2.0`)
package-dmg VERSION="0.1.0":
    ./scripts/package-dmg.sh --version "{{VERSION}}"

# Run Chromium Browser Care MV3 extension unit and privacy security tests
test-extension:
    node --test extensions/browser-care/tests/browser_care.test.mjs

# Run all Rust workspace tests (unit + security + stress + CLI E2E)
test-rust:
    cd rust && cargo test --workspace --all-targets

# Run all Unit tests across Rust, Extension, and Swift packages
test-unit: test-extension build-core
    cd rust && cargo test --workspace --lib && cargo test --workspace --test 'unit_*'
    cd apple/Packages/OhMyMacUI && swift test
    cd apple/Packages/OhMyMacCore && swift test --filter "AppUpdateTests|IndependentUpdaterTests|SparkleUpdaterTests|CoreServicesTests|IndexedApplicationTests|LocalizationTests|CoreMetricsUnitTests|ScreenCleaningUnitTests|MenuBarServicesUnitTests|RealtimeProtectionUnitTests|BackgroundDaemonUnitTests|RemoteCloudAPIClientTests|MailCleanupUnitTests|AIReviewCoreTests|WorkspaceMutationSyncTests|OhMyMacCoreTests\.OhMyMacCoreTests"
    cd apple/Packages/FeatureSoftware && swift test --filter "SoftwareStoreUnitTests|SoftwareAIReviewUnitTests|SoftwareStoreUpdateSyncTests"
    cd apple/Packages/FeatureCleanup && swift test --filter "CleanupStoreUnitTests|CleanupAIReviewUnitTests"
    cd apple/Packages/FeatureClutter && swift test --filter "ClutterStoreUnitTests|SimilarImagesUnitTests|ClutterAIReviewUnitTests"
    cd apple/Packages/FeatureSmartCare && swift test --filter "SmartCareStoreUnitTests|SmartCareAIReviewUnitTests|SmartCareUpdateSyncTests"
    cd apple/Packages/FeaturePerformance && swift test --filter "PerformanceStoreUnitTests|PerformanceAIReviewUnitTests"
    cd apple/Packages/FeatureProtection && swift test --filter "PermissionsAuditUnitTests|PrivacyTracesUnitTests|MalwareUnitTests|RealtimeProtectionStoreTests|ProtectionAIReviewUnitTests"
    cd apple/Packages/FeatureSpaceLens && swift test --filter "SpaceLensUnitTests|ShredderUnitTests|SpaceLensAIReviewUnitTests"
    cd apple/Packages/FeatureCloudEmail && swift test --filter "CloudCleanupStoreUnitTests|RemoteCloudStoreUnitTests|MailCleanupStoreUnitTests|CloudEmailAIReviewUnitTests"
    cd apple/Packages/FeatureMenuBar && swift test --filter "MenuBarStoreUnitTests|MenuBarDaemonAlertsTests|MenuBarAIReviewUnitTests"

# Run all Security test suites across Rust and Swift
test-security: build-core
    cd rust && cargo test --workspace --test 'security_*'
    cd apple/Packages/OhMyMacCore && swift test --filter "CoreSecurityTests|ICloudEvictionSecurityTests|PrivilegedHelperSecurityTests|RealtimeProtectionSecurityTests|BackgroundDaemonSecurityTests|RemoteCloudOAuthSecurityTests|RemoteCloudHardeningSecurityTests|MailCleanupSecurityTests|MailCleanupProtocolAndOAuthTests|AIReviewSecurityTests"
    cd apple/Packages/FeatureProtection && swift test --filter "PermissionsAuditSecurityTests|MalwareSecurityTests"
    cd apple/Packages/FeatureCloudEmail && swift test --filter "RemoteCloudStoreSecurityTests|MailCleanupStoreSecurityTests"

# Run all Stress & Performance test suites across Rust and Swift
test-stress: build-core
    cd rust && cargo test --workspace --test 'stress_*'
    cd apple/Packages/OhMyMacCore && swift test --filter "CoreStressTests"
    cd apple/Packages/FeatureSoftware && swift test --filter "SoftwareStoreStressTests"
    cd apple/Packages/FeatureCleanup && swift test --filter "CleanupStoreStressTests"
    cd apple/Packages/FeatureClutter && swift test --filter "ClutterStoreStressTests|SimilarImagesStressTests"
    cd apple/Packages/FeatureSmartCare && swift test --filter "SmartCareStoreStressTests"
    cd apple/Packages/FeaturePerformance && swift test --filter "PerformanceStoreStressTests"
    cd apple/Packages/FeatureSpaceLens && swift test --filter "SpaceLensStressTests"
    cd apple/Packages/FeatureCloudEmail && swift test --filter "CloudCleanupStoreStressTests|RemoteCloudStoreStressTests|MailCleanupStoreStressTests"
    cd apple/Packages/FeatureMenuBar && swift test --filter "MenuBarStoreStressTests"

# Run all E2E test suites (CLI black-box + UniFFI workflow + App bundle smoke)
test-e2e: build-app
    cd rust && cargo test --workspace --test 'e2e_*'
    cd apple/Packages/OhMyMacCore && swift test --filter "CoreE2ETests"
    cd apple/Packages/FeatureSmartCare && swift test --filter "SmartCareE2ETests"

# Run visual stability and strict pixel/fingerprint regression tests
visual-test: build-core
    cd apple/Packages/OhMyMacShell && swift test

# Run full enterprise test matrix and write timed Markdown/JSON report to build/test-report.md
test-report:
    python3 scripts/run_test_report.py

# Measure full-stack business-logic line coverage across Extension, Rust, and Swift packages
coverage *ARGS:
    python3 scripts/check_coverage.py {{ARGS}}

# Run all checks and all 5 test categories
check: lint test

# Run all tests (Unit + Extension + Security + Stress + E2E + Visual)
test: test-rust test-unit test-security test-stress visual-test

# Run the shared-core omm CLI (example: `just cli scan --limit 10`)
cli *ARGS:
    cd rust && cargo run --quiet --bin omm -- {{ARGS}}

# Clean generated artifacts
clean:
    cd rust && cargo clean
    rm -rf OhMyMac.xcodeproj apple/Packages/OhMyMacCore/Generated apple/Packages/OhMyMacCore/Frameworks dist build
