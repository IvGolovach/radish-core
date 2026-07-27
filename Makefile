DEVELOPER_DIR ?= /Applications/Xcode.app/Contents/Developer
export DEVELOPER_DIR

.PHONY: verify provenance dependencies format-check format test test-release

verify: provenance dependencies format-check test test-release

provenance:
	Scripts/verify-export.sh --skip-tests --skip-format

dependencies:
	swift package resolve
	git diff --exit-code -- Package.resolved

format-check:
	xcrun swift-format lint --configuration .swift-format --strict --recursive Sources Tests Package.swift

format:
	xcrun swift-format format --configuration .swift-format --in-place --recursive Sources Tests Package.swift

test:
	swift test --disable-sandbox

test-release:
	swift test --disable-sandbox -c release
