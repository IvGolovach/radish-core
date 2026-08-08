DEVELOPER_DIR ?= /Applications/Xcode.app/Contents/Developer
export DEVELOPER_DIR

.PHONY: verify provenance secrets dependencies format-check format test test-release

verify: provenance secrets dependencies format-check test test-release

provenance:
	Scripts/verify-export.sh --skip-tests --skip-format

secrets:
	Scripts/check-git-secrets.sh

dependencies:
	swift package resolve
	git diff --exit-code -- Package.resolved

format-check:
	xcrun swift-format lint --configuration .swift-format --strict --recursive Sources Tests Package.swift

format:
	xcrun swift-format format --configuration .swift-format --in-place --recursive Sources Tests Package.swift

test:
	swift test

test-release:
	swift test -c release
