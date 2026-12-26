# Homebrew Formula TEMPLATE for Symbiosis
# TEMPLATE NOTICE: Placeholder `REPLACE_WITH_*_SHA256` digests are NOT directly installable
# until populated from a tagged GitHub Release's `SHA256SUMS.txt` (auto-updated when
# published to the Homebrew tap).
class Symbiosis < Formula
  desc "Cross-platform, security-hardened voice-and-screen computer-use desktop agent"
  homepage "https://github.com/skdevelopment/symbiosis"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/skdevelopment/symbiosis/releases/download/v#{version}/symbiosis-#{version}-macos-arm64.tar.gz"
      # TEMPLATE PLACEHOLDER — auto-updated from release SHA256SUMS.txt
      sha256 "REPLACE_WITH_MACOS_ARM64_SHA256"
    end

    on_intel do
      url "https://github.com/skdevelopment/symbiosis/releases/download/v#{version}/symbiosis-#{version}-macos-x86_64.tar.gz"
      # TEMPLATE PLACEHOLDER — auto-updated from release SHA256SUMS.txt
      sha256 "REPLACE_WITH_MACOS_X86_64_SHA256"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/skdevelopment/symbiosis/releases/download/v#{version}/symbiosis-#{version}-linux-aarch64.tar.gz"
      # TEMPLATE PLACEHOLDER — auto-updated from release SHA256SUMS.txt
      sha256 "REPLACE_WITH_LINUX_AARCH64_SHA256"
    end

    on_intel do
      url "https://github.com/skdevelopment/symbiosis/releases/download/v#{version}/symbiosis-#{version}-linux-x86_64.tar.gz"
      # TEMPLATE PLACEHOLDER — auto-updated from release SHA256SUMS.txt
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256"
    end
  end

  def install
    bin.install "symbiosis"
    bin.install "symbiosis-broker"
    bin.install "symbiosis-approval"
    bin.install "symbiosis-supervisor"
    doc.install "README.md"
  end

  test do
    output = shell_output("#{bin}/symbiosis version")
    assert_match version.to_s, output
    doctor = shell_output("#{bin}/symbiosis doctor --json")
    assert_match "protocol_version", doctor
  end
end
