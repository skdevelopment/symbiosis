# Homebrew Formula template for Symbiosis
# Update `version` and `sha256` values from each GitHub Release's `SHA256SUMS.txt`.
class Symbiosis < Formula
  desc "Cross-platform, security-hardened voice-and-screen computer-use desktop agent"
  homepage "https://github.com/skdevelopment/symbiosis"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/skdevelopment/symbiosis/releases/download/v#{version}/symbiosis-#{version}-macos-arm64.tar.gz"
      sha256 "REPLACE_WITH_MACOS_ARM64_SHA256"
    else
      url "https://github.com/skdevelopment/symbiosis/releases/download/v#{version}/symbiosis-#{version}-macos-x86_64.tar.gz"
      sha256 "REPLACE_WITH_MACOS_X86_64_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/skdevelopment/symbiosis/releases/download/v#{version}/symbiosis-#{version}-linux-aarch64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_AARCH64_SHA256"
    else
      url "https://github.com/skdevelopment/symbiosis/releases/download/v#{version}/symbiosis-#{version}-linux-x86_64.tar.gz"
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
