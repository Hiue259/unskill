class Unskill < Formula
  desc "Pre-install security scanner and lockfile verifier for AI agent skills, MCP configs, and IDE hooks"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unskill"
  version "1.0.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unskill/releases/download/v#{version}/unskill_#{version}_darwin_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unskill/releases/download/v#{version}/unskill_#{version}_darwin_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unskill/releases/download/v#{version}/unskill_#{version}_linux_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unskill/releases/download/v#{version}/unskill_#{version}_linux_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    bin.install "unskill"
  end

  test do
    assert_match "lockfile", shell_output("#{bin}/unskill test")
  end
end
