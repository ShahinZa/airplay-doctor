#!/bin/bash
# Publishes AirPlay Doctor to your GitHub account so people can install it with Homebrew.
# Needs the GitHub CLI: brew install gh && gh auth login
set -euo pipefail
cd "$(dirname "$0")"
app=airplay-doctor
version=$(sed -n 's/^const version = "\(.*\)"$/\1/p' main.go)
archive=dist/$app-macos.tar.gz

command -v gh >/dev/null || { echo "Install the GitHub CLI first: brew install gh"; exit 1; }
[ -f "$archive" ] || { echo "Missing $archive. Run ./build.sh first."; exit 1; }
user=$(gh api user --jq .login) || { echo "Sign in first: gh auth login"; exit 1; }

echo "This makes the following PUBLIC on GitHub:"
echo "  github.com/$user/$app           the source code and release v$version"
echo "  github.com/$user/homebrew-tap   the Homebrew formula"
read -r -p "Continue? [y/N] " yes
[ "$yes" = y ] || [ "$yes" = Y ] || { echo "Stopped. Nothing was published."; exit 0; }

tag=v$version
repo=$user/$app
release_state() { # prints published, draft or none
  case $(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft 2>/dev/null || true) in
    false) echo published ;;
    true) echo draft ;;
    *) echo none ;;
  esac
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

open_repo() { # name, description, folder
  gh repo view "$user/$1" >/dev/null 2>&1 || gh repo create "$user/$1" --public --description "$2"
  gh repo clone "$user/$1" "$work/$3" -- --quiet
  git -C "$work/$3" rev-parse --verify --quiet HEAD >/dev/null || git -C "$work/$3" symbolic-ref HEAD refs/heads/main
}
save_repo() { # folder, message
  git -C "$work/$1" add -A
  git -C "$work/$1" diff --cached --quiet || git -C "$work/$1" commit --quiet -m "$2"
  git -C "$work/$1" -c credential.helper='!gh auth git-credential' push --quiet -u origin HEAD
}

if [ "$(release_state)" = published ]; then
  echo "Release $tag is already on GitHub. Checking the Homebrew formula..."
else
  open_repo "$app" "Find out why AirPlay devices can't be reached" app
  if git -C "$work/app" rev-parse --verify --quiet HEAD >/dev/null && ! grep -qs "AirPlay Doctor" "$work/app/main.go"; then
    echo "github.com/$repo already holds a different project, so nothing was changed."
    exit 1
  fi
  cp ./*.go go.mod LICENSE build.sh publish.sh .gitignore "$work/app/"
  sed "s/GITHUB_USER/$user/g" README.md > "$work/app/README.md"
  save_repo app "AirPlay Doctor $version"

  # Push the tag first. GitHub can refuse to create one itself in a brand-new repository.
  if ! git -C "$work/app" rev-parse --verify --quiet "refs/tags/$tag" >/dev/null; then
    git -C "$work/app" tag --no-sign "$tag"
    git -C "$work/app" -c credential.helper='!gh auth git-credential' push --quiet origin "refs/tags/$tag"
  fi

  for try in 1 2 3 4 5; do
    case $(release_state) in
      published) break ;;
      draft) # left over from a failed attempt: finish it
        gh release upload "$tag" "$archive" --repo "$repo" --clobber &&
          gh release edit "$tag" --repo "$repo" --tag "$tag" --draft=false || true ;;
      none)
        gh release create "$tag" "$archive" --repo "$repo" --title "AirPlay Doctor $version" \
          --notes "Install: brew install $user/tap/$app" || true ;;
    esac
    [ "$(release_state)" = published ] && break
    echo "GitHub isn't ready yet. Trying again in a few seconds ($try of 5)..."
    sleep "${RETRY_WAIT:-5}"
  done
  if [ "$(release_state)" != published ]; then
    echo "GitHub still refuses the release. Wait a few minutes and run this script again; it will continue from here."
    exit 1
  fi
fi

# Homebrew builds from GitHub's source archive, so take the checksum from that exact file.
source_url=https://github.com/$repo/archive/refs/tags/$tag.tar.gz
curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 -o "$work/source.tar.gz" "$source_url"
sha=$(shasum -a 256 "$work/source.tar.gz" | cut -d' ' -f1)

open_repo homebrew-tap "Homebrew formulae" tap
mkdir -p "$work/tap/Formula"
cat > "$work/tap/Formula/$app.rb" <<RUBY
class AirplayDoctor < Formula
  desc "Find out why HomePods and other AirPlay devices can't be reached"
  homepage "https://github.com/$user/$app"
  url "$source_url"
  sha256 "$sha"
  license "MIT"
  head "https://github.com/$user/$app.git", branch: "main"

  depends_on "go" => :build

  def install
    system "go", "build", *std_go_args(ldflags: "-s -w")
  end

  test do
    ENV["AIRPLAY_DOCTOR_HOME"] = testpath
    assert_match version.to_s, shell_output("#{bin}/$app version")
    system bin/"$app", "add", "Kitchen", "192.168.1.20"
    assert_match "Kitchen", shell_output("#{bin}/$app list")
    assert_path_exists testpath/"devices.json"
  end
end
RUBY
save_repo tap "$app $version"

echo
echo "Done. Anyone can now install it with:"
echo "  brew install $user/tap/$app"
