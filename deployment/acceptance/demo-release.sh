# Sourced by the Demo entry point and its GCP and Cloudflare helpers. Only
# explicit, pinned upgrades are supported. Consume the optional release flag.
release_args=()
if [[ ${1:-} == --ux03 ]]; then
  shift
  release_args=(--ux03)
  release=ux03
  label=UX-03
  predecessor=UX-02
  old_commit=6c64b437f7a2ae6d5e4c75978cee21c19c6568a0
  revision=$(cat "$(dirname "${BASH_SOURCE[0]}")/ux03-commit.txt")
else
  release=ux01
  label=UX-01
  predecessor=F-05
  old_commit=0413a2721b5d92e3bfa5242f451a7dd0cccedb4a
  revision=354ae07551ec641fd4f96d95055fd6739cd50bfa
fi
[[ $revision =~ ^[0-9a-f]{40}$ ]] || { echo "無效的 $label 程式版本。" >&2; exit 1; }
app="$HOME/malscan-$release-app"
rollout="$HOME/.malscan-$release-rollout"
