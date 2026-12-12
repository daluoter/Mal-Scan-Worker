# Sourced by the Demo entry point and its GCP and Cloudflare helpers. Only
# explicit, pinned upgrades are supported. Consume the optional release flag.
release_args=()
if [[ ${1:-} == --ux03 || ${1:-} == --ux04 || ${1:-} == --ux04d ]]; then
  release_args=("$1")
  release=${1#--}
  shift
  if [[ $release == ux04d ]]; then
    label=UX-04D
    predecessor=UX-04C
    old_commit=c8fe55673f6dc8844763313a0c6fcfe3f43344d7
  elif [[ $release == ux04 ]]; then
    label=UX-04
    predecessor=UX-03
    old_commit=7855035c0ec8c8e587159086681864d50cc24e9e
  else
    label=UX-03
    predecessor=UX-02
    old_commit=6c64b437f7a2ae6d5e4c75978cee21c19c6568a0
  fi
  revision=$(cat "$(dirname "${BASH_SOURCE[0]}")/$release-commit.txt")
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
