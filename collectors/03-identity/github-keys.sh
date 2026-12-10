#!/usr/bin/env bash
# github-keys.sh: SSH keys registered on GitHub by your organization's members and repos, or by a
# personal account and its repos when GITHUB_ORG names a user.
#
# These keys open your code and sign your commits, and they are often years old.
# Needs the GitHub CLI (gh), signed in with read access to the organization.
# Deploy keys are only listed for repos where you are an admin; others are skipped. For your own
# account, private repos are included.
#
#   GITHUB_ORG=my-org ./github-keys.sh
set -euo pipefail
# shellcheck source=collectors/common.sh
. "$(dirname "$0")/../common.sh"
load_config
need gh "Install the GitHub CLI from https://cli.github.com and run 'gh auth login'."
need jq "Install jq."
[ -n "${GITHUB_ORG:-}" ] || die "Set GITHUB_ORG in config.env."
OUT="$RESULTS_DIR/03-identity"
mkdir -p "$OUT"

keys='[]'
add() {  # add OWNER KIND JSON-ARRAY-OF-{key,title}
  keys=$(jq -n --argjson a "$keys" --argjson b "$3" --arg o "$1" --arg k "$2" \
    '$a + [$b[] | {owner: $o, kind: $k, key: .key, title: (.title // "")}]')
}

# list PATH: every item of a GitHub list, all pages, as one JSON array. Fails when GitHub refuses
# (gh then prints its error body on stdout, which must not be read as the list).
list() {
  local out
  out=$(gh api "$1" --paginate) || return 1
  jq -s 'add // []' <<<"$out"
}

type=$(gh api "users/$GITHUB_ORG" -q .type) \
  || die "Could not look up $GITHUB_ORG on GitHub (gh said why above). Is gh signed in ('gh auth status')?"
if [ "$type" = User ]; then
  members="$GITHUB_ORG"
  # Your own repos, private ones included; another user's public repos.
  if [ "$(gh api user -q .login 2>/dev/null)" = "$GITHUB_ORG" ]; then repos_path="user/repos?affiliation=owner"
  else repos_path="users/$GITHUB_ORG/repos"; fi
else
  log "Members of $GITHUB_ORG"
  members=$(list "orgs/$GITHUB_ORG/members" | jq -r '.[].login') \
    || { warn "Could not list the members of $GITHUB_ORG (gh said why above). Listing members needs the read:org scope."; members=""; }
  repos_path="orgs/$GITHUB_ORG/repos"
fi
for user in $members; do
  add "$user" auth "$(list "users/$user/keys" 2>/dev/null || echo '[]')"
  add "$user" signing "$(list "users/$user/ssh_signing_keys" 2>/dev/null || echo '[]')"
done

log "Deploy keys in $GITHUB_ORG repos"
repos=$(list "$repos_path" | jq -r '.[].full_name') \
  || { warn "Could not list the repos of $GITHUB_ORG (gh said why above)."; repos=""; }
for repo in $repos; do
  got=$(list "repos/$repo/keys" 2>/dev/null) || continue
  add "$repo" deploy "$got"
done

jq -n --arg org "$GITHUB_ORG" --argjson k "$keys" '{pqcinv: "github-keys", org: $org, keys: $k}' \
  > "$OUT/github-keys-$(safe_name "$GITHUB_ORG").json"
log "$(jq length <<<"$keys") keys written to $OUT/github-keys-$(safe_name "$GITHUB_ORG").json"
