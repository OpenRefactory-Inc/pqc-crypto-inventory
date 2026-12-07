#!/usr/bin/env bash
# github-keys.sh: SSH keys registered on GitHub by your organization's members and repos.
#
# These keys open your code and sign your commits, and they are often years old.
# Needs the GitHub CLI (gh), signed in with read access to the organization.
# Deploy keys are only listed for repos where you are an admin; others are skipped.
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

log "Members of $GITHUB_ORG"
for user in $(gh api "orgs/$GITHUB_ORG/members" --paginate -q '.[].login'); do
  add "$user" auth "$(gh api "users/$user/keys" --paginate 2>/dev/null || echo '[]')"
  add "$user" signing "$(gh api "users/$user/ssh_signing_keys" --paginate 2>/dev/null || echo '[]')"
done

log "Deploy keys in $GITHUB_ORG repos"
for repo in $(gh api "orgs/$GITHUB_ORG/repos" --paginate -q '.[].full_name'); do
  got=$(gh api "repos/$repo/keys" --paginate 2>/dev/null) || continue
  add "$repo" deploy "$got"
done

jq -n --arg org "$GITHUB_ORG" --argjson k "$keys" '{pqcinv: "github-keys", org: $org, keys: $k}' \
  > "$OUT/github-keys-$(safe_name "$GITHUB_ORG").json"
log "$(jq length <<<"$keys") keys written to $OUT/github-keys-$(safe_name "$GITHUB_ORG").json"
