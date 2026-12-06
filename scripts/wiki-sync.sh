#!/usr/bin/env bash
#
# wiki-sync.sh — mirror docs/ (the documentation source of truth) into the
# GitHub wiki repository (https://github.com/OWNER/REPO.wiki).
#
# Used by .github/workflows/wiki-sync.yml on every push to master; also
# runnable locally for testing:
#
#   scripts/wiki-sync.sh [TARGET_DIR]     sync into an existing directory
#                                         (e.g. a wiki clone); never pushes
#   WIKI_REMOTE=<url|path>                clone target override (tests)
#   DRY_RUN=true                          compute + show the diff; never pushes
#   WIKI_SRC_DIR=<dir>                    source directory (default: docs)
#
# Authentication (CI): WIKI_SYNC_TOKEN must hold a *classic* PAT with `repo`
# scope. GITHUB_TOKEN cannot write to wikis, and fine-grained PATs do not
# support them.
#
# Link rewriting (applied to the wiki copy only, so both destinations work):
#   ](Page.md#anchor)  ->  ](Page#anchor)
#                          wiki pages are addressed without the .md suffix
#   ](../FILE.md)      ->  ](https://github.com/OWNER/REPO/blob/master/FILE.md)
#                          files that exist only in the main repository

set -euo pipefail

SRC_DIR="${WIKI_SRC_DIR:-docs}"

log() { printf 'wiki-sync: %s\n' "$*"; }
die() { printf 'wiki-sync: error: %s\n' "$*" >&2; exit 1; }

# scrub_stream filters the PAT out of any git output that reaches the logs.
# Classic PATs are alphanumeric, so a literal sed substitution is safe.
scrub_stream() {
	sed "s|${WIKI_SYNC_TOKEN:-__NO_TOKEN__}|***REDACTED***|g"
}

# --- determine owner/repo ----------------------------------------------------

REPO_SLUG="${GITHUB_REPOSITORY:-}"
if [ -z "$REPO_SLUG" ]; then
	remote_url="$(git remote get-url origin 2>/dev/null || true)"
	REPO_SLUG="$(printf '%s\n' "$remote_url" | sed -E 's#^(https?://[^/]+/|git@[^:]+:)##; s#\.git$##')"
fi
case "$REPO_SLUG" in
*/*) ;;
*) die "cannot determine owner/repo (set GITHUB_REPOSITORY or configure an 'origin' remote)" ;;
esac

[ -d "$SRC_DIR" ] || die "source directory '$SRC_DIR/' not found — nothing to sync"
# Resolve to an absolute path: the script cds into the wiki clone below.
SRC_DIR="$(cd "$SRC_DIR" && pwd)"

# --- sync + rewrite -----------------------------------------------------------

rewrite_links() {
	# rewrite_links <dir>: make markdown links resolve on the wiki.
	local dir="$1" f tmp
	while IFS= read -r -d '' f; do
		tmp="$(mktemp)"
		if sed -E \
			-e "s@\]\(\.\./([^)#:[:space:]]+\.md)(#[^)]*)?@](https://github.com/${REPO_SLUG}/blob/master/\1\2@g" \
			-e "s@\]\((\./)?([^)#:[:space:]/]+)\.md(#[^)]*)?@](\2\3@g" \
			"$f" >"$tmp"; then
			mv "$tmp" "$f"
		else
			rm -f "$tmp"
			die "link rewrite failed for $f"
		fi
	done < <(find "$dir" -maxdepth 1 -name '*.md' -type f -print0)
}

sync_files() {
	# sync_files <dir>: mirror $SRC_DIR into <dir> and rewrite links.
	command -v rsync >/dev/null 2>&1 || die "rsync is required but not installed"
	rsync --archive --delete --exclude '.git' --exclude '.DS_Store' "${SRC_DIR}/" "$1/"
	rewrite_links "$1"
}

# --- local mode: sync into a given directory, never push ----------------------

TARGET_DIR="${1:-}"
if [ -n "$TARGET_DIR" ]; then
	[ -d "$TARGET_DIR" ] || die "target directory '$TARGET_DIR' does not exist"
	sync_files "$TARGET_DIR"
	log "synced ${SRC_DIR}/ -> ${TARGET_DIR}/ (local mode; links rewritten; nothing pushed)"
	exit 0
fi

# --- CI mode: clone the wiki, sync, commit, push -------------------------------

if [ -z "${WIKI_REMOTE:-}" ]; then
	[ -n "${WIKI_SYNC_TOKEN:-}" ] ||
		die "WIKI_SYNC_TOKEN is not set. Store a classic PAT with 'repo' scope as a repository secret: GITHUB_TOKEN cannot write to wikis, and fine-grained PATs do not support them."
	WIKI_REMOTE="https://x-access-token:${WIKI_SYNC_TOKEN}@github.com/${REPO_SLUG}.wiki.git"
fi

WORKDIR="$(mktemp -d)"
# shellcheck disable=SC2064 # expand WORKDIR now, on purpose
trap "rm -rf '$WORKDIR'" EXIT
WIKI="$WORKDIR/wiki"

log "cloning the wiki of ${REPO_SLUG} ..."
if ! git clone --quiet "$WIKI_REMOTE" "$WIKI" 2>&1 | scrub_stream; then
	die "could not clone ${REPO_SLUG}.wiki.git — is the wiki feature enabled? Create the first wiki page once in the web UI, then re-run this workflow."
fi

cd "$WIKI"

# Work on the branch the wiki actually serves. A fresh or empty clone can
# have an unborn HEAD, or a HEAD that points at a branch the remote lacks;
# fall back to the remote's branch, then to the wiki convention (master).
branch="$(git symbolic-ref --short HEAD 2>/dev/null || true)"
if [ -z "$branch" ] || ! git rev-parse --verify -q "refs/heads/$branch" >/dev/null; then
	remote_branch="$(git ls-remote --heads origin 2>/dev/null | head -n1 | awk '{print $2}' | sed 's#refs/heads/##')"
	branch="${remote_branch:-master}"
	if [ -n "$remote_branch" ]; then
		git checkout -q -B "$branch" "origin/$branch"
	else
		git checkout -q -B "$branch"
	fi
fi

sync_files "$WIKI"

git add -A
if git diff --cached --quiet; then
	log "wiki already matches ${SRC_DIR}/ — nothing to do."
	exit 0
fi

if [ "${DRY_RUN:-false}" = "true" ]; then
	log "DRY RUN — changes that would be pushed:"
	git --no-pager diff --cached --stat
	git --no-pager diff --cached | head -n 120
	exit 0
fi

commit_msg="Sync wiki from ${SRC_DIR}/"
if [ -n "${GITHUB_SHA:-}" ]; then
	commit_msg="${commit_msg} @ ${GITHUB_SHA:0:7}"
fi
git -c user.name='github-actions[bot]' \
	-c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
	commit --quiet -m "$commit_msg"
if ! git push --quiet origin "HEAD:refs/heads/${branch}" 2>&1 | scrub_stream; then
	die "git push to the wiki failed"
fi
log "wiki synced from ${SRC_DIR}/ onto branch ${branch}."
