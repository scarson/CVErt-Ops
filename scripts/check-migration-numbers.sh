#!/usr/bin/env bash
# ABOUTME: Checks that the migrations a commit adds are numbered above every migration of its base.
# ABOUTME: golang-migrate never applies a lower number to a database that is past it, and refuses two files with one number.
#
# Usage: scripts/check-migration-numbers.sh [base]
# base is a commit; the default is the first parent of HEAD, which is the base branch both for the
# merge commit CI tests of a pull request and for a merged pull request.
set -euo pipefail

base=${1:-HEAD^1}

# list prints the migration files of a commit, without their directory.
list() {
  git ls-tree --name-only "$1" migrations/ | sed 's#^migrations/##' | grep -E '\.sql$' | LC_ALL=C sort || true
}

git rev-parse --verify --quiet "$base^{commit}" >/dev/null || {
  echo "there is no commit $base; the checkout needs the history back to it" >&2
  exit 2
}
before=$(list "$base")
after=$(list HEAD)
highest=$(tail -n 1 <<<"$before" | cut -d_ -f1)
failed=0

fail() {
  echo "$1" >&2
  failed=1
}

while read -r file; do
  [ -n "$file" ] && fail "migrations/$file is in the base and is gone or renamed; databases have applied it"
done < <(LC_ALL=C comm -23 <(echo "$before") <(echo "$after"))

while read -r file; do
  [ -n "$file" ] || continue
  number=${file%%_*}
  if [[ ! $file =~ ^[0-9]{6}_[a-z0-9_]+\.(up|down)\.sql$ ]]; then
    fail "migrations/$file is not named NNNNNN_name.up.sql or NNNNNN_name.down.sql"
  elif [[ -n $highest && ! $number > $highest ]]; then
    fail "migrations/$file must have a number above $highest, the highest of the base; rename it to the next free number"
  fi
done < <(LC_ALL=C comm -13 <(echo "$before") <(echo "$after"))

for direction in up down; do
  while read -r number; do
    [ -n "$number" ] && fail "two migrations have the number $number ($direction)"
  done < <(grep -E "\.$direction\.sql\$" <<<"$after" | cut -d_ -f1 | uniq -d)
done

while read -r name; do
  [ -n "$name" ] && fail "migration $name has no .up.sql or no .down.sql"
done < <(sed -E 's/\.(up|down)\.sql$//' <<<"$after" | uniq -u)

[ "$failed" -eq 0 ] && echo "migration numbers are in order; the highest is $(tail -n 1 <<<"$after" | cut -d_ -f1)"
exit "$failed"
