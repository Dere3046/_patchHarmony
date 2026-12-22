#!/bin/sh
# Use the pinned, public KMSDK and its upstream library registry.
set -eu

cd "$(dirname "$0")/.."

SDKREV=$(cat .sdk-version)
SDK_URL=https://github.com/Dere3046/KMSDK.git

case $SDKREV in
''|*[!0-9a-f]*)
	echo 'Expected a commit ID in .sdk-version' >&2
	exit 1
	;;
esac

if [ ! -e .sdk/.git ]; then
	git clone --no-checkout "$SDK_URL" .sdk
elif ! git -C .sdk cat-file -e "$SDKREV^{commit}" 2>/dev/null; then
	git -C .sdk fetch "$SDK_URL" "$SDKREV"
fi
git -C .sdk checkout -q --detach "$SDKREV"

# Older checkouts may still have cached clones from the fork. Fetch missing
# commits from upstream without rewriting anyone's remotes.
while read -r name rev _; do
	case $name in ''|'#'*) continue ;; esac
	if [ -e "deps/$name/.git" ] && [ "$rev" != - ] &&
	   ! git -C "deps/$name" cat-file -e "$rev^{commit}" 2>/dev/null; then
		url=$(awk -v lib="$name" '$1 == lib { print $2; exit }' .sdk/libs.lst)
		git -C "deps/$name" fetch "$url" "$rev"
	fi
done < deps.lst

exec .sdk/scripts/sdk install
