#!/usr/bin/env sh
update_subtree() {
    # set parameters
    REMOTE="$1"
    LOCAL_SUBDIR="$2"

    # get content from repository
    git fetch "$REMOTE"
    FETCH_HEAD="$(git describe --always FETCH_HEAD)"

    MESSAGE="Merge subtree $LOCAL_SUBDIR from $REMOTE $FETCH_HEAD"

    # merge or add the subtree into the worktree
    git subtree merge --squash --prefix src/"$LOCAL_SUBDIR" "$FETCH_HEAD" --message "$MESSAGE" ||
        git subtree add --squash --prefix src/"$LOCAL_SUBDIR" "$FETCH_HEAD" --message "$MESSAGE"
}

# subtrees
update_subtree https://github.com/bitcoin-core/secp256k1 secp256k1
