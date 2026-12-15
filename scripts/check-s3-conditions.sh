#!/usr/bin/env bash
# Qualify the single-object conditional operations used by the backup lock.
set -euo pipefail
if [[ $# != 3 || $1 != https://* || -z $2 || -z $3 ]]; then
    echo "Usage: bash scripts/check-s3-conditions.sh HTTPS_ENDPOINT TEST_BUCKET REGION" >&2
    exit 2
fi
export AWS_PAGER="" AWS_MAX_ATTEMPTS=1 AWS_EC2_METADATA_DISABLED=true
dir=$(mktemp -d)
trap 'rm -f "$dir"/{a,b,actual,a.out,b.out,a.err,b.err,delete.err}; rmdir "$dir"' EXIT
suffix=$(openssl rand -hex 16)
key="registry-qualification/$suffix"
api=(aws --endpoint-url "$1" --region "$3" s3api)
target=(--bucket "$2" --key "$key")
printf 'Test object: %s\n' "$key"
for contender in a b; do
    printf '%s' "$contender" > "$dir/$contender"
    "${api[@]}" put-object "${target[@]}" --body "$dir/$contender" --if-none-match '*' \
        --query '[ETag, VersionId]' --output text > "$dir/$contender.out" 2>"$dir/$contender.err" &
    if [[ $contender == a ]]; then pid_a=$!; else pid_b=$!; fi
done
a=0
b=0
wait "$pid_a" || a=$?
wait "$pid_b" || b=$?
if ((a == 0 && b != 0)); then
    winner=a
    loser=b
elif ((b == 0 && a != 0)); then
    winner=b
    loser=a
else
    echo "Expected exactly one successful conditional create (a=$a, b=$b)." >&2
    exit 1
fi
grep -Eq 'PreconditionFailed|ConditionalRequestConflict|\((409|412)\)' "$dir/$loser.err"
read -r etag object_version < "$dir/$winner.out"
[[ -n $etag && $etag != None && $etag != '*' ]]
if "${api[@]}" delete-object "${target[@]}" --if-match '"nonmatching-etag"' > /dev/null 2>"$dir/delete.err"; then
    echo "Provider accepted a deletion with the wrong ETag." >&2
    exit 1
fi
grep -Eq 'PreconditionFailed|\(412\)' "$dir/delete.err"
"${api[@]}" get-object "${target[@]}" "$dir/actual" > /dev/null
cmp "$dir/$winner" "$dir/actual"
deleted=$("${api[@]}" delete-object "${target[@]}" --if-match "$etag" \
    --query '[DeleteMarker, VersionId]' --output text)
read -r delete_marker marker_version <<< "$deleted"
if "${api[@]}" head-object "${target[@]}" > /dev/null 2>"$dir/delete.err"; then
    echo "The object is still visible after deletion." >&2
    exit 1
fi
grep -Eq 'NotFound|NoSuchKey|\(404\)' "$dir/delete.err"
# A conditional DELETE on a versioned bucket hides the live object. Remove
# exactly the test versions returned by S3, deleting the data before its marker.
if [[ -n $object_version && $object_version != None && $object_version != "$marker_version" ]]; then
    "${api[@]}" delete-object "${target[@]}" --version-id "$object_version" > /dev/null
fi
if [[ $delete_marker == True ]]; then
    [[ -n $marker_version && $marker_version != None ]]
    "${api[@]}" delete-object "${target[@]}" --version-id "$marker_version" > /dev/null
fi
echo "Conditional creation, authenticated readback and ETag-conditional deletion passed."
