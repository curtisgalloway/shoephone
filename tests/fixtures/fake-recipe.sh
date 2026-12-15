#!/bin/sh
# SPDX-FileCopyrightText: 2026 Curtis Galloway
# SPDX-License-Identifier: Apache-2.0
#
# A stand-in for a recipe's program in the executor's tests.
#
#   fake-recipe.sh <record file> <mode> [more...]
#
# It appends to the record file its argv ("arg:" lines), its environment
# ("env:" lines), its working directory ("cwd:"), the path it was started as
# ("self:") and its open descriptors ("fd:" lines). It then writes one marker
# line to standard output and one to standard error, and does what the mode
# says:
#
#   ok               nothing more; exits 0
#   result <line>... writes each remaining argument as a line to descriptor 3
#   partial <text>   writes <text> to descriptor 3 with no newline at its end
#   leak             writes to descriptor 3: "token=" and the value of
#                    RECIPE_TOKEN, "short=" and the value of RECIPE_SHORT, and
#                    "safe=fine"; also prints RECIPE_TOKEN on standard output
#                    and standard error
#   flood <bytes>    writes that many bytes of "a" to descriptor 3
#   fail <status>    writes "id=abc123" to descriptor 3, exits with <status>
#   chatter <bytes>  writes that many bytes of "o" to standard output and as
#                    many of "e" to standard error, then "id=abc123" to
#                    descriptor 3
#   hang             starts a background sleep, records its pid ("child:") and
#                    its own ("pid:"), then waits for it (30 s)
#
# Only absolute paths are used, because the executor passes no PATH.

rec="${1:?record file}"
mode="${2:?mode}"
{
    printf 'call\n'
    for a in "$@"; do
        printf 'arg:%s\n' "$a"
    done
    /usr/bin/env | /usr/bin/sed 's/^/env:/'
    printf 'cwd:%s\n' "$(pwd)"
    printf 'self:%s\n' "$0"
    /bin/ls /dev/fd | /usr/bin/sed 's/^/fd:/'
} >>"$rec"

printf 'stdout-marker-%s\n' "$mode"
printf 'stderr-marker-%s\n' "$mode" >&2

case "$mode" in
    ok) ;;
    result)
        shift 2
        for line in "$@"; do
            printf '%s\n' "$line" >&3
        done
        ;;
    partial)
        printf '%s' "$3" >&3
        ;;
    leak)
        printf 'token=%s\n' "$RECIPE_TOKEN" >&3
        printf 'short=%s\n' "$RECIPE_SHORT" >&3
        printf 'safe=fine\n' >&3
        printf 'the token is %s\n' "$RECIPE_TOKEN"
        printf 'the token is %s\n' "$RECIPE_TOKEN" >&2
        ;;
    flood)
        /usr/bin/head -c "$3" /dev/zero | /usr/bin/tr '\0' a >&3
        ;;
    fail)
        printf 'id=abc123\n' >&3
        exit "$3"
        ;;
    chatter)
        /usr/bin/head -c "$3" /dev/zero | /usr/bin/tr '\0' o
        /usr/bin/head -c "$3" /dev/zero | /usr/bin/tr '\0' e >&2
        printf 'id=abc123\n' >&3
        ;;
    hang)
        /bin/sleep 30 &
        printf 'child:%s\n' "$!" >>"$rec"
        printf 'pid:%s\n' "$$" >>"$rec"
        wait
        ;;
    *)
        exit 64
        ;;
esac
