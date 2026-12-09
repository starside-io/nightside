#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Prints the release targets, one per line, from the `targets` list in
# dist-workspace.toml, the one place they are written down. Run from the
# repository root.

set -eu

sed -n '/^targets = \[/,/^\]/p' dist-workspace.toml | sed -n 's/^ *"\([^"]*\)",*$/\1/p'
