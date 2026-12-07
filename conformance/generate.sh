#!/usr/bin/env sh
# Regenerates conformance/fixtures from onelogin/php-saml 4.6.0 on PHP 8.4.
# Run directly or through `scripts/kit parity regenerate`, which uses the PHP image pinned in parity.toml.
set -eu
cd "$(dirname "$0")/php"

if command -v php8.4 >/dev/null 2>&1; then
    PHP_BIN="php8.4"
else
    PHP_BIN="php"
fi

COMPOSER_BIN="$(command -v composer)"
"$PHP_BIN" "$COMPOSER_BIN" install --no-interaction --no-progress --quiet
"$PHP_BIN" generate.php
