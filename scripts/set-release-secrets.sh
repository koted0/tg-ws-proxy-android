#!/usr/bin/env bash
# Кладёт релизный keystore в секреты GitHub Actions репозитория, чтобы CI
# подписывал релизные APK постоянным ключом.
#
# Нужны: JDK (keytool) и GitHub CLI (gh), авторизованный владельцем репозитория
# (gh auth login). Пароль спрашивается без отображения и никуда не пишется.
#
#   scripts/set-release-secrets.sh путь/к/tgwsproxy-release.jks [alias]
#
# Без gh те же четыре секрета можно завести вручную: Settings -> Secrets and
# variables -> Actions -> New repository secret (см. README, «Подпись»).
set -euo pipefail

ks="${1:?usage: $0 path/to/release.jks [alias]}"
alias="${2:-tgwsproxy}"
repo="${REPO:-koted0/tg-ws-proxy-android}"
expected="$(dirname "$0")/../signing/release-cert.sha256"

[ -f "$ks" ] || { echo "keystore not found: $ks" >&2; exit 1; }
# «|| true»: пароль из файла или пайпа может быть без перевода строки.
read -rsp "Keystore password: " pw || true
echo

# Пароль и alias проверяются до отправки; отпечаток сверяется с репозиторием.
fp=$( (keytool -list -v -storetype PKCS12 -keystore "$ks" -alias "$alias" -storepass "$pw" 2>/dev/null || true) \
    | sed -n 's/^[[:space:]]*SHA256: //p' | head -1 | tr -d ':' | tr 'A-F' 'a-f')
[ -n "$fp" ] || { echo "cannot read the certificate (wrong password or alias?)" >&2; exit 1; }
if [ -f "$expected" ] && [ "$fp" != "$(tr -d ' \r\n' < "$expected")" ]; then
    echo "certificate $fp does not match signing/release-cert.sha256" >&2
    exit 1
fi

base64 < "$ks" | tr -d '\n' | gh secret set ANDROID_KEYSTORE_BASE64 --repo "$repo"
printf '%s' "$pw" | gh secret set ANDROID_KEYSTORE_PASSWORD --repo "$repo"
printf '%s' "$pw" | gh secret set ANDROID_KEY_PASSWORD --repo "$repo"
printf '%s' "$alias" | gh secret set ANDROID_KEY_ALIAS --repo "$repo"
echo "Secrets set for $repo (certificate SHA-256 $fp)."
