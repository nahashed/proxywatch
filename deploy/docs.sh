#!/usr/bin/env bash
# Build the site from the same bilingual Markdown that ships in the archives.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
version=$(awk -F'"' '/^version = / {print $2; exit}' Cargo.toml)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
chapters=(quickstart install entware commands ports subscriptions checks routing home gateway alerts automation zapret interfaces tun reference troubleshooting build)
out=$PWD/target/site
mkdir -p "$out/ru"
work=$(mktemp -d "$PWD/target/book.XXXXXXXX")
trap 'rm -r -- "$work"' EXIT

for lang in en ru; do
    prefix=
    if [[ $lang == ru ]]; then prefix=ru/; fi
    sed -E "s/Proxywatch [0-9]+\.[0-9]+\.[0-9]+/Proxywatch $version/g" \
        "site/$lang/index.html" > "$out/${prefix}index.html"
done
mkdir -p "$out/assets"
cp -R site/assets/. "$out/assets/"

for lang in en ru; do
    if [[ $lang == en ]]; then
        suffix= prefix= other=ru other_path=../ru/guide other_name=Русский
        title="Proxywatch Guide" missing="Page not found"
    else
        suffix=.ru prefix=ru/ other=en other_path=../../guide other_name=English
        title="Руководство Proxywatch" missing="Страница не найдена"
    fi
    book=$work/$lang
    dest=$out/${prefix}guide
    mkdir -p "$book/src" "$book/theme"
    cp site/assets/tokens.css site/theme/proxywatch.css site/theme/guide.js "$book/theme/"
    cp site/assets/mark.svg "$book/theme/favicon.svg"
    cat > "$book/book.toml" <<TOML
[book]
title = "$title"
language = "$lang"

[build]
create-missing = false

[output.html]
site-url = "/proxywatch/${prefix}guide/"
git-repository-url = "https://github.com/nahashed/proxywatch"
additional-css = ["theme/tokens.css", "theme/proxywatch.css"]
additional-js = ["theme/guide.js"]
no-section-label = true
hash-files = false

[output.html.print]
enable = false
TOML

    navigation() {
        cat <<HTML
<nav class="pw-nav">
  <a class="pw-home" href="../"><img src="favicon.svg" width="28" height="28" alt="">Proxywatch</a>
  <span class="pw-version">v$version</span>
  <a class="pw-language" href="$other_path/$1.html" lang="$other" hreflang="$other">$other_name</a>
</nav>

HTML
    }
    printf '# %s\n\n' "$title" > "$book/src/SUMMARY.md"
    for chapter in "${chapters[@]}"; do
        source=docs/$chapter$suffix.md
        heading=$(sed -n 's/^# //p' "$source")
        [[ -n $heading && $heading != *$'\n'* ]]
        printf -- '- [%s](%s.md)\n' "$heading" "$chapter" >> "$book/src/SUMMARY.md"
        # Replace the offline language links and keep chapter URLs parallel.
        navigation "$chapter" > "$book/src/$chapter.md"
        sed '1,2d; s/\.ru\.md\([)#]\)/.md\1/g' "$source" >> "$book/src/$chapter.md"
    done
    navigation index > "$book/src/404.md"
    printf '<h1>%s</h1>\n\n[%s](index.md)\n' "$missing" "$title" >> "$book/src/404.md"
    mdbook build "$book" --dest-dir "$dest"
    cp -R site/assets/fonts "$dest/theme/"
    test -s "$dest/theme/tokens.css"
    test -s "$dest/theme/proxywatch.css"
    test -s "$dest/searchindex.js"
done
cat site/theme/search-ru.js >> "$out/ru/guide/searchindex.js"
cp "$out/guide/404.html" "$out/404.html"
