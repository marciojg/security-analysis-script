#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./extract_deps.sh repos.json [output_dir]

Input JSON format (array of objects):
  [
    {"name":"git@host:org/repo.git","ref":"main"},
    {"name":"git@host:org/repo2.git","sha":"abcdef"}
  ]

Output:
  CSV file in output_dir (default: .) named deps_YYYYmmdd_HHMMSS.csv
  Columns: nome_repo,ref,arquivo,nome_dependencia,versao_dependencia

Notes:
  - Uses git archive --remote (server must allow it).
EOF
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

csv_escape() {
  local s="$1"
  s=${s//\"/\"\"}
  printf '"%s"' "$s"
}

emit_csv() {
  local repo="$1" ref="$2" file="$3" dep="$4" ver="$5"
  printf '%s,%s,%s,%s,%s\n' \
    "$(csv_escape "$repo")" \
    "$(csv_escape "$ref")" \
    "$(csv_escape "$file")" \
    "$(csv_escape "$dep")" \
    "$(csv_escape "$ver")" >> "$OUTPUT"
}

get_file() {
  local repo="$1" ref="$2" path="$3" dir="$4"
  if [[ -f "$dir/$path" ]]; then
    cat "$dir/$path"
  else
    return 1
  fi
}

clone_repo() {
  local repo="$1" ref="$2" dir
  dir=$(mktemp -d)
  git init -q "$dir"
  git -C "$dir" remote add origin "$repo"
  if ! git -C "$dir" fetch -q --depth 1 origin "$ref"; then
    rm -rf "$dir"
    return 1
  fi
  if ! git -C "$dir" checkout -q FETCH_HEAD; then
    rm -rf "$dir"
    return 1
  fi
  printf '%s' "$dir"
}

parse_gemfile_lock() {
  local repo="$1" ref="$2"
  awk '
    {
      line = $0
      if (substr(line,1,4) != "    ") next
      if (substr(line,5,1) == " ") next
      line = substr(line,5)
      sp = index(line, " ")
      if (sp > 1) {
        name = substr(line, 1, sp - 1)
      } else {
        name = line
      }
      l = index(line, "(")
      r = index(line, ")")
      if (l > 0 && r > l) {
        version = substr(line, l + 1, r - l - 1)
        print name "\t" version
      }
    }
  ' | while IFS=$'\t' read -r name version; do
    emit_csv "$repo" "$ref" "Gemfile.lock" "$name" "$version"
  done
}

clean_token() {
  local t="$1"
  t="${t%,}"
  t="${t%\\}"
  t="${t#\"}"
  t="${t%\"}"
  t="${t#\'}"
  t="${t%\'}"
  printf '%s' "$t"
}

should_skip_token() {
  local t="$1"
  [[ -z "$t" ]] && return 0
  [[ "$t" == "." || "$t" == ".." ]] && return 0
  [[ "$t" == *'$'* ]] && return 0
  [[ "$t" == *"://"* ]] && return 0
  [[ "$t" == /* || "$t" == ./* || "$t" == ../* ]] && return 0
  if [[ "$t" == */* && "$t" != @*/* ]]; then
    return 0
  fi
  case "$t" in
    *.txt|*.lock|*.cfg|*.ini) return 0 ;;
  esac
  return 1
}

parse_token() {
  local token="$1"
  local name="" version="undefined" explicit=0

  if [[ "$token" == *"=="* ]]; then
    name="${token%%==*}"
    version="${token#*==}"
    explicit=1
  elif [[ "$token" == *"="* ]]; then
    name="${token%%=*}"
    version="${token#*=}"
    explicit=1
  elif [[ "$token" == *@* ]]; then
    if [[ "$token" != @* ]] || [[ "${token:1}" == *@* ]]; then
      name="${token%@*}"
      version="${token##*@}"
      explicit=1
    else
      name="$token"
    fi
  else
    name="$token"
  fi

  printf '%s\t%s\t%s' "$name" "$version" "$explicit"
}

parse_pkg_tokens() {
  local repo="$1" ref="$2" tokens="$3"
  local token name version explicit
  for token in $tokens; do
    token="$(clean_token "$token")"
    [[ -z "$token" ]] && continue
    case "$token" in
      "&&"|"||"|"|") break ;;
    esac
    [[ "$token" == -* ]] && continue
    if should_skip_token "$token"; then
      continue
    fi
    IFS=$'\t' read -r name version explicit <<< "$(parse_token "$token")"
    [[ -z "$name" ]] && continue
    emit_csv "$repo" "$ref" "Dockerfile" "$name" "$version"
  done
}

parse_pip_tokens() {
  local repo="$1" ref="$2" tokens="$3"
  local token name version explicit
  local skip_next=0
  for token in $tokens; do
    token="$(clean_token "$token")"
    [[ -z "$token" ]] && continue
    if [[ "$skip_next" -eq 1 ]]; then
      skip_next=0
      continue
    fi
    case "$token" in
      -r|--requirement) skip_next=1; continue ;;
    esac
    [[ "$token" == -* ]] && continue
    if should_skip_token "$token"; then
      continue
    fi
    IFS=$'\t' read -r name version explicit <<< "$(parse_token "$token")"
    [[ -z "$name" ]] && continue
    emit_csv "$repo" "$ref" "Dockerfile" "$name" "$version"
  done
}

parse_gem_tokens() {
  local repo="$1" ref="$2" tokens="$3"
  local token name version explicit
  local pending="" expect_version=0
  for token in $tokens; do
    token="$(clean_token "$token")"
    [[ -z "$token" ]] && continue
    if [[ "$expect_version" -eq 1 ]]; then
      if [[ -n "$pending" ]]; then
        emit_csv "$repo" "$ref" "Dockerfile" "$pending" "$token"
        pending=""
      fi
      expect_version=0
      continue
    fi
    case "$token" in
      -v|--version) expect_version=1; continue ;;
      --version=*)
        if [[ -n "$pending" ]]; then
          emit_csv "$repo" "$ref" "Dockerfile" "$pending" "${token#*=}"
          pending=""
        fi
        continue
        ;;
    esac
    [[ "$token" == -* ]] && continue
    if should_skip_token "$token"; then
      continue
    fi
    IFS=$'\t' read -r name version explicit <<< "$(parse_token "$token")"
    [[ -z "$name" ]] && continue
    if [[ "$explicit" -eq 1 ]]; then
      emit_csv "$repo" "$ref" "Dockerfile" "$name" "$version"
      pending=""
    else
      if [[ -n "$pending" ]]; then
        emit_csv "$repo" "$ref" "Dockerfile" "$pending" "undefined"
      fi
      pending="$name"
    fi
  done
  if [[ -n "$pending" ]]; then
    emit_csv "$repo" "$ref" "Dockerfile" "$pending" "undefined"
  fi
}

parse_from_image() {
  local repo="$1" ref="$2" image="$3"
  local name="" version="undefined" last
  if [[ "$image" == *@* ]]; then
    name="${image%%@*}"
    version="${image#*@}"
  else
    last="${image##*/}"
    if [[ "$last" == *:* ]]; then
      version="${last##*:}"
      name="${image%:*}"
    else
      name="$image"
    fi
  fi
  [[ -n "$name" ]] && emit_csv "$repo" "$ref" "Dockerfile" "$name" "$version"
}

parse_run_cmd() {
  local repo="$1" ref="$2" cmd="$3"
  local parts part
  parts=$(printf '%s' "$cmd" | sed -E 's/&&/\n/g; s/;/\n/g')
  while IFS= read -r part; do
    part="${part#"${part%%[![:space:]]*}"}"
    part="${part%"${part##*[![:space:]]}"}"
    [[ -z "$part" ]] && continue
    if [[ "$part" =~ ^(apt-get|apt)[[:space:]]+install[[:space:]]+(.+) ]]; then
      parse_pkg_tokens "$repo" "$ref" "${BASH_REMATCH[2]}"
    elif [[ "$part" =~ ^apk[[:space:]]+add[[:space:]]+(.+) ]]; then
      parse_pkg_tokens "$repo" "$ref" "${BASH_REMATCH[1]}"
    elif [[ "$part" =~ ^(yum|dnf|microdnf)[[:space:]]+install[[:space:]]+(.+) ]]; then
      parse_pkg_tokens "$repo" "$ref" "${BASH_REMATCH[2]}"
    elif [[ "$part" =~ ^pacman[[:space:]].*-S[[:space:]]+(.+) ]]; then
      parse_pkg_tokens "$repo" "$ref" "${BASH_REMATCH[1]}"
    elif [[ "$part" =~ ^pip3?[[:space:]]+install[[:space:]]+(.+) ]]; then
      parse_pip_tokens "$repo" "$ref" "${BASH_REMATCH[1]}"
    elif [[ "$part" =~ ^npm[[:space:]]+install[[:space:]]+(.+) ]]; then
      parse_pkg_tokens "$repo" "$ref" "${BASH_REMATCH[1]}"
    elif [[ "$part" =~ ^yarn[[:space:]]+add[[:space:]]+(.+) ]]; then
      parse_pkg_tokens "$repo" "$ref" "${BASH_REMATCH[1]}"
    elif [[ "$part" =~ ^gem[[:space:]]+install[[:space:]]+(.+) ]]; then
      parse_gem_tokens "$repo" "$ref" "${BASH_REMATCH[1]}"
    elif [[ "$part" =~ ^bundle[[:space:]]+add[[:space:]]+(.+) ]]; then
      parse_gem_tokens "$repo" "$ref" "${BASH_REMATCH[1]}"
    fi
  done <<< "$parts"
}

process_docker_line() {
  local repo="$1" ref="$2" line="$3"
  line="${line#"${line%%[![:space:]]*}"}"
  [[ -z "$line" ]] && return
  if [[ "$line" =~ ^[Ff][Rr][Oo][Mm][[:space:]]+ ]]; then
    local image
    image=$(printf '%s' "$line" | awk '{for (i=2;i<=NF;i++) if ($i !~ /^--/) {print $i; exit}}')
    parse_from_image "$repo" "$ref" "$image"
  elif [[ "$line" =~ ^[Rr][Uu][Nn][[:space:]]+ ]]; then
    local cmd
    cmd=$(printf '%s' "$line" | sed -E 's/^[Rr][Uu][Nn][[:space:]]+//')
    parse_run_cmd "$repo" "$ref" "$cmd"
  fi
}

parse_dockerfile() {
  local repo="$1" ref="$2"
  local acc="" line trimmed
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    line="${line%"${line##*[![:space:]]}"}"
    if [[ "$line" == *\\ ]]; then
      line="${line%\\}"
      acc+="$line "
      continue
    fi
    acc+="$line"
    process_docker_line "$repo" "$ref" "$acc"
    acc=""
  done
  if [[ -n "$acc" ]]; then
    process_docker_line "$repo" "$ref" "$acc"
  fi
}

main() {
  if [[ $# -lt 1 ]]; then
    usage
    exit 1
  fi

  require_cmd jq
  require_cmd git
  require_cmd date

local input="$1"
  local out_dir="${2:-.}"
  local timestamp
  timestamp=$(date +%Y%m%d_%H%M%S)
  OUTPUT="$out_dir/deps_${timestamp}.csv"

  printf 'nome_repo,ref,arquivo,nome_dependencia,versao_dependencia\n' > "$OUTPUT"

  jq -c '.[]' "$input" | while IFS= read -r row; do
    local repo ref
    repo=$(jq -r '.name // .repo // empty' <<<"$row")
    ref=$(jq -r '.ref // .sha // .branch // empty' <<<"$row")
    if [[ -z "$repo" || -z "$ref" ]]; then
      echo "Skipping entry with missing name/ref: $row" >&2
      continue
    fi

    local repo_dir
    if ! repo_dir=$(clone_repo "$repo" "$ref"); then
      echo "Failed to fetch $repo@$ref" >&2
      continue
    fi

    if get_file "$repo" "$ref" "Gemfile.lock" "$repo_dir" | parse_gemfile_lock "$repo" "$ref"; then
      :
    else
      echo "Gemfile.lock not found for $repo@$ref" >&2
    fi

    if get_file "$repo" "$ref" "Dockerfile" "$repo_dir" | parse_dockerfile "$repo" "$ref"; then
      :
    else
      echo "Dockerfile not found for $repo@$ref" >&2
    fi

    rm -rf "$repo_dir"
  done

  echo "CSV generated: $OUTPUT" >&2
}

main "$@"
