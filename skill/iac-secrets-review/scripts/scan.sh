#!/bin/sh
# POSIX sh scanner for SK050-R01 through SK050-R08.
# Reports only: file:line: RULE message (never prints secret values).

set -u

if [ "$#" -ne 1 ]; then
  echo "usage: scan.sh <path>" >&2
  exit 2
fi

target_path="$1"
if [ ! -e "$target_path" ]; then
  echo "error: path not found: $target_path" >&2
  exit 2
fi

found_any=0

scan_one_file() {
  file="$1"
  base=$(basename "$file")

  case "$base" in
    *.tfstate|*.tfstate.backup)
      if grep -q '"resources"[[:space:]]*:[[:space:]]*\[\]' "$file" 2>/dev/null; then
        return 0
      fi
      if [ -s "$file" ]; then
        echo "$file:1: SK050-R08 Versioned Terraform state file (.tfstate) committed to repository"
        found_any=1
      fi
      return 0
      ;;
    *.tf|*.tfvars|*.yaml|*.yml|*.pem|*.key)
      ;;
    *)
      return 0
      ;;
  esac

  awk -v file="$file" -v base="$base" '
    BEGIN {
      in_var = 0
      var_name = ""
      brace_depth = 0
      in_sec_gen = 0
      in_literals = 0
      in_k8s_data = 0
      is_k8s_secret = 0
      has_sops = 0
      hits = 0
    }
    {
      line = $0
      sub(/\r$/, "", line)
      if (line ~ /^[[:space:]]*sops:[[:space:]]*$/) {
        has_sops = 1
      }
      if (line ~ /^[[:space:]]*kind:[[:space:]]*"?Secret"?[[:space:]]*$/) {
        is_k8s_secret = 1
      }
    }
    line ~ /-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/ {
      printf "%s:%d: SK050-R06 Inline PEM private key detected\n", file, NR
      hits++
    }
    base ~ /\.tf$/ {
      trimmed = line
      sub(/^[[:space:]]+/, "", trimmed)
      if (trimmed ~ /^(#|\/\/)/ || trimmed == "") next

      if (!in_var && trimmed ~ /^variable[[:space:]]+"[^"]+"[[:space:]]*\{/) {
        in_var = 1
        var_name = trimmed
        sub(/^variable[[:space:]]+"/, "", var_name)
        sub(/"[[:space:]]*\{.*$/, "", var_name)
        brace_depth = 1
        next
      }
      if (in_var) {
        open_c = gsub(/\{/, "{", line)
        close_c = gsub(/\}/, "}", line)
        brace_depth = brace_depth + open_c - close_c
        if (trimmed ~ /^default[[:space:]]*=/) {
          val = trimmed
          sub(/^default[[:space:]]*=[[:space:]]*/, "", val)
          if (tolower(var_name) ~ /(password|passwd|pwd|secret|token|api_key|apikey|access_key|private_key|client_secret|auth_token|db_pass)/ && val ~ /^"[^"]+"/ && val !~ /^"(\$\{|REPLACE_|<REPLACE_)/) {
            printf "%s:%d: SK050-R01 Terraform variable defines a sensitive default value\n", file, NR
            hits++
          }
        }
        if (brace_depth <= 0) {
          in_var = 0
          var_name = ""
        }
        next
      }
      if (trimmed ~ /^[A-Za-z0-9_.-]+[[:space:]]*=/) {
        key = trimmed
        sub(/[[:space:]]*=.*$/, "", key)
        val = trimmed
        sub(/^[A-Za-z0-9_.-]+[[:space:]]*=[[:space:]]*/, "", val)
        if (key != "default" && tolower(key) ~ /(password|passwd|pwd|secret|token|api_key|apikey|access_key|private_key|client_secret|auth_token|db_pass)/ && val ~ /^"[^"]+"/ && val !~ /^"(\$\{|REPLACE_|<REPLACE_)/) {
          printf "%s:%d: SK050-R02 Hardcoded sensitive attribute in Terraform configuration\n", file, NR
          hits++
        }
      }
    }
    base ~ /\.tfvars$/ {
      trimmed = line
      sub(/^[[:space:]]+/, "", trimmed)
      if (trimmed ~ /^(#|\/\/)/ || trimmed == "") next
      if (trimmed ~ /^[A-Za-z0-9_.-]+[[:space:]]*=/) {
        key = trimmed
        sub(/[[:space:]]*=.*$/, "", key)
        val = trimmed
        sub(/^[A-Za-z0-9_.-]+[[:space:]]*=[[:space:]]*/, "", val)
        if (tolower(key) ~ /(password|passwd|pwd|secret|token|api_key|apikey|access_key|private_key|client_secret|auth_token|db_pass)/ && val ~ /^"[^"]+"/ && val !~ /^"(\$\{|REPLACE_|<REPLACE_)/) {
          printf "%s:%d: SK050-R05 Versioned .tfvars file defines sensitive key\n", file, NR
          hits++
        }
      }
    }
    base ~ /\.(yaml|yml)$/ {
      if (has_sops) next
      trimmed = line
      sub(/^[[:space:]]+/, "", trimmed)
      if (trimmed ~ /^#/ || trimmed == "") next

      if (trimmed ~ /^secretGenerator:/) {
        in_sec_gen = 1
        in_literals = 0
        next
      }
      if (in_sec_gen && trimmed ~ /^literals:/) {
        in_literals = 1
        next
      }
      if (in_sec_gen && in_literals && trimmed ~ /^-[[:space:]]*[A-Za-z0-9_.-]+=[^[:space:]]+/) {
        printf "%s:%d: SK050-R04 Kustomize secretGenerator defines inline literal\n", file, NR
        hits++
        next
      }

      if (is_k8s_secret && (trimmed == "data:" || trimmed == "stringData:")) {
        in_k8s_data = 1
        next
      }
      if (is_k8s_secret && in_k8s_data) {
        if (line ~ /^[^[:space:]]/) {
          in_k8s_data = 0
        } else if (trimmed ~ /^[A-Za-z0-9_.-]+:[[:space:]]*[^[:space:]#]+/) {
          printf "%s:%d: SK050-R07 Kubernetes Secret manifest contains committed secret data\n", file, NR
          hits++
          next
        }
      }

      if (!is_k8s_secret && !in_sec_gen && trimmed ~ /^[A-Za-z0-9_.-]+:[[:space:]]*[^[:space:]#]+/) {
        key = trimmed
        sub(/:.*$/, "", key)
        val = trimmed
        sub(/^[A-Za-z0-9_.-]+:[[:space:]]*/, "", val)
        lkey = tolower(key)
        if (lkey !~ /(existingsecret|secretname|secretkey|secretref)/ && lkey ~ /(password|passwd|pwd|secret|token|api_key|apikey|access_key|private_key|client_secret|auth_token|db_pass)/ && val !~ /^(""|\x27\x27|null|~|\{\{|<REPLACE_|REPLACE_)/) {
          printf "%s:%d: SK050-R03 Helm values file contains literal credential\n", file, NR
          hits++
        }
      }
    }
    END {
      if (hits > 0) exit 10
    }
  ' "$file"
  rc=$?
  if [ "$rc" -eq 10 ]; then
    found_any=1
  fi
}

if [ -f "$target_path" ]; then
  scan_one_file "$target_path"
else
  file_list=$(find "$target_path" -type f | LC_ALL=C sort)
  for item in $file_list; do
    scan_one_file "$item"
  done
fi

if [ "$found_any" -ne 0 ]; then
  exit 1
fi
exit 0
