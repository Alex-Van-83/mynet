#!/usr/bin/env bash
# Shared discovery helpers for Server1 (source this file; do not execute).

AWG0_CONF_CANDIDATES=(
  /opt/amnezia/awg/awg0.conf
  /opt/amnezia/amnezia-awg/awg0.conf
  /etc/amnezia/amneziawg/awg0.conf
)

_first_match() {
  local names="$1" pattern="$2" mode="${3:-E}"
  printf '%s\n' "${names}" | grep -"${mode}" "${pattern}" | head -1 | tr -d '\r\n'
}

pick_amnezia_container() {
  local names name
  names="$(docker ps --format '{{.Names}}' 2>/dev/null | grep -v '^mynet' || true)"
  [ -n "${names}" ] || return 1
  name="$(_first_match "${names}" '^amnezia-awg2$' E)"
  [ -n "${name}" ] && { printf '%s' "${name}"; return 0; }
  name="$(_first_match "${names}" '^amnezia-awg$' E)"
  [ -n "${name}" ] && { printf '%s' "${name}"; return 0; }
  name="$(_first_match "${names}" '^amnezia-awg' E)"
  [ -n "${name}" ] && { printf '%s' "${name}"; return 0; }
  name="$(_first_match "${names}" 'amnezia|awg' E)"
  [ -n "${name}" ] && { printf '%s' "${name}"; return 0; }
  return 1
}

find_awg0_conf() {
  local container="$1" p
  for p in "${AWG0_CONF_CANDIDATES[@]}"; do
    if docker exec "${container}" test -f "${p}" 2>/dev/null; then
      printf '%s' "${p}"
      return 0
    fi
  done
  return 1
}

discover_gateway_ip() {
  local container="$1" conf address_line host_cidr
  conf="$(find_awg0_conf "${container}" || true)"
  if [ -n "${conf}" ]; then
    address_line="$(docker exec "${container}" sh -c "grep -E '^[[:space:]]*Address[[:space:]]*=' '${conf}' | head -1" || true)"
    host_cidr="$(printf '%s' "${address_line}" | sed -E 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*//; s/[[:space:]]+$//; s/,.*//')"
    if [[ "${host_cidr}" =~ ^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+) ]]; then
      printf '%s' "${BASH_REMATCH[1]}"
      return 0
    fi
  fi
  printf '10.8.1.1'
}

discover_client_subnet() {
  local gw
  gw="$(discover_gateway_ip "$1")"
  if [[ "${gw}" =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+$ ]]; then
    printf '%s.0/24' "${BASH_REMATCH[1]}"
    return 0
  fi
  printf '10.8.1.0/24'
}
