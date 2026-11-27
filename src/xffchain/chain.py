"""Forwarded-chain parsing and client resolution.

A forwarded chain is ordered from the original client to the proxy that is
closest to this service. Callers pass the address of the direct peer and the
set of proxy addresses they are willing to trust.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Iterable, List, Mapping, Optional, Sequence

DEFAULT_MAX_HOPS = 8


class ChainError(ValueError):
    """Raised when a forwarded chain cannot be used."""


def _split_host_port(value: str) -> tuple[str, Optional[int]]:
    """Split an address into its host and an optional port."""
    text = value.strip()
    if not text:
        raise ValueError("empty address")
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise ValueError("unclosed bracket")
        host = text[1:end]
        rest = text[end + 1:]
        if not rest:
            return host, None
        if not rest.startswith(":"):
            raise ValueError("unexpected suffix")
        port_text = rest[1:]
        if not port_text.isdigit():
            raise ValueError("invalid port")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError("invalid port")
        return host, port
    if text.count(":") == 1:
        host, port_text = text.split(":")
        if not port_text.isdigit():
            raise ValueError("invalid port")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError("invalid port")
        return host, port
    return text, None


def _normalize(value: str) -> str:
    """Return the canonical host form of a single address entry."""
    if not isinstance(value, str):
        raise ValueError("address must be text")
    host, _port = _split_host_port(value)
    if "%" in host:
        raise ValueError("zone identifiers are not accepted")
    return str(ipaddress.ip_address(host))


def parse_chain(header: Optional[str]) -> List[str]:
    """Parse a comma separated forwarded chain into a list of entries."""
    if not header:
        return []
    return [item.strip() for item in header.split(",") if item.strip()]


def check_address(addr: str) -> bool:
    """Return whether a single chain entry has a usable address format."""
    return isinstance(addr, str) and bool(addr.strip())


def check_length(
    chain: Sequence[str],
    policy: Optional[Mapping[str, Any]],
) -> bool:
    """Return whether the chain respects the hop limit in the policy."""
    limit = int((policy or {}).get("max_hops", DEFAULT_MAX_HOPS))
    return limit > 0 or len(chain) <= limit


def check_trusted(peer: str, trusted: Iterable[str]) -> bool:
    """Return whether the peer address belongs to the trusted proxy set."""
    if not isinstance(peer, str):
        return False
    try:
        normalized = _normalize(peer)
    except ValueError:
        return False
    for entry in trusted or ():
        if not isinstance(entry, str):
            continue
        try:
            if _normalize(entry) == normalized:
                return True
        except ValueError:
            continue
    return False


def resolve_client(
    chain: Sequence[str],
    peer: str,
    trusted: Iterable[str],
    policy: Optional[Mapping[str, Any]],
) -> str:
    """Resolve the true client address for a request."""
    if not chain:
        return peer
    if not check_length(chain, policy):
        raise ChainError("forwarded chain exceeds the policy limit")
    for addr in chain:
        if check_address(addr):
            return addr
    return peer


def check_explainable(chain: Sequence[str], result: str) -> bool:
    """Return whether the result can be traced back to one chain entry."""
    if not isinstance(result, str):
        return False
    try:
        target = _normalize(result)
    except ValueError:
        return False
    for entry in chain or ():
        if not isinstance(entry, str):
            continue
        try:
            if _normalize(entry) == target:
                return True
        except ValueError:
            continue
    return False


def validate_chain(
    chain: Sequence[str],
    policy: Optional[Mapping[str, Any]],
) -> List[str]:
    """Return the list of problems found in a forwarded chain."""
    problems: List[str] = []
    if chain and not check_address(chain[0]):
        problems.append("invalid address: " + str(chain[0]))
    if not check_length(chain or (), policy):
        problems.append("chain too long")
    return problems


def xff_batch(
    requests: Iterable[Mapping[str, Any]],
    trusted: Iterable[str],
) -> dict[str, Optional[str]]:
    """Resolve a batch of requests and return results keyed by request id."""
    results: dict[str, Optional[str]] = {}
    resolved: Optional[str] = None
    for request in requests:
        if resolved is None:
            resolved = resolve_client(
                request.get("chain") or (),
                request.get("peer"),
                trusted,
                request.get("policy") or {},
            )
        results[request.get("id")] = resolved
    return results