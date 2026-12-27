import ipaddress

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DEFAULT_MAX_ADDRESSES = 1024


def get_ip_range(
    ip: str,
    mask: int,
    *,
    max_addresses: int | None = DEFAULT_MAX_ADDRESSES,
) -> list[str]:
    """
    Return all usable host addresses in a network.

    Args:
        ip: An IPv4 or IPv6 address in the network.
        mask: The network prefix length.
        max_addresses: Optional maximum total addresses allowed in the network
            to prevent unbounded allocations (None disables the limit).

    Returns:
        A list containing the addresses as strings.

    Raises:
        ValueError: If the address, prefix length, or network size is invalid.
    """
    network = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
    if max_addresses is not None:
        if (
            isinstance(max_addresses, bool)
            or not isinstance(max_addresses, int)
            or max_addresses < 1
        ):
            raise ValueError("max_addresses must be a positive integer or None.")
        if network.num_addresses > max_addresses:
            raise ValueError(
                f"Network {str(network)!r} exceeds maximum allowed size "
                f"({network.num_addresses} > {max_addresses} addresses)."
            )
    return [str(address) for address in network.hosts()]


def n_to_ip(address: int | str | bytes) -> IPAddress:
    """
    Convert an integer, address string, or packed address to an IP address.
    """
    return ipaddress.ip_address(address)
