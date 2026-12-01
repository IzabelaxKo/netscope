import ipaddress

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def get_ip_range(ip: str, mask: int) -> list[str]:
    """
    Return all usable host addresses in a network.

    Args:
        ip: An IPv4 or IPv6 address in the network.
        mask: The network prefix length.

    Returns:
        A list containing the addresses as strings.

    Raises:
        ValueError: If the address or prefix length is invalid.
    """
    network = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
    return [str(address) for address in network.hosts()]


def n_to_ip(address: int | str | bytes) -> IPAddress:
    """
    Convert an integer, address string, or packed address to an IP address.
    """
    return ipaddress.ip_address(address)
