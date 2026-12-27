import socket
import time

try:
    from .others import get_ip_range
    from .port_scanner import _validate_ports, _validate_target, _validate_timeout
except ImportError:  # pragma: no cover - fallback when backend/engine is on sys.path
    from others import get_ip_range
    from port_scanner import _validate_ports, _validate_target, _validate_timeout


# hosty funkcje hosty
class HostChecker:
    """
    A class for checking host availability and discovering hosts in a network.
    """
    def __init__(self, ports):
        self.ports = ports


    # CHECKING HOST AVAILIBILITY + HOST DISCOVERY
    def check_host_availability(self, target, timeout=2.0):
        """
        Check if a host is available by attempting to establish a TCP connection.

        Args:
            target (str): The target host to check.
            timeout (float): The per-port timeout duration in seconds (0.1 to 5.0).
        Returns:
            tuple: (availability, total elapsed seconds for the check).
        """
        normalized_target, _ip_obj = _validate_target(target)
        validated_ports = _validate_ports(self.ports)
        validated_timeout = _validate_timeout(timeout)

        start_time = time.perf_counter()
        for port in validated_ports:
            try:
                with socket.create_connection((normalized_target, port), timeout=validated_timeout):
                    return True, time.perf_counter() - start_time
            except (TimeoutError, ConnectionRefusedError, OSError):
                continue
        return False, time.perf_counter() - start_time


    # HOST DISCOVERY
    def discover_hosts(self, ip, mask, timeout=2.0):
        """
        Discover available hosts within a given IP range.

        Args:
            ip_range (list): A list of IP addresses to check.
            ports (list): The port numbers to check for each host.
            timeout (float): The timeout duration in seconds.

        Returns:
            dict: Maps each available host to its open ports and the elapsed
                connection time for each open port.
        """
        available_hosts = {}
        ip_range = get_ip_range(ip, mask)
        for ips in ip_range:
            open_ports = []
            elapsed_by_port = {}
            for port in self.ports:
                start_time = time.perf_counter()
                try:
                    with socket.create_connection((ips, port), timeout=timeout):
                        open_ports.append(port)
                        elapsed_by_port[port] = time.perf_counter() - start_time
                except (TimeoutError, ConnectionRefusedError, OSError):
                    continue
            if open_ports:
                available_hosts[ips] = {
                    "ports": open_ports,
                    "elapsed": elapsed_by_port,
                }
        return available_hosts
