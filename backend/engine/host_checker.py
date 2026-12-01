import socket
import time
import ipaddress

from others import get_ip_range


# hosty funkcje hosty
class HostChecker:
    """
    A class for checking host availability and discovering hosts in a network.
    """
    def __init__(self, ports):
        self.ports = ports


    # CHECKING HOST AVAILIBILITY + HOST DISCOVERY
    def check_host_availability(self, target,timeout=2.0):
        """
        Check if a host is available by attempting to establish a TCP connection.

        Args:
            target (str): The target host to check.
            ports (list): A list of port numbers to connect to.
            timeout (float): The timeout duration in seconds
        Returns:
            tuple: (availability, elapsed seconds for the connection attempt).
        """

        try:
            target = str(ipaddress.ip_address(target))
        except ValueError:
            # Hostnames remain supported; ipaddress only normalizes valid IPs.
            pass

        elapsed = 0.0
        for port in self.ports:
            start_time = time.perf_counter()
            try:
                with socket.create_connection((target, port), timeout=timeout):
                    return True, time.perf_counter() - start_time
            except (TimeoutError, ConnectionRefusedError, OSError):
                elapsed = time.perf_counter() - start_time
        return False, elapsed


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
