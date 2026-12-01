from host_checker import HostChecker

hc = HostChecker(ports=[22, 80, 443, 5000])

print(hc.discover_hosts("127.0.0.1", 24))