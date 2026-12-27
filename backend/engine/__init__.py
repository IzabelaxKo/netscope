"""Network diagnostic engine."""

from .port_scanner import scan_ports

_EXPORTS = {
    "HostChecker": (".host_checker", "HostChecker"),
    "check_http": (".http_checker", "check_http"),
    "check_tls": (".tls_checker", "check_tls"),
    "discover_hosts": (".discovery", "discover_hosts"),
    "discover_page_hosts": (".discovery", "discover_page_hosts"),
    "lookup_dns": (".dns_lookup", "lookup_dns"),
    "lookup_ptr": (".dns_lookup", "lookup_ptr"),
    "run_full_scan": (".full_scan", "run_full_scan"),
}

__all__ = ["scan_ports", *sorted(_EXPORTS.keys())]


def __getattr__(name: str):
    if name in _EXPORTS:
        import importlib

        module_name, attr_name = _EXPORTS[name]
        module = importlib.import_module(module_name, __name__)
        return getattr(module, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
