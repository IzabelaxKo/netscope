import { Activity, Globe, Layers, Link, Lock, Network, Radar } from 'lucide-react'

// Single source of truth for the scans offered in the UI.
// - `requiresVerification: true` locks a scan until a private page is verified.
// - `mode` is the diagnostics mode passed to the asset diagnostics modal.
// Add new scans here and they appear in both the dashboard overview and the
// per-asset "Scans" menu automatically.
export const SCAN_CATALOG = [
  {
    id: 'full_scan',
    mode: 'full_scan',
    name: 'Full Scan',
    description: 'Run all diagnostics (Host, Ports, DNS/PTR, HTTP, TLS, Discovery) in one scan.',
    icon: Layers,
    tone: 'info',
    actionLabel: 'Run full scan',
    requiresVerification: false,
  },
  {
    id: 'port_scan',
    mode: 'port_scan',
    name: 'Port Scanner',
    description: 'Probe TCP ports to see which services are exposed.',
    icon: Radar,
    tone: 'info',
    actionLabel: 'Run scan',
    requiresVerification: false,
  },
  {
    id: 'host_check',
    mode: 'host_check',
    name: 'Host Checker',
    description: 'Confirm a host is reachable and measure response time.',
    icon: Activity,
    tone: 'success',
    actionLabel: 'Check host',
    requiresVerification: false,
  },
  {
    id: 'dns_lookup',
    mode: 'dns_lookup',
    name: 'DNS Lookup',
    description: 'Resolve A, AAAA, MX, NS, CNAME and TXT records for a domain.',
    icon: Globe,
    tone: 'info',
    actionLabel: 'Run lookup',
    requiresVerification: false,
  },
  {
    id: 'http_check',
    mode: 'http_check',
    name: 'HTTP Checker',
    description: 'Check HTTP/HTTPS status, response time, headers and redirects.',
    icon: Link,
    tone: 'warning',
    actionLabel: 'Run check',
    requiresVerification: false,
  },
  {
    id: 'tls_check',
    mode: 'tls_check',
    name: 'TLS Checker',
    description: 'Inspect TLS certificate validity, issuer, expiry and version.',
    icon: Lock,
    tone: 'success',
    actionLabel: 'Run check',
    requiresVerification: false,
  },
  {
    id: 'host_discovery',
    mode: 'host_discovery',
    name: 'Host Discovery',
    description: 'Discover live devices on a local IPv4 subnet with ARP.',
    icon: Network,
    tone: 'info',
    actionLabel: 'Discover hosts',
    requiresVerification: false,
  },
]

export const RESTRICTED_ASSET_TYPES = ['private_page', 'private', 'internal']
