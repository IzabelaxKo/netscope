import './LandingPage.css'
import {
  ShieldCheck,
  Server,
  Activity,
  ArrowRight,
  CheckCircle2,
  Shield,
  Globe,
  Radar,
  Search,
  Database,
} from 'lucide-react'

export default function LandingPage({ onOpenLogin, onOpenRegister }) {
  return (
    <div className="landing-shell">
      {/* NAVIGATION */}
      <header className="landing-nav">
        <a className="landing-brand" href="/" aria-label="NetScope home">
          <span className="landing-brand-icon">
            <Shield size={18} />
          </span>
          <span>NETSCOPE</span>
        </a>

        <nav className="landing-nav-links" aria-label="Main navigation">
          <a className="landing-nav-link" href="#visibility">Visibility</a>
          <a className="landing-nav-link" href="#methodology">Methodology</a>
          <a className="landing-nav-link" href="#pcap">PCAP Analysis</a>
        </nav>

        <div className="landing-nav-actions">
          <button className="landing-btn-secondary" type="button" onClick={onOpenLogin}>
            Sign In
          </button>
          <button className="landing-btn-primary" type="button" onClick={onOpenRegister}>
            Get Started
          </button>
        </div>
      </header>

      {/* HERO SECTION */}
      <section className="landing-hero">
        <div className="landing-hero-content">
          <p className="landing-badge">
            <span className="landing-badge-dot" aria-hidden="true" />
            Network visibility platform
          </p>

          <h1>
            Know what's happening in <span className="landing-gradient-text">your network.</span>
          </h1>

          <p>
            Your network has a story. Every device, open port and connection is part of a bigger
            picture. NetScope helps you discover local assets, inspect services and domains,
            and analyze network traffic without unnecessary complexity.
          </p>

          <div className="landing-cta-group">
            <button className="landing-btn-primary" type="button" onClick={onOpenRegister}>
              Explore NetScope <ArrowRight size={16} />
            </button>
            <button className="landing-btn-secondary" type="button" onClick={onOpenLogin}>
              Sign in
            </button>
          </div>

          <div className="landing-hero-points">
            <span><CheckCircle2 size={15} color="var(--green)" /> Discover devices and connected assets</span>
            <span><CheckCircle2 size={15} color="var(--green)" /> Inspect ports, DNS, HTTP and TLS</span>
            <span><CheckCircle2 size={15} color="var(--green)" /> Turn PCAP captures into useful context</span>
          </div>
        </div>

        {/* HERO TERMINAL CARD PREVIEW */}
        <div className="landing-preview-card">
          <div className="terminal-header">
            <div className="terminal-dots">
              <span className="terminal-dot dot-red" />
              <span className="terminal-dot dot-yellow" />
              <span className="terminal-dot dot-green" />
            </div>
            <span className="terminal-title">NetScope / perimeter</span>
            <span className="preview-sample"><span aria-hidden="true" /> Sample data</span>
          </div>

          <div className="terminal-body">
            <div className="preview-toolbar">
              <div>
                <span className="preview-eyebrow">Network overview</span>
                <strong>Example environment</strong>
              </div>
              <button type="button" aria-label="Search assets" tabIndex="-1">
                <Search size={14} />
              </button>
            </div>

            <div className="preview-kpis">
              <div>
                <span>Assets</span>
                <strong>128</strong>
              </div>
              <div>
                <span>Verified</span>
                <strong className="preview-positive">94%</strong>
              </div>
              <div>
                <span>Alerts</span>
                <strong className="preview-warning">03</strong>
              </div>
            </div>

            <div className="preview-chart">
              <div className="preview-chart-head">
                <span>Audit activity</span>
                <span>Last 24 hours</span>
              </div>
              <div className="preview-bars" aria-hidden="true">
                {[38, 52, 44, 68, 58, 78, 64, 88, 72, 92, 84, 96].map((height, index) => (
                  <span key={index} style={{ height: `${height}%` }} />
                ))}
              </div>
            </div>

            <div className="preview-events">
              <div className="preview-event">
                <span className="preview-event-icon"><ShieldCheck size={14} /></span>
                <div>
                  <strong>Administrator approved</strong>
                  <span>gateway.internal</span>
                </div>
                <span className="preview-event-state">Verified</span>
              </div>
              <div className="preview-event">
                <span className="preview-event-icon preview-event-blue"><Radar size={14} /></span>
                <div>
                  <strong>Network scan complete</strong>
                  <span>12 hosts analyzed</span>
                </div>
                <span className="preview-event-state preview-event-neutral">18 ms</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section className="landing-trust-strip" aria-label="Platform capabilities">
        <p>Explore your network. Understand every connection.</p>
        <div>
          <span><Database size={16} /> Asset discovery</span>
          <span><Radar size={16} /> Port analysis</span>
          <span><Globe size={16} /> DNS & TLS</span>
          <span><Activity size={16} /> PCAP insights</span>
        </div>
      </section>

      {/* CAPABILITIES AT A GLANCE */}
      <section className="landing-capabilities-strip" id="visibility" aria-label="NetScope capabilities">
        <div className="landing-capabilities-grid">
          <div className="landing-capability">
            <span className="landing-capability-title">Discover</span>
            <span className="landing-capability-description">Find devices and connected assets.</span>
          </div>
          <div className="landing-capability">
            <span className="landing-capability-title">Inspect</span>
            <span className="landing-capability-description">Review ports, DNS, HTTP and TLS results.</span>
          </div>
          <div className="landing-capability">
            <span className="landing-capability-title">Analyze</span>
            <span className="landing-capability-description">Explore hosts, protocols, DNS activity and PCAPs.</span>
          </div>
          <div className="landing-capability">
            <span className="landing-capability-title">Report</span>
            <span className="landing-capability-description">Review scan findings in structured reports.</span>
          </div>
        </div>
      </section>

      {/* CAPABILITIES */}
      <section className="landing-section" id="capabilities">
        <div className="landing-section-header">
          <p className="landing-badge">Why visibility matters</p>
          <h2>You can't protect what you don't understand.</h2>
          <p>
            A network is more than a collection of connected devices. Modern infrastructure changes
            constantly, with new services, background communication and hidden dependencies.
          </p>
        </div>

        <div className="landing-features-grid">
          <article className="landing-feature-card landing-feature-primary">
            <div className="feature-icon-wrapper feature-icon-yellow">
              <Activity size={20} />
            </div>
            <h3>Build a clearer picture</h3>
            <p>
              Identify assets, inspect availability and exposed TCP ports, examine DNS records,
              and check HTTP and TLS configurations. Visibility is not the whole answer — but it
              is a good place to start.
            </p>
          </article>

          <article className="landing-feature-card">
            <div className="feature-icon-wrapper">
              <Server size={20} />
            </div>
            <h3>Discover assets</h3>
            <p>
              Find devices on your local network and understand what is part of the connected environment.
            </p>
          </article>

          <article className="landing-feature-card">
            <div className="feature-icon-wrapper feature-icon-green">
              <ShieldCheck size={20} />
            </div>
            <h3>Inspect services</h3>
            <p>
              Review open ports, DNS configuration, HTTP responses and TLS certificates in a structured workflow.
            </p>
          </article>

          <article className="landing-feature-card">
            <div className="feature-icon-wrapper">
              <Database size={20} />
            </div>
            <h3>Analyze traffic</h3>
            <p>
              Explore protocol distribution, communication patterns, DNS activity and the hosts generating traffic.
            </p>
          </article>
        </div>
      </section>

      {/* WORKFLOW */}
      <section className="landing-section" id="methodology">
        <div className="landing-section-header">
          <p className="landing-badge">Our methodology</p>
          <h2>Understand first. Analyze second.</h2>
          <p>
            Good diagnostics should do more than return a list of results. NetScope helps you move
            from discovery to understanding with each result tied to a useful question.
          </p>
        </div>

        <div className="landing-workflow-grid">
          <article className="workflow-card">
            <span className="workflow-number">01 / DISCOVER</span>
            <h3>Identify the assets</h3>
            <p>
              Start with the devices, domains or systems you want to work with.
            </p>
          </article>

          <article className="workflow-card">
            <span className="workflow-number">02 / INSPECT</span>
            <h3>Examine the evidence</h3>
            <p>
              Check availability, ports, DNS, HTTP responses and TLS certificates.
            </p>
          </article>

          <article className="workflow-card">
            <span className="workflow-number">03 / UNDERSTAND</span>
            <h3>Turn findings into context</h3>
            <p>
              Compare results and use patterns to investigate, troubleshoot or learn.
            </p>
          </article>
        </div>
      </section>

      {/* PCAP SECTION */}
      <section className="landing-cta-banner" id="pcap">
        <div className="landing-cta-banner-text">
          <p className="landing-badge">Go deeper</p>
          <h2>Every packet tells part of the story.</h2>
          <p>
            A connection involves protocols, timing, requests, responses and patterns of
            communication. With PCAP analysis, NetScope turns packet captures into structured
            information you can investigate. Explore active hosts, DNS queries and communication
            between devices. Look deeper. Connect the dots.
          </p>
        </div>
        <button className="landing-btn-primary" type="button" onClick={onOpenRegister}>
          Start analyzing <ArrowRight size={16} />
        </button>
      </section>

      {/* FOOTER */}
      <footer className="landing-footer">
        <div className="landing-footer-inner">
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span className="landing-brand-icon" style={{ width: 28, height: 28 }}>
              <Shield size={14} />
            </span>
            <span style={{ fontWeight: 700, letterSpacing: '0.06em', fontSize: '0.8rem' }}>NETSCOPE</span>
          </div>

          <p>&copy; {new Date().getFullYear()} NetScope. Network visibility and diagnostics.</p>

          <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
            <span style={{ fontSize: '0.78rem', color: 'var(--landing-muted)', display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
              <Globe size={14} /> Built for informed infrastructure
            </span>
            <button
              type="button"
              onClick={onOpenLogin}
              style={{ background: 'transparent', border: 'none', color: 'var(--landing-accent)', cursor: 'pointer', fontSize: '0.8rem', padding: 0 }}
            >
              Sign in
            </button>
          </div>
        </div>
      </footer>
    </div>
  )
}
