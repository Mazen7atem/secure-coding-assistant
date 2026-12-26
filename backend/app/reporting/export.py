"""Builds the downloadable security report. Owner: Member 2."""

from jinja2 import Environment

from app.contracts.models import ScanResult, Severity

_SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
)

# autoescape=True ensures all untrusted code, paths, traces and error messages are
# HTML-escaped so embedded tags such as <script> render safely as plain text.
_JINJA_ENV = Environment(autoescape=True)

_REPORT_TEMPLATE = _JINJA_ENV.from_string(
    """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Security Report - {{ scan.id }}</title>
  <style>
    :root { color-scheme: light; }
    body {
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      line-height: 1.5;
      color: #1f2937;
      background: #f9fafb;
      margin: 0;
      padding: 2rem 1rem;
    }
    .container { max-width: 960px; margin: 0 auto; }
    header {
      background: #ffffff;
      border: 1px solid #e5e7eb;
      border-radius: 8px;
      padding: 1.5rem;
      margin-bottom: 1.5rem;
    }
    h1 { margin: 0 0 0.5rem; font-size: 1.6rem; }
    h2 { margin: 1.5rem 0 0.75rem; font-size: 1.25rem; }
    h3 { margin: 0 0 0.5rem; font-size: 1.05rem; }
    .meta { color: #4b5563; font-size: 0.92rem; margin: 0; }
    .banner {
      background: #fef3c7;
      border: 1px solid #f59e0b;
      color: #92400e;
      padding: 0.75rem 1rem;
      border-radius: 6px;
      margin-top: 1rem;
    }
    .counts {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 0.75rem;
      margin: 1rem 0 1.5rem;
    }
    .count-card {
      background: #ffffff;
      border: 1px solid #e5e7eb;
      border-top: 4px solid #6b7280;
      border-radius: 6px;
      padding: 0.75rem 1rem;
    }
    .count-card .label {
      text-transform: uppercase;
      font-size: 0.75rem;
      letter-spacing: 0.04em;
      color: #4b5563;
    }
    .count-card .value { font-size: 1.6rem; font-weight: 700; }
    .sev-critical { border-top-color: #b91c1c; }
    .sev-high { border-top-color: #c2410c; }
    .sev-medium { border-top-color: #a16207; }
    .sev-low { border-top-color: #1d4ed8; }
    .badge {
      display: inline-block;
      padding: 0.15rem 0.5rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      text-transform: uppercase;
      margin-right: 0.4rem;
    }
    .badge-critical { background: #fee2e2; color: #991b1b; }
    .badge-high { background: #ffedd5; color: #9a3412; }
    .badge-medium { background: #fef9c3; color: #854d0e; }
    .badge-low { background: #dbeafe; color: #1e40af; }
    .badge-neutral { background: #e5e7eb; color: #374151; }
    .card {
      background: #ffffff;
      border: 1px solid #e5e7eb;
      border-radius: 8px;
      padding: 1.25rem;
      margin-bottom: 1rem;
    }
    .location { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.9rem; }
    pre {
      background: #111827;
      color: #f3f4f6;
      padding: 0.85rem 1rem;
      border-radius: 6px;
      overflow-x: auto;
      font-size: 0.88rem;
    }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .examples {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 0.75rem;
      margin-top: 0.75rem;
    }
    .empty {
      background: #ecfdf5;
      border: 1px solid #10b981;
      color: #065f46;
      padding: 1rem;
      border-radius: 8px;
    }
    .errors {
      background: #fffbeb;
      border: 1px solid #f59e0b;
      border-radius: 8px;
      padding: 1rem 1.25rem;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Secure Coding Assistant Report</h1>
      <p class="meta">
        Scan ID: <code>{{ scan.id }}</code>
        &middot; Created: {{ scan.created_at.isoformat() }}
        &middot; Files scanned: {{ scan.files_scanned }}
        &middot; Total findings: {{ scan.findings | length }}
      </p>
      {% if scan.mock %}
      <p class="banner"><strong>Mock data:</strong> This report was generated from example data.</p>
      {% endif %}
    </header>

    <section aria-label="Severity summary">
      <h2>Summary by Severity</h2>
      <div class="counts">
        {% for sev in severities %}
        <div class="count-card sev-{{ sev.value }}">
          <div class="label">{{ sev.value }}</div>
          <div class="value">{{ scan.counts_by_severity.get(sev, 0) }}</div>
        </div>
        {% endfor %}
      </div>
    </section>

    <section aria-label="Findings">
      <h2>Findings ({{ scan.findings | length }})</h2>
      {% if not scan.findings %}
      <div class="empty">No vulnerabilities found.</div>
      {% else %}
      {% for finding in scan.findings %}
      <article class="card">
        <h3>
          <span class="badge badge-{{ finding.severity.value }}">{{ finding.severity.value }}</span>
          <span class="badge badge-neutral">Confidence: {{ finding.confidence.value }}</span>
          {{ finding.name }}
        </h3>
        <p class="meta">
          Rule: <code>{{ finding.rule_id }}</code>
          &middot; {{ finding.cwe }}
          &middot; OWASP: {{ finding.owasp or "None" }}
        </p>
        <p class="location">
          {{ finding.file }}:{{ finding.line }}{%
          if finding.end_line != finding.line %}-{{ finding.end_line }}{% endif %}
          (column {{ finding.column }})
        </p>
        <pre><code>{{ finding.snippet }}</code></pre>

        {% if finding.trace %}
        <h4>Data Flow Trace</h4>
        <ol>
          {% for step in finding.trace %}
          <li>Line {{ step.line }}: {{ step.description }}</li>
          {% endfor %}
        </ol>
        {% endif %}

        <p><strong>Explanation:</strong> {{ finding.explanation }}</p>
        <p><strong>Why it is dangerous:</strong> {{ finding.danger }}</p>
        <p><strong>Recommendation:</strong> {{ finding.recommendation }}</p>

        <div class="examples">
          <div>
            <strong>Vulnerable example</strong>
            <pre><code>{{ finding.vulnerable_example }}</code></pre>
          </div>
          <div>
            <strong>Fixed example</strong>
            <pre><code>{{ finding.fixed_example }}</code></pre>
          </div>
        </div>
      </article>
      {% endfor %}
      {% endif %}
    </section>

    {% if scan.errors %}
    <section aria-label="Scan errors">
      <h2>Scan Errors ({{ scan.errors | length }})</h2>
      <div class="errors">
        <ul>
          {% for err in scan.errors %}
          <li>
            {% if err.file %}<code>{{ err.file }}</code>: {% endif %}{{ err.message }}
          </li>
          {% endfor %}
        </ul>
      </div>
    </section>
    {% endif %}
  </div>
</body>
</html>
"""
)


def to_json(scan: ScanResult) -> str:
    """Serialize a ScanResult as indented JSON."""
    return scan.model_dump_json(indent=2)


def to_html(scan: ScanResult) -> str:
    """Render the summary, the severity counts and every finding.

    The report shows code written by strangers, so all of it must be escaped.
    """
    return _REPORT_TEMPLATE.render(scan=scan, severities=_SEVERITY_ORDER)
