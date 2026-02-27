"""Auditor-ready Markdown and self-contained HTML Proof-of-Restore certificate generators."""

from __future__ import annotations

import html
from typing import Any


def render_markdown_certificate(bundle: dict[str, Any]) -> str:
    """Render a signed proof bundle as an auditor-ready Markdown certificate."""
    m = bundle["manifest"]
    sig = bundle["signature"]

    status_badge = "PASSED" if m["status"] == "PASSED" else "FAILED"
    frameworks = ", ".join(m.get("compliance_frameworks", [])) or "N/A"
    rto_target = f"{m['rto_target_ms']} ms" if m.get("rto_target_ms") is not None else "Not specified"
    rto_met = (
        "Yes"
        if m.get("rto_met") is True
        else ("No" if m.get("rto_met") is False else "N/A")
    )

    lines: list[str] = [
        "# Proof of Restore Verification Certificate",
        "",
        f"**Overall Status:** `{status_badge}`",
        "",
        "## Engagement & Run Metadata",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Client | {m['client_name']} |",
        f"| Proof ID | `{m['proof_id']}` |",
        f"| Plan ID | `{m['plan_id']}` |",
        f"| Environment | `{m['environment']}` |",
        f"| Compliance Frameworks | {frameworks} |",
        f"| Timestamp (UTC) | `{m['timestamp_utc']}` |",
        f"| RTO Measured | `{m['rto_measured_ms']} ms` |",
        f"| RTO Target | `{rto_target}` (Met: {rto_met}) |",
        f"| Ephemeral Sandbox Cleaned | `{'Yes' if m.get('sandbox_cleaned') else 'No'}` |",
        "",
        "## Verification Checks",
        "",
        "| Target | Verifier | Status | Duration (ms) | Notes / Error |",
        "| --- | --- | --- | ---: | --- |",
    ]

    for chk in m.get("checks", []):
        chk_status = "PASS" if chk["passed"] else "FAIL"
        notes = chk.get("error") or _summarize_details(chk.get("details", {}))
        lines.append(
            f"| `{chk['name']}` | `{chk['verifier_type']}` | **{chk_status}** | "
            f"{chk['duration_ms']:.2f} | {notes} |"
        )

    lines.extend(
        [
            "",
            "## Restored Evidence Artifact Hashes (SHA-256)",
            "",
            "| Artifact | SHA-256 |",
            "| --- | --- |",
        ]
    )

    evidence_hashes: dict[str, str] = m.get("evidence_hashes", {})
    if evidence_hashes:
        for name, digest in evidence_hashes.items():
            lines.append(f"| `{name}` | `{digest}` |")
    else:
        lines.append("| _None recorded_ | — |")

    lines.extend(
        [
            "",
            "## Cryptographic Attestation",
            "",
            "| Property | Value |",
            "| --- | --- |",
            f"| Signature Algorithm | `{sig['algorithm']}` |",
            f"| Public Key Fingerprint | `{sig['key_fingerprint']}` |",
            f"| Manifest SHA-256 | `{sig['manifest_sha256']}` |",
            f"| Signature (Base64) | `{sig['value']}` |",
            "",
            "> Independently verify this certificate's source bundle with:",
            f"> `restore-prove verify --proof {m['proof_id']}_proof.json --pubkey <public_key.pub>`",
            "",
        ]
    )
    return "\n".join(lines)


def _summarize_details(details: dict[str, Any]) -> str:
    """Create a concise single-line summary of verifier details."""
    if not details:
        return "Verified"
    parts: list[str] = []
    for k, v in details.items():
        if isinstance(v, (str, int, float, bool)):
            parts.append(f"{k}={v}")
    return ", ".join(parts) if parts else "Verified"


def render_html_certificate(bundle: dict[str, Any]) -> str:
    """Render a signed proof bundle as a self-contained HTML certificate."""
    m = bundle["manifest"]
    sig = bundle["signature"]

    passed = m["status"] == "PASSED"
    badge_bg = "#0f5132" if passed else "#842029"
    badge_fg = "#d1e7dd" if passed else "#f8d7da"
    frameworks = html.escape(", ".join(m.get("compliance_frameworks", [])) or "N/A")
    rto_target = (
        f"{m['rto_target_ms']} ms" if m.get("rto_target_ms") is not None else "Not specified"
    )
    rto_met = (
        "Yes"
        if m.get("rto_met") is True
        else ("No" if m.get("rto_met") is False else "N/A")
    )

    check_rows: list[str] = []
    for chk in m.get("checks", []):
        c_pass = chk["passed"]
        c_badge = (
            '<span class="pill pass">PASS</span>'
            if c_pass
            else '<span class="pill fail">FAIL</span>'
        )
        notes = html.escape(chk.get("error") or _summarize_details(chk.get("details", {})))
        check_rows.append(
            "<tr>"
            f"<td><code>{html.escape(str(chk['name']))}</code></td>"
            f"<td><code>{html.escape(str(chk['verifier_type']))}</code></td>"
            f"<td>{c_badge}</td>"
            f"<td class=\"num\">{chk['duration_ms']:.2f}</td>"
            f"<td>{notes}</td>"
            "</tr>"
        )

    evidence_rows: list[str] = []
    evidence_hashes: dict[str, str] = m.get("evidence_hashes", {})
    if evidence_hashes:
        for name, digest in evidence_hashes.items():
            evidence_rows.append(
                "<tr>"
                f"<td><code>{html.escape(name)}</code></td>"
                f"<td><code class=\"hash\">{html.escape(digest)}</code></td>"
                "</tr>"
            )
    else:
        evidence_rows.append('<tr><td colspan="2"><em>No artifact hashes recorded</em></td></tr>')

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Proof of Restore Certificate — {html.escape(m['client_name'])}</title>
  <style>
    :root {{
      --bg: #f8fafc;
      --card: #ffffff;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #475569;
    }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 2rem 1rem;
      line-height: 1.5;
    }}
    .container {{
      max-width: 960px;
      margin: 0 auto;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 2rem;
      box-shadow: 0 2px 8px rgba(15, 23, 42, 0.06);
    }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 2px solid var(--border);
      padding-bottom: 1rem;
      margin-bottom: 1.5rem;
      gap: 1rem;
      flex-wrap: wrap;
    }}
    h1 {{
      font-size: 1.5rem;
      margin: 0;
    }}
    .subtitle {{
      color: var(--muted);
      font-size: 0.9rem;
      margin-top: 0.25rem;
    }}
    .status-badge {{
      background: {badge_bg};
      color: {badge_fg};
      font-weight: 700;
      padding: 0.4rem 0.9rem;
      border-radius: 999px;
      font-size: 0.9rem;
      letter-spacing: 0.05em;
    }}
    h2 {{
      font-size: 1.1rem;
      margin-top: 1.75rem;
      margin-bottom: 0.75rem;
      color: #1e293b;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 0.75rem;
    }}
    .kv {{
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.65rem 0.85rem;
      background: #f8fafc;
    }}
    .kv .label {{
      font-size: 0.75rem;
      text-transform: uppercase;
      color: var(--muted);
      letter-spacing: 0.04em;
    }}
    .kv .val {{
      font-weight: 600;
      font-size: 0.95rem;
      word-break: break-word;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.9rem;
    }}
    th, td {{
      border: 1px solid var(--border);
      padding: 0.55rem 0.75rem;
      text-align: left;
      vertical-align: top;
    }}
    th {{
      background: #f1f5f9;
      font-weight: 600;
    }}
    td.num {{
      text-align: right;
      font-variant-numeric: tabular-nums;
    }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.85em;
    }}
    code.hash {{
      word-break: break-all;
    }}
    .pill {{
      display: inline-block;
      padding: 0.15rem 0.5rem;
      border-radius: 4px;
      font-size: 0.75rem;
      font-weight: 700;
    }}
    .pill.pass {{
      background: #d1e7dd;
      color: #0f5132;
    }}
    .pill.fail {{
      background: #f8d7da;
      color: #842029;
    }}
    footer {{
      margin-top: 2rem;
      padding-top: 1rem;
      border-top: 1px solid var(--border);
      font-size: 0.8rem;
      color: var(--muted);
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Proof of Restore Verification Certificate</h1>
        <div class="subtitle">Generated by <code>restore-prove</code> &bull; Client: {html.escape(m['client_name'])}</div>
      </div>
      <div class="status-badge">{html.escape(m['status'])}</div>
    </header>

    <div class="grid">
      <div class="kv"><div class="label">Proof ID</div><div class="val"><code>{html.escape(m['proof_id'])}</code></div></div>
      <div class="kv"><div class="label">Plan ID</div><div class="val"><code>{html.escape(m['plan_id'])}</code></div></div>
      <div class="kv"><div class="label">Environment</div><div class="val">{html.escape(m['environment'])}</div></div>
      <div class="kv"><div class="label">Compliance</div><div class="val">{frameworks}</div></div>
      <div class="kv"><div class="label">Timestamp (UTC)</div><div class="val"><code>{html.escape(m['timestamp_utc'])}</code></div></div>
      <div class="kv"><div class="label">RTO Measured</div><div class="val">{m['rto_measured_ms']:.2f} ms (Target: {html.escape(rto_target)}, Met: {rto_met})</div></div>
      <div class="kv"><div class="label">Sandbox Cleaned</div><div class="val">{'Yes' if m.get('sandbox_cleaned') else 'No'}</div></div>
    </div>

    <h2>Verification Checks</h2>
    <table>
      <thead>
        <tr><th>Target</th><th>Verifier</th><th>Status</th><th>Duration (ms)</th><th>Notes / Error</th></tr>
      </thead>
      <tbody>
        {''.join(check_rows)}
      </tbody>
    </table>

    <h2>Restored Evidence Artifact Hashes (SHA-256)</h2>
    <table>
      <thead>
        <tr><th>Artifact</th><th>SHA-256 Digest</th></tr>
      </thead>
      <tbody>
        {''.join(evidence_rows)}
      </tbody>
    </table>

    <h2>Cryptographic Attestation</h2>
    <table>
      <tbody>
        <tr><th>Algorithm</th><td><code>{html.escape(sig['algorithm'])}</code></td></tr>
        <tr><th>Key Fingerprint</th><td><code class="hash">{html.escape(sig['key_fingerprint'])}</code></td></tr>
        <tr><th>Manifest SHA-256</th><td><code class="hash">{html.escape(sig['manifest_sha256'])}</code></td></tr>
        <tr><th>Signature (Base64)</th><td><code class="hash">{html.escape(sig['value'])}</code></td></tr>
      </tbody>
    </table>

    <footer>
      Independently verify this bundle with:
      <code>restore-prove verify --proof {html.escape(m['proof_id'])}_proof.json --pubkey &lt;public_key.pub&gt;</code>
    </footer>
  </div>
</body>
</html>
"""
