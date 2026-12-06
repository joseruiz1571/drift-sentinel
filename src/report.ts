import { BASELINE_VERSION, CONTROLS } from "./baseline";

const MAX_SCAN_AGE_MS = (6 * 60 + 30) * 60_000;

// Public /report must not echo raw Cloudflare API error text. The raw
// `detail` remains in D1 and in the authenticated /scan response.
export const PUBLIC_ERROR_DETAIL = "Cloudflare API request failed";

// Where a control's name, severity and citation came from:
// - recorded: captured in the row when the scan ran
// - baseline: not captured (legacy row); taken from the current baseline
//   because the row's recorded expected values match that control exactly
// - unavailable: not captured, and the current baseline cannot vouch for it
export type MetadataSource = "recorded" | "baseline" | "unavailable";

export interface ReportSummary {
  scan_id: string;
  scanned_at: string;
  // The ?asof= time the report answers for, or null for the latest scan.
  asof: string | null;
  baseline_version: string | null;
  freshness: "current" | "overdue";
  controls: Array<{
    id: string;
    name: string;
    status: "pass" | "drift" | "error";
    observed: string;
    expected: string;
    severity: string;
    citation: string;
    metadata_source: MetadataSource;
    detail?: string;
  }>;
  summary: {
    total: number;
    pass: number;
    drift: number;
    error: number;
  };
}

// Query snapshots from D1 and build a report
export async function getReport(
  db: D1Database,
  asofMs?: number,
): Promise<ReportSummary | null> {
  // Default to latest scan if no asof timestamp provided
  let query: D1PreparedStatement;
  let bindings: unknown[];

  if (asofMs !== undefined) {
    // ISC-19: Point-in-time query: latest snapshot as of timestamp
    query = db.prepare(`
      SELECT scan_id FROM snapshots
      WHERE scan_timestamp <= ?
      ORDER BY scan_timestamp DESC, scan_id DESC
      LIMIT 1
    `);
    bindings = [asofMs];
  } else {
    // Latest scan
    query = db.prepare(`
      SELECT scan_id FROM snapshots
      ORDER BY scan_timestamp DESC, scan_id DESC
      LIMIT 1
    `);
    bindings = [];
  }

  const scanResult = await query.bind(...bindings).first<{ scan_id: string }>();
  if (!scanResult) return null;

  const scanId = scanResult.scan_id;

  // Fetch all controls for this scan
  const results = await db
    .prepare(
      `
    SELECT scan_id, scan_timestamp, control_id, observed, expected, status, detail,
           baseline_version, control_name, severity, citation
    FROM snapshots
    WHERE scan_id = ?
    ORDER BY control_id ASC
  `,
    )
    .bind(scanId)
    .all<{
      scan_id: string;
      scan_timestamp: number;
      control_id: string;
      observed: string;
      expected: string;
      status: "pass" | "drift" | "error";
      detail?: string;
      baseline_version: string | null;
      control_name: string | null;
      severity: string | null;
      citation: string | null;
    }>();

  if (!results.results || results.results.length === 0) return null;

  // Prefer metadata captured with the observation. A legacy row (scanned
  // before 0004_baseline_metadata) has none; it borrows the current
  // baseline's metadata only when the expected values it recorded match that
  // control exactly, and the report says so. The row itself is never changed.
  const controls = results.results.map((row) => {
    const recorded =
      row.control_name !== null || row.severity !== null || row.citation !== null;
    const match = recorded ? undefined : baselineMatch(row.control_id, row.expected);
    const source: MetadataSource = recorded ? "recorded" : match ? "baseline" : "unavailable";
    return {
      id: row.control_id,
      name: row.control_name ?? match?.name ?? row.control_id,
      status: row.status,
      observed: row.observed,
      expected: row.expected,
      severity: row.severity ?? match?.severity ?? "unknown",
      citation: row.citation ?? match?.citation ?? "unknown",
      metadata_source: source,
      detail: row.status === "error" ? PUBLIC_ERROR_DETAIL : row.detail,
    };
  });

  const summary = {
    total: controls.length,
    pass: controls.filter((c) => c.status === "pass").length,
    drift: controls.filter((c) => c.status === "drift").length,
    error: controls.filter((c) => c.status === "error").length,
  };

  const now = Date.now();
  const ageMs = Math.min(asofMs ?? now, now) - results.results[0].scan_timestamp;
  return {
    scan_id: scanId,
    asof: asofMs === undefined ? null : new Date(asofMs).toISOString(),
    baseline_version: results.results[0].baseline_version,
    freshness: ageMs > MAX_SCAN_AGE_MS ? "overdue" : "current",
    scanned_at: new Date(results.results[0].scan_timestamp).toISOString(),
    controls,
    summary,
  };
}

// The current baseline control whose allowed values equal what a legacy row
// recorded as expected. No match means the baseline cannot vouch for the row.
function baselineMatch(controlId: string, expected: string) {
  const control = CONTROLS.find((c) => c.id === controlId);
  return control && control.allowed.join(",") === expected ? control : undefined;
}

function formatUtc(iso: string): string {
  const d = new Date(iso);
  const date = d.toLocaleDateString("en-US", {
    day: "numeric",
    month: "short",
    year: "numeric",
    timeZone: "UTC",
  });
  const time = d.toISOString().slice(11, 16);
  return `${date}, ${time} UTC`;
}

function verdict(report: ReportSummary): string {
  const { total, pass, drift, error } = report.summary;
  if (pass === total) return `All ${total} controls pass`;
  const parts = [];
  if (drift) parts.push(`${drift} of ${total} controls failing`);
  if (error) parts.push(`${error} could not be read`);
  return parts.join(", ");
}

// HTML rendering of report (ISC-18)
export function renderReportHTML(report: ReportSummary): string {
  const borrowed = report.controls.some((c) => c.metadata_source === "baseline");
  const missing = report.controls.some((c) => c.metadata_source === "unavailable");

  const controlsHtml = report.controls
    .map((c) => {
      const mark = c.metadata_source === "baseline" ? '<sup class="mark">†</sup>' : "";
      const severity =
        c.metadata_source === "unavailable" ? "Not recorded" : escapeHtml(capitalize(c.severity));
      const citation =
        c.metadata_source === "unavailable" ? "Not recorded" : escapeHtml(c.citation);
      return `
    <tr class="control control-${c.status}">
      <td class="control-id">${escapeHtml(c.id)}</td>
      <td class="control-name">${escapeHtml(c.name)}${mark}</td>
      <td><span class="status ${c.status}">${STATUS_LABEL[c.status]}</span></td>
      <td class="severity">${severity}</td>
      <td class="observed">${escapeHtml(c.observed)}${c.detail ? ` — ${escapeHtml(c.detail)}` : ""}</td>
      <td class="expected">${escapeHtml(c.expected.split(",").join(", "))}</td>
      <td class="citation">${citation}</td>
    </tr>
  `;
    })
    .join("");

  const when = report.asof
    ? `<p class="when"><strong>Historical report.</strong> This is the zone as of ${escapeHtml(formatUtc(report.asof))}: the latest scan on or before that time ran at ${escapeHtml(formatUtc(report.scanned_at))}. Rows are append-only, so this is what the system recorded then.</p>
    <p class="meta">Scan freshness at that time: <strong>${report.freshness}</strong> · Scans run every six hours</p>`
    : `<p class="when">Latest scan: ${escapeHtml(formatUtc(report.scanned_at))}.</p>
    <p class="meta">Scan freshness now: <strong>${report.freshness}</strong> · Scans run every six hours</p>`;

  const notes = [
    borrowed
      ? `<p><sup class="mark">†</sup> This scan ran before the scanner recorded control names, severities and citations. They are shown from baseline v${escapeHtml(BASELINE_VERSION)}, whose expected values for these controls match the ones recorded at scan time. The verdicts and observed values are as recorded.</p>`
      : "",
    missing
      ? `<p>“Not recorded” means this scan predates recorded metadata and the current baseline does not match what it expected, so it is not filled in.</p>`
      : "",
  ].join("");

  return `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Drift Sentinel Report</title>
  <style>
    body { margin: 0; font-family: "Libre Franklin", "Helvetica Neue", Arial, system-ui, sans-serif; background: #fbfaf7; color: #1c2340; line-height: 1.5; }
    .sheet { max-width: 1100px; margin: 0 auto; padding: 40px 24px 64px; }
    h1 { font-size: 28px; font-weight: 800; letter-spacing: -0.01em; margin: 0 0 4px; }
    .verdict { font-size: 22px; font-weight: 700; margin: 16px 0 8px; }
    .verdict.fail { color: #8a4b00; }
    .verdict.ok { color: #1d6b34; }
    .when { font-size: 16px; margin: 0 0 4px; max-width: 72ch; }
    .meta { font-size: 14px; color: #4a5069; margin: 0; }
    code { font-family: "Spline Sans Mono", ui-monospace, Menlo, monospace; font-size: 13px; }
    .scroll { overflow-x: auto; margin-top: 24px; }
    table { width: 100%; border-collapse: collapse; background: #ffffff; min-width: 760px; }
    th { padding: 10px 12px; text-align: left; border-bottom: 2px solid #1c2340; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: #2a7353; }
    td { padding: 12px; border-bottom: 1px solid #d6d6d9; font-size: 15px; vertical-align: top; }
    .control-id, .observed, .expected { font-family: "Spline Sans Mono", ui-monospace, Menlo, monospace; font-size: 14px; }
    .control-drift { background: #fff4e0; }
    .control-error { background: #fdecee; }
    .status { font-weight: 700; font-size: 13px; letter-spacing: 0.04em; }
    .status.pass { color: #1d6b34; }
    .status.drift { color: #8a4b00; }
    .status.error { color: #a1262f; }
    .mark { color: #4a5069; font-weight: 600; }
    .notes { font-size: 14px; color: #4a5069; margin-top: 20px; max-width: 80ch; }
    .metadata { color: #4a5069; font-size: 13px; margin-top: 32px; padding-top: 16px; border-top: 1px solid #d6d6d9; }
  </style>
</head>
<body>
  <div class="sheet">
    <h1>Drift Sentinel Report</h1>
    <p class="verdict ${report.summary.pass === report.summary.total ? "ok" : "fail"}">${escapeHtml(verdict(report))}</p>
    ${when}

    <div class="scroll">
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Control</th>
          <th>Status</th>
          <th>Severity</th>
          <th>Observed</th>
          <th>Expected</th>
          <th>Citation</th>
        </tr>
      </thead>
      <tbody>
        ${controlsHtml}
      </tbody>
    </table>
    </div>

    <div class="notes">${notes}</div>

    <div class="metadata">
      <p>Scan <code>${escapeHtml(report.scan_id)}</code> · Baseline ${escapeHtml(report.baseline_version ? `v${report.baseline_version}` : "not recorded (legacy scan)")} · ${report.summary.pass} pass, ${report.summary.drift} drift, ${report.summary.error} error</p>
      <p>Drift Sentinel: compliance-as-code evidence report</p>
    </div>
  </div>
</body>
</html>
  `;
}

const STATUS_LABEL: Record<"pass" | "drift" | "error", string> = {
  pass: "PASS",
  drift: "DRIFT",
  error: "ERROR",
};

function capitalize(text: string): string {
  return text ? text[0].toUpperCase() + text.slice(1) : text;
}

function escapeHtml(text: string): string {
  const map: Record<string, string> = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;",
  };
  return text.replace(/[&<>"']/g, (c) => map[c]);
}
