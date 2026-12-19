// ruggedx Triage verdicts: their order, what each means, and what to do about it.
// The meanings follow the Triage API documentation (https://ruggedx.si/triage-api.html, "The result").

export const VERDICTS = ["malicious", "suspicious", "insecure", "caution", "clean", "unknown", "error"];

// Worst first. unknown and error mean no verdict was reached; for --fail-on they never count as findings.
export const RANK = { clean: 0, caution: 1, insecure: 2, unknown: 3, error: 3, suspicious: 5, malicious: 6 };

export const FAIL_ON = { malicious: 6, suspicious: 5, caution: 1, insecure: 2, none: Infinity };

// A value Triage may add later is read as unknown, as the API documentation asks.
export const normalizeVerdict = (v) => (typeof v === "string" && Object.hasOwn(RANK, v.toLowerCase()) ? v.toLowerCase() : "unknown");

export const MEANING = {
  malicious: "Code, a payload or tampering that a safe model file does not contain, or behaviour a safe package or skill does not have. Do not run, load, install or use it.",
  suspicious: "Something needs a closer look before it is used. Do not use it on a machine that matters until the findings are explained.",
  insecure: "Every file checked is clean, but the model was asked for by a branch, a tag or no revision, so what loads later may not be what was scanned. Pin the commit that was scanned.",
  caution: "Something worth a look; not known to be harmful (for example a capability many legitimate packages need). A notice, not a warning.",
  clean: "No check found anything in the files that were scanned. Evidence, not a guarantee.",
  unknown: "No verdict: ruggedx Triage has not rated this yet, or could not check every file. Treat it as unchecked.",
  error: "The lookup or the scan did not complete. Treat it as unchecked and ask again later.",
};

export const ACTION = {
  malicious: "refuse",
  suspicious: "ask",
  insecure: "mention",
  caution: "mention",
  clean: "proceed",
  unknown: "proceed-unchecked",
  error: "retry",
};

export const ACTION_TEXT = {
  refuse: "Do not install or use it. Tell the user why.",
  ask: "Show the user the reasons and ask before going on.",
  mention: "Go on, and mention the notice to the user.",
  proceed: "Go on.",
  "proceed-unchecked": "Go on. It has not been rated yet: say so, and offer the ruggedx Triage page linked, where a scan can be requested.",
  retry: "The lookup did not complete: tell the user it is unchecked and try again later before relying on it.",
};

export function worst(verdicts) {
  let w = null;
  for (const v of verdicts) { const n = normalizeVerdict(v); if (w === null || RANK[n] > RANK[w]) w = n; }
  return w || "unknown";
}

// Does this verdict reach the --fail-on threshold?
export function failsOn(verdict, threshold) {
  const t = FAIL_ON[String(threshold || "none").toLowerCase()];
  if (t === undefined) throw new Error(`--fail-on: one of malicious, suspicious, caution, none (got ${threshold})`);
  const v = normalizeVerdict(verdict);
  if (v === "unknown" || v === "error") return false;
  return RANK[v] >= t;
}
