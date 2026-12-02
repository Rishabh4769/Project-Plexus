/**
 * TimelinePage — v3.2.0 Block 5: event search + unified timeline.
 *
 * First screen built in the Aurora Glass design system (chosen
 * 2026-12-02); styling is scoped to this page until the full-app
 * Aurora restyle lands. Data: GET /api/timeline (pivot) and
 * GET /api/events (filterable search).
 */
import React, { useEffect, useState } from "react";
import { api } from "../api";
import styles from "./TimelinePage.module.css";

const PRESETS = [
  { id: "1h", label: "Last 1h", hours: 1 },
  { id: "24h", label: "Last 24h", hours: 24 },
  { id: "7d", label: "Last 7d", hours: 168 },
  { id: "all", label: "All time", hours: null },
];

const CATEGORIES = ["authentication", "iam", "system", "host", "network",
                    "process", "file", "configuration", "application"];

function fmtTime(epoch) {
  if (!epoch) return "—";
  return new Date(epoch * 1000).toLocaleString();
}

export default function TimelinePage({ initialPivot }) {
  const [mode, setMode] = useState("ip");
  const [value, setValue] = useState("");
  const [preset, setPreset] = useState("24h");
  const [items, setItems] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const [filters, setFilters] = useState(
    { category: "", outcome: "", user: "", src_ip: "", q: "" });
  const [results, setResults] = useState(null);
  const [searchError, setSearchError] = useState("");

  async function runTimeline(pivotMode, pivotValue) {
    const v = (pivotValue || "").trim();
    if (!v) { setError("Enter an IP address or a user name to pivot on."); return; }
    setLoading(true); setError("");
    try {
      const res = await api.get(
        `/timeline?${pivotMode}=${encodeURIComponent(v)}&limit=1000`);
      if (!res.ok) throw new Error(`Timeline request failed (${res.status})`);
      const data = await res.json();
      setItems(data.items || []);
    } catch (e) {
      setError(e.message || "Timeline request failed");
      setItems(null);
    } finally { setLoading(false); }
  }

  useEffect(() => {
    if (initialPivot && initialPivot.value) {
      setMode(initialPivot.kind);
      setValue(initialPivot.value);
      runTimeline(initialPivot.kind, initialPivot.value);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialPivot]);

  async function runSearch() {
    setSearchError("");
    const params = new URLSearchParams();
    Object.entries(filters).forEach(([k, v]) => { if (v) params.set(k, v); });
    params.set("limit", "200");
    try {
      const res = await api.get(`/events?${params.toString()}`);
      if (!res.ok) throw new Error(`Event search failed (${res.status})`);
      setResults(await res.json());
    } catch (e) {
      setSearchError(e.message || "Event search failed");
      setResults(null);
    }
  }

  const hours = PRESETS.find((p) => p.id === preset)?.hours;
  const shown = items
    ? items.filter((i) => !hours || i.ts_epoch >= Date.now() / 1000 - hours * 3600)
    : null;

  return (
    <div className={styles.root}>
      <h2 className={styles.title}>Timeline</h2>
      <p className={styles.sub}>
        One pivot — an IP or a user — across packets, alerts and events, in time order.
      </p>

      <div className={styles.panel}>
        <div className={styles.pivotRow}>
          <div className={styles.modeToggle} role="tablist" aria-label="Pivot type">
            <button className={mode === "ip" ? styles.modeOn : styles.mode}
                    onClick={() => setMode("ip")}>IP address</button>
            <button className={mode === "user" ? styles.modeOn : styles.mode}
                    onClick={() => setMode("user")}>User</button>
          </div>
          <input
            className={styles.pivotInput}
            value={value}
            onChange={(e) => setValue(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && runTimeline(mode, value)}
            placeholder={mode === "ip" ? "e.g. 203.0.113.200" : "e.g. admin"}
            aria-label="Pivot value"
          />
          <button className={styles.goBtn} onClick={() => runTimeline(mode, value)}
                  disabled={loading}>
            {loading ? "Loading…" : "Build timeline"}
          </button>
        </div>
        <div className={styles.presetRow}>
          {PRESETS.map((p) => (
            <button key={p.id}
                    className={preset === p.id ? styles.chipOn : styles.chip}
                    onClick={() => setPreset(p.id)}>{p.label}</button>
          ))}
          {shown && (
            <span className={styles.count}>
              {shown.length} of {items.length} rows in window
            </span>
          )}
        </div>
        {error && <div className={styles.error} role="alert">{error}</div>}
        {shown && shown.length === 0 && (
          <div className={styles.empty}>Nothing for this pivot in the selected window.</div>
        )}
        {shown && shown.length > 0 && (
          <div className={styles.tlList}>
            {shown.map((i, idx) => (
              <div key={idx} className={styles.tlRow}>
                <span className={
                  i.kind === "alert" ? styles.kindAlert
                  : i.kind === "event" ? styles.kindEvent : styles.kindPacket}>
                  {i.kind.toUpperCase()}
                </span>
                <span className={styles.tlTime}>{fmtTime(i.ts_epoch)}</span>
                <span className={styles.tlSummary}>{i.summary}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className={styles.panel}>
        <h3 className={styles.panelTitle}>Event search</h3>
        <div className={styles.filterRow}>
          <select className={styles.input} value={filters.category}
                  onChange={(e) => setFilters({ ...filters, category: e.target.value })}
                  aria-label="Category">
            <option value="">All categories</option>
            {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
          <select className={styles.input} value={filters.outcome}
                  onChange={(e) => setFilters({ ...filters, outcome: e.target.value })}
                  aria-label="Outcome">
            <option value="">Any outcome</option>
            <option value="success">success</option>
            <option value="failure">failure</option>
            <option value="unknown">unknown</option>
          </select>
          <input className={styles.input} placeholder="User" value={filters.user}
                 onChange={(e) => setFilters({ ...filters, user: e.target.value })} />
          <input className={styles.input} placeholder="Source IP" value={filters.src_ip}
                 onChange={(e) => setFilters({ ...filters, src_ip: e.target.value })} />
          <input className={styles.input} placeholder="Free text (message / raw)"
                 value={filters.q}
                 onChange={(e) => setFilters({ ...filters, q: e.target.value })}
                 onKeyDown={(e) => e.key === "Enter" && runSearch()} />
          <button className={styles.goBtn} onClick={runSearch}>Search</button>
        </div>
        {searchError && <div className={styles.error} role="alert">{searchError}</div>}
        {results && (
          <>
            <div className={styles.count}>
              Showing {results.events.length} of {results.total} events
            </div>
            <table className={styles.table}>
              <thead>
                <tr><th>Time (UTC)</th><th>Category</th><th>Action</th>
                    <th>Outcome</th><th>User</th><th>Source IP</th><th>Sev</th></tr>
              </thead>
              <tbody>
                {results.events.map((e) => (
                  <tr key={e.id}>
                    <td className={styles.mono}>{e.timestamp}</td>
                    <td>{e.event_category}</td>
                    <td>{e.event_action}</td>
                    <td>{e.outcome}</td>
                    <td>{e.user_name || "—"}</td>
                    <td className={styles.mono}>{e.src_ip || "—"}</td>
                    <td>{e.severity_id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </div>
    </div>
  );
}
