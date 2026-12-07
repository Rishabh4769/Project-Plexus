import React, { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import tableStyles from "./DataTable.module.css";
import styles from "./WebsitesPage.module.css";

const SOURCE_LABELS = { dns: "DNS", sni: "TLS SNI", http: "HTTP" };

export default function WebsitesPage({ sessionId }) {
  const [tab, setTab] = useState("websites"); // "websites" | "dns"
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [q, setQ] = useState("");

  async function load() {
    if (!sessionId) {
      setRows([]);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const res = await api.get(
        `/sessions/${encodeURIComponent(sessionId)}/${tab}?limit=500`
      );
      if (!res.ok) throw new Error(`Request failed (${res.status})`);
      setRows(await res.json());
    } catch (e) {
      setError(e.message || "Failed to load");
      setRows([]);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, sessionId]);

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return rows;
    return rows.filter(
      (r) =>
        r.domain.toLowerCase().includes(needle) ||
        r.src_ip.toLowerCase().includes(needle)
    );
  }, [rows, q]);

  const countKey = tab === "websites" ? "visits" : "queries";

  return (
    <div className={tableStyles.container}>
      <div className={tableStyles.toolbar}>
        <span className={tableStyles.title}>
          {tab === "websites" ? "Websites visited" : "DNS queries"}
        </span>
        <div className={styles.tabs} role="tablist" aria-label="Traffic views">
          <button
            className={`${styles.tab} ${tab === "websites" ? styles.tabActive : ""}`}
            onClick={() => setTab("websites")}
            role="tab"
            aria-selected={tab === "websites"}
          >
            Websites
          </button>
          <button
            className={`${styles.tab} ${tab === "dns" ? styles.tabActive : ""}`}
            onClick={() => setTab("dns")}
            role="tab"
            aria-selected={tab === "dns"}
          >
            DNS
          </button>
        </div>
        <input
          className={tableStyles.search}
          type="search"
          placeholder="Filter by domain or source IP…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          aria-label="Filter by domain or source IP"
        />
        <button
          className={styles.refresh}
          onClick={load}
          disabled={loading || !sessionId}
        >
          {loading ? "Loading…" : "Refresh"}
        </button>
        <span className={tableStyles.count}>{filtered.length} shown</span>
      </div>

      {error && (
        <div className={styles.error} role="alert">
          {error}
        </div>
      )}

      <div className={tableStyles.tableWrap}>
        <table className={tableStyles.table}>
          <thead>
            <tr>
              <th>Domain</th>
              <th>Source host</th>
              <th>{tab === "websites" ? "Visits" : "Queries"}</th>
              {tab === "websites" && <th>Seen via</th>}
              <th>First seen</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((r, i) => (
              <tr key={`${r.src_ip}-${r.domain}-${i}`}>
                <td className={tableStyles.mono}>{r.domain}</td>
                <td>
                  <span className={tableStyles.tagIp}>{r.src_ip}</span>
                </td>
                <td>{r[countKey]}</td>
                {tab === "websites" && (
                  <td>
                    {(r.sources || "")
                      .split(",")
                      .filter(Boolean)
                      .map((s) => (
                        <span key={s} className={tableStyles.tag}>
                          {SOURCE_LABELS[s] || s}
                        </span>
                      ))}
                  </td>
                )}
                <td className={tableStyles.mono}>{r.first_seen}</td>
                <td className={tableStyles.mono}>{r.last_seen}</td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={tab === "websites" ? 6 : 5}>
                  <div className={tableStyles.empty}>
                    {!sessionId
                      ? "Start a capture to collect traffic for this view."
                      : loading
                        ? "Loading…"
                        : "Nothing recorded yet in this session."}
                  </div>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
