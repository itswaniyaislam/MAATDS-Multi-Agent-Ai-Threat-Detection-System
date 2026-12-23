

import React, { useState } from "react";

const menu = [
  { name: "Overview", icon: "▦" },
  { name: "Threat Intelligence", icon: "◈" },
  { name: "Security Alerts", icon: "⚠" },
  { name: "Agent Monitoring", icon: "▣" },
  { name: "Security Logs", icon: "☷" },
  { name: "Vulnerability Scanner", icon: "⌕" },
  { name: "Incident Response", icon: "◉" },
  { name: "Reports", icon: "▤" }
];

const alerts = [
  { id: "ALT-001", threat: "Brute Force Attack", ip: "192.168.1.10", severity: "Critical", time: "10:42:15", status: "Open" },
  { id: "ALT-002", threat: "SQL Injection", ip: "192.168.1.15", severity: "High", time: "10:38:22", status: "Investigating" },
  { id: "ALT-003", threat: "Suspicious Login", ip: "192.168.1.25", severity: "High", time: "10:25:40", status: "Resolved" },
  { id: "ALT-004", threat: "XSS Attempt", ip: "192.168.1.30", severity: "Critical", time: "10:18:12", status: "Open" }
];

function Dashboard({ user, onLogout }) {
  const [active, setActive] = useState("Overview");
  const [search, setSearch] = useState("");

  const userName = user?.name || "Analyst";
  const userEmail = user?.email || "Security Team";

  const filteredAlerts = alerts.filter((a) =>
    `${a.id} ${a.threat} ${a.ip} ${a.severity}`
      .toLowerCase()
      .includes(search.toLowerCase())
  );

  const renderOverview = () => (
    <>
      <div className="welcome-row">
        <div>
          <h2>Security Overview</h2>
          <p>Monitor your security infrastructure and threats.</p>
        </div>
        <span className="online-badge">
          ● All Systems Operational
        </span>
      </div>

      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-top">
            <span>Total Events</span><b>◈</b>
          </div>
          <h2>24,850</h2>
          <small className="green">↑ 12.5% <span>vs last week</span></small>
        </div>

        <div className="stat-card">
          <div className="stat-top">
            <span>Critical Alerts</span><b>⚠</b>
          </div>
          <h2 className="red">12</h2>
          <small className="red">↑ 4.2% <span>vs last week</span></small>
        </div>

        <div className="stat-card">
          <div className="stat-top">
            <span>Active Agents</span><b>▣</b>
          </div>
          <h2>18 <span className="muted">/ 20</span></h2>
          <small className="green">90% <span>online</span></small>
        </div>

        <div className="stat-card">
          <div className="stat-top">
            <span>Open Incidents</span><b>◉</b>
          </div>
          <h2 className="orange">07</h2>
          <small className="orange">Needs attention</small>
        </div>
      </div>

      <div className="analytics-grid">
        <div className="panel">
          <div className="panel-heading">
            <div>
              <h3>Threat Activity</h3>
              <p>Security events over the last 7 days</p>
            </div>
            <span className="chart-label">Last 7 days</span>
          </div>

          <div className="chart">
            {[45, 70, 52, 90, 62, 78, 55, 85, 48, 68, 92, 60].map((v, i) => (
              <div className="bar-column" key={i}>
                <div className="bar" style={{ height: `${v}%` }} />
              </div>
            ))}
          </div>

          <div className="chart-labels">
            <span>Mon</span><span>Tue</span><span>Wed</span>
            <span>Thu</span><span>Fri</span><span>Sat</span><span>Sun</span>
          </div>
        </div>

        <div className="panel">
          <div className="panel-heading">
            <div>
              <h3>Threat Severity</h3>
              <p>Detected threat distribution</p>
            </div>
          </div>

          <div className="severity-list">
            <div><span className="dot red-dot" /> Critical <b>12</b></div>
            <div><span className="dot orange-dot" /> High <b>35</b></div>
            <div><span className="dot yellow-dot" /> Medium <b>58</b></div>
            <div><span className="dot green-dot" /> Low <b>95</b></div>
          </div>

          <div className="severity-progress">
            <span /><span /><span /><span />
          </div>
        </div>
      </div>

      <div className="analytics-grid">
        <div className="panel">
          <div className="panel-heading">
            <div>
              <h3>Recent Security Alerts</h3>
              <p>Latest detected security incidents</p>
            </div>
            <button className="text-btn" onClick={() => setActive("Security Alerts")}>
              View all →
            </button>
          </div>

          <AlertTable data={alerts.slice(0, 4)} />
        </div>

        <div className="panel">
          <div className="panel-heading">
            <div>
              <h3>Agent Status</h3>
              <p>Endpoint monitoring overview</p>
            </div>
            <button className="text-btn" onClick={() => setActive("Agent Monitoring")}>
              View all →
            </button>
          </div>

          <div className="agent-row"><span>Windows Endpoint 01</span><b className="green">● Active</b></div>
          <div className="agent-row"><span>Windows Endpoint 02</span><b className="green">● Active</b></div>
          <div className="agent-row"><span>Linux Server 01</span><b className="green">● Active</b></div>
          <div className="agent-row"><span>Linux Server 02</span><b className="red">● Offline</b></div>
        </div>
      </div>
    </>
  );

  const renderPage = () => {
    if (active === "Overview") return renderOverview();

    if (active === "Threat Intelligence") {
      return (
        <div className="panel page-panel">
          <h3>Threat Intelligence</h3>
          <p>Monitor and analyze detected cyber threats.</p>

          <div className="stats-grid">
            <div className="stat-card"><span>Brute Force</span><h2 className="red">45</h2></div>
            <div className="stat-card"><span>SQL Injection</span><h2 className="orange">28</h2></div>
            <div className="stat-card"><span>XSS Attacks</span><h2>19</h2></div>
          </div>

          <h3>Threat Sources</h3>
          <p>192.168.1.10 — Suspicious login activity</p>
          <p>192.168.1.15 — SQL Injection attempt</p>
        </div>
      );
    }

    if (active === "Security Alerts") {
      return (
        <div className="panel page-panel">
          <h3>Security Alerts</h3>
          <p>Review and investigate detected security events.</p>
          <AlertTable data={filteredAlerts} />
        </div>
      );
    }

    if (active === "Agent Monitoring") {
      return (
        <div className="panel page-panel">
          <h3>Agent Monitoring</h3>
          <p>Monitor endpoint connectivity and agent health.</p>

          {["Windows Endpoint 01", "Windows Endpoint 02", "Linux Server 01", "Linux Server 02"].map((name, i) => (
            <div className="agent-row" key={name}>
              <span>{name}</span>
              <b className={i === 3 ? "red" : "green"}>
                {i === 3 ? "● Offline" : "● Active"}
              </b>
            </div>
          ))}
        </div>
      );
    }

    if (active === "Security Logs") {
      return (
        <div className="panel page-panel">
          <h3>Security Logs</h3>
          <p>System and security event overview.</p>

          {["User authentication event", "Firewall connection event", "Failed login attempt", "System configuration change"].map((log, i) => (
            <div className="agent-row" key={i}>
              <span>{log}</span>
              <small>Event #{1001 + i}</small>
            </div>
          ))}
        </div>
      );
    }

    if (active === "Vulnerability Scanner") {
      return (
        <div className="panel page-panel">
          <h3>Vulnerability Scanner</h3>
          <p>Review vulnerability assessment results.</p>

          <div className="stats-grid">
            <div className="stat-card"><span>Critical</span><h2 className="red">02</h2></div>
            <div className="stat-card"><span>High</span><h2 className="orange">05</h2></div>
            <div className="stat-card"><span>Medium</span><h2>08</h2></div>
            <div className="stat-card"><span>Low</span><h2 className="green">12</h2></div>
          </div>

          <p>Scanner integration: Awaiting Nuclei API connection.</p>
        </div>
      );
    }

    if (active === "Incident Response") {
      return (
        <div className="panel page-panel">
          <h3>Incident Response</h3>
          <p>Track and manage security incidents.</p>

          {alerts.filter(a => a.status !== "Resolved").map(a => (
            <div className="agent-row" key={a.id}>
              <span>{a.id} — {a.threat}</span>
              <b className="orange">{a.status}</b>
            </div>
          ))}
        </div>
      );
    }

    if (active === "Reports") {
      return (
        <div className="panel page-panel">
          <h3>Security Reports</h3>
          <p>Review your security monitoring summary.</p>

          <div className="stats-grid">
            <div className="stat-card"><span>Total Events</span><h2>24,850</h2></div>
            <div className="stat-card"><span>Incidents</span><h2>07</h2></div>
          </div>

          <button className="primary-btn" onClick={() => window.print()}>
            Print Report
          </button>
        </div>
      );
    }
  };

  return (
    <div className="soc-layout">

      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">M</div>
          <div>
            <h2>MAATDS</h2>
            <small>AI SECURITY PLATFORM</small>
          </div>
        </div>

        <p className="menu-label">MAIN MENU</p>

        <nav>
          {menu.map(item => (
            <button
              key={item.name}
              className={active === item.name ? "nav-item selected" : "nav-item"}
              onClick={() => setActive(item.name)}
            >
              <span className="nav-icon">{item.icon}</span>
              {item.name}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <span className="online-dot" /> SOC SYSTEM ONLINE
          <small>MAATDS v1.0</small>
        </div>
      </aside>

      <main className="soc-main">
        <header className="topbar">

          <div className="breadcrumb">
            Security Center / <b>{active}</b>
          </div>

          <div className="top-actions">
            <input
              className="search-box"
              placeholder="Search alerts..."
              value={search}
              onChange={e => setSearch(e.target.value)}
            />

            <span className="notification">♧</span>

           <div className="profile">
  <span>
    {(userName || userEmail).charAt(0).toUpperCase()}
  </span>
  <div>
    <b>{userName}</b>
    <small>{userEmail}</small>
  </div>
</div>

            <button
              className="logout-btn"
              onClick={onLogout}
              type="button"
            >
              Logout
            </button>
          </div>

        </header>

        <div className="page-content">
          {renderPage()}
          <footer>
            MAATDS Security Operations Center © 2026
          </footer>
        </div>
      </main>

    </div>
  );
}

function AlertTable({ data }) {
  return (
    <div className="table-scroll">
      <table className="alerts-table">
        <thead>
          <tr>
            <th>Alert ID</th>
            <th>Threat</th>
            <th>Source IP</th>
            <th>Severity</th>
            <th>Status</th>
          </tr>
        </thead>

        <tbody>
          {data.map(a => (
            <tr key={a.id}>
              <td>{a.id}</td>
              <td>{a.threat}</td>
              <td>{a.ip}</td>
              <td>
                <span className={`severity ${a.severity.toLowerCase()}`}>
                  {a.severity}
                </span>
              </td>
              <td>{a.status}</td>
            </tr>
          ))}

          {data.length === 0 && (
            <tr>
              <td colSpan="5">No matching alerts found.</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

export default Dashboard;
