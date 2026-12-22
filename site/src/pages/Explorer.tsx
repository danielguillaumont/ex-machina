import { useMemo, useState } from "react";
import {
  symbol,
  symbolCircle,
  symbolDiamond,
  symbolSquare,
  symbolTriangle,
  symbolWye,
  type SymbolType,
} from "d3";
import { buildGraph, FLEET_ID, nodesOf, shortLabel, type GraphNode, type NodeKind, type Principal } from "../graph";
import { layout } from "../layout";
import { findingID, type Report } from "../report";
import { repoURL } from "../site";
import "./explorer.css";

const shapes: Record<NodeKind, SymbolType> = {
  User: symbolCircle,
  ServicePrincipal: symbolSquare,
  Group: symbolTriangle,
  ApproverGroup: symbolTriangle,
  IntuneRole: symbolDiamond,
  EntraRole: symbolDiamond,
  Resource: symbolWye,
  Fleet: symbolSquare,
};

const kindLabels: Record<NodeKind, string> = {
  User: "User",
  ServicePrincipal: "Service principal",
  Group: "Group",
  ApproverGroup: "MAA approver group",
  IntuneRole: "Intune role",
  EntraRole: "Entra role",
  Resource: "API (app permission)",
  Fleet: "Managed devices",
};

function size(n: GraphNode, p: Principal | undefined, fleet: number): number {
  if (n.id === FLEET_ID) return 1400;
  if (p) return 260 + 900 * (p.devices / Math.max(fleet, 1));
  return 260;
}

function short(label: string): string {
  const at = label.indexOf("@");
  return at > 0 ? label.slice(0, at) : label;
}

export function Explorer({ report, own = null }: { report: Report; own?: string | null }) {
  const g = useMemo(() => buildGraph(report), [report]);
  const { pos, width, height } = useMemo(() => layout(g), [g]);
  const byID = useMemo(() => new Map(g.principals.map((p) => [p.id, p])), [g]);
  const [selected, setSelected] = useState<string>(g.principals[0]?.id ?? "");
  const [forgery, setForgery] = useState(true);

  const sel = byID.get(selected);
  const lit = new Set<string>(sel ? [...sel.reach, ...(forgery ? sel.forgery : [])] : []);
  const litNodes = nodesOf(g, lit);
  if (sel) litNodes.add(sel.id);
  const edges = g.edges.filter((e) => forgery || e.layer === "reach");

  return (
    <div className="page explorer">
      <h1>{own ? "Your tenant" : "BlueBook explorer"}</h1>
      <p className="lede">
        Every identity in {own ? <>your report ({own})</> : <>the synthetic BlueBook "forged key" tenant</>}{" "}
        that can harm its {g.fleet.devices} devices, and how. Pick an identity to light up its paths
        to the devices and, in red, its ways to supply the MAA second approval itself. Approver
        groups are on the left, devices on the right.
      </p>

      <div className="explorer-grid">
        <section className="principal-list" aria-labelledby="who-title">
          <h2 id="who-title">Identities</h2>
          <ul>
            {g.principals.map((p) => (
              <li key={p.id}>
                <button
                  type="button"
                  aria-pressed={p.id === selected}
                  onClick={() => setSelected(p.id)}
                >
                  <span className="who">{p.name}</span>
                  <span className="meta">
                    {p.devices > 0 ? `${p.devices} devices` : "no device reach"}
                    {p.forgery.size > 0 ? ` · ${p.forgery.size} forgery path${p.forgery.size === 1 ? "" : "s"}` : ""}
                  </span>
                </button>
              </li>
            ))}
          </ul>
          <label className="toggle">
            <input type="checkbox" checked={forgery} onChange={(e) => setForgery(e.target.checked)} />
            Show the Four Eyes layer (forgery paths and findings)
          </label>
        </section>

        <figure className="graph">
          <svg viewBox={`0 0 ${width} ${height}`} role="group" aria-label="Attack path graph. MAA approver groups are on the left, then identities, then roles and permissions, and managed devices on the right.">
            <defs>
              {(["reach", "lit", "forgery"] as const).map((m) => (
                <marker key={m} id={`arrow-${m}`} viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                  <path d="M0,0 L10,5 L0,10 z" className={`arrowhead ${m}`} />
                </marker>
              ))}
            </defs>
            <g aria-hidden="true">
              {edges.map((e) => {
                const a = pos.get(e.source);
                const b = pos.get(e.target);
                if (!a || !b) return null;
                const on = lit.has(e.id);
                const dx = b.x - a.x;
                const dy = b.y - a.y;
                const len = Math.hypot(dx, dy) || 1;
                const r = e.target === FLEET_ID ? 30 : 20;
                const x2 = b.x - (dx / len) * r;
                const y2 = b.y - (dy / len) * r;
                const cls = `edge ${e.layer}${on ? " lit" : ""}${sel && !on ? " dim" : ""}`;
                const marker = e.layer === "forgery" ? "forgery" : on ? "lit" : "reach";
                return (
                  <g key={e.id}>
                    <line className={cls} x1={a.x} y1={a.y} x2={x2} y2={y2} markerEnd={`url(#arrow-${marker})`}>
                      <title>{e.label}</title>
                    </line>
                    {on && (
                      <text className="edge-label" x={(a.x + x2) / 2} y={(a.y + y2) / 2 - 6} textAnchor="middle">
                        {e.short}
                      </text>
                    )}
                  </g>
                );
              })}
            </g>
            {g.nodes.map((n) => {
              const at = pos.get(n.id);
              if (!at) return null;
              const p = byID.get(n.id);
              const d = symbol(shapes[n.kind], size(n, p, g.fleet.devices))() ?? "";
              const cls = `node ${n.role}${n.id === FLEET_ID ? " fleet" : ""}${sel && !litNodes.has(n.id) ? " dim" : ""}${n.id === selected ? " selected" : ""}`;
              const label = (
                <text className="node-label" y={n.id === FLEET_ID ? 38 : 30} textAnchor="middle">
                  {short(n.label)}
                </text>
              );
              if (!p) {
                return (
                  <g key={n.id} className={cls} transform={`translate(${at.x},${at.y})`} aria-hidden="true">
                    <path d={d} />
                    <title>{`${kindLabels[n.kind]}: ${n.label}`}</title>
                    {label}
                  </g>
                );
              }
              return (
                <g
                  key={n.id}
                  className={`${cls} selectable`}
                  transform={`translate(${at.x},${at.y})`}
                  role="button"
                  tabIndex={0}
                  aria-pressed={n.id === selected}
                  aria-label={`${p.name}, ${kindLabels[p.kind]}, ${p.devices} devices`}
                  onClick={() => setSelected(p.id)}
                  onKeyDown={(ev) => {
                    if (ev.key === "Enter" || ev.key === " ") {
                      ev.preventDefault();
                      setSelected(p.id);
                    }
                  }}
                >
                  <circle className="hit" r={26} />
                  <path d={d} />
                  {label}
                </g>
              );
            })}
          </svg>
          <figcaption>
            <Legend />
          </figcaption>
        </figure>

        <p className="sr-only" role="status">{sel ? `Showing ${sel.name}.` : ""}</p>
        {sel && <Detail p={sel} fleet={g.fleet.devices} forgery={forgery} />}
      </div>
    </div>
  );
}

function Legend() {
  const items: { kind: NodeKind; role: string }[] = [
    { kind: "User", role: "identity" },
    { kind: "ServicePrincipal", role: "identity" },
    { kind: "Group", role: "other" },
    { kind: "IntuneRole", role: "other" },
    { kind: "Resource", role: "other" },
    { kind: "ApproverGroup", role: "approver" },
    { kind: "Fleet", role: "other fleet" },
  ];
  return (
    <ul className="legend">
      {items.map((i) => (
        <li key={i.kind}>
          <svg width="18" height="18" viewBox="-9 -9 18 18" aria-hidden="true">
            <g className={`node ${i.role}`}>
              <path d={symbol(shapes[i.kind], 110)() ?? ""} />
            </g>
          </svg>
          {i.kind === "IntuneRole" ? "Intune or Entra role" : kindLabels[i.kind]}
        </li>
      ))}
      <li>
        <svg width="28" height="10" aria-hidden="true"><line className="edge reach lit" x1="2" y1="5" x2="26" y2="5" /></svg>
        Path to devices
      </li>
      <li>
        <svg width="28" height="10" aria-hidden="true"><line className="edge forgery lit" x1="2" y1="5" x2="26" y2="5" /></svg>
        Forgery path (dashed)
      </li>
    </ul>
  );
}

function Detail({ p, fleet, forgery }: { p: Principal; fleet: number; forgery: boolean }) {
  const findings = p.findings.filter((f) => forgery || !f.id.startsWith("EXM-F"));
  return (
    <section className="detail" aria-labelledby="detail-title">
      <h2 id="detail-title">{p.name}</h2>
      <p className="muted">{kindLabels[p.kind]}{p.score > 0 ? ` · score ${p.score}` : ""}</p>
      {p.devices > 0 ? (
        <>
          <p>
            Can reach <strong>{p.devices} of {fleet}</strong> devices ({p.personal} personal).
          </p>
          <meter min={0} max={fleet} value={p.devices} aria-label={`${p.devices} of ${fleet} devices`} />
          <p>Can: {p.capabilities.join(", ")}.</p>
          <h3>Paths ({p.paths.length})</h3>
          <ol className="paths">
            {p.paths.map((path, i) => (
              <li key={i}>
                {path.steps.map((s, j) => (
                  <span key={j}>
                    {j === 0 ? s.fromName : ""} → <span className="muted">{shortLabel(s.kind)}{s.via && s.via !== s.toName ? ` (${s.via})` : ""}</span> → {s.toName}
                  </span>
                ))}
                {" "}→ <strong>can {path.capability} {path.devices} devices</strong>
                {path.requiresPIMActivation ? " (after PIM activation)" : ""}
              </li>
            ))}
          </ol>
        </>
      ) : (
        <p>No direct reach to devices. Its findings are about the MAA second key.</p>
      )}
      <h3>Findings ({findings.length})</h3>
      {findings.length === 0 ? (
        <p>None beyond its place on the Doomsday list.</p>
      ) : (
        <ul className="findings">
          {findings.map((f, i) => (
            <li key={`${f.id}-${i}`}>
              <span className={`sev sev-${f.severity}`}>{f.severity}</span>{" "}
              {findingID.test(f.id) ? <a href={`${repoURL}/blob/main/docs/findings/${f.id}.md`}>{f.id}</a> : f.id}
              <p>{f.detail}</p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
