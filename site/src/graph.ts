// Builds the BlueBook explorer's graph from the JSON report. Pure: no DOM,
// no D3, so it is unit-tested (graph.test.ts).
//
// Reach edges come from the attack paths the report prints (finding paths
// and each Doomsday entry's best path). Every path also gets an edge from
// its last node to the fleet, labelled with the capability, so a selected
// principal's blast radius ends at the devices it can reach.
//
// Forgery edges come from the Four Eyes findings that name a principal and an
// approver group: EXM-F-010 (can add members), EXM-F-012 (can create an
// account and add it) and EXM-F-017 (can reset an approver's credentials).
import type { Finding, Path, Report, Severity } from "./report";
import { severityOrder } from "./report";

export type NodeKind =
  | "User"
  | "ServicePrincipal"
  | "Group"
  | "ApproverGroup"
  | "IntuneRole"
  | "EntraRole"
  | "Resource"
  | "Fleet";

/** Colour role: only three, so identity never rests on colour alone. */
export type NodeRole = "identity" | "approver" | "other";

export interface GraphNode {
  id: string;
  label: string;
  kind: NodeKind;
  role: NodeRole;
}

export type EdgeLayer = "reach" | "forgery";

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  kind: string;
  /** Full label, for tooltips: the edge kind and what it goes through. */
  label: string;
  /** A few words, drawn on the graph. */
  short: string;
  layer: EdgeLayer;
}

export interface Principal {
  id: string;
  name: string;
  kind: NodeKind;
  devices: number;
  personal: number;
  score: number;
  capabilities: string[];
  worst: Severity;
  findings: Finding[];
  /** Distinct reach paths, from findings and the Doomsday list. */
  paths: Path[];
  /** Edge IDs on this principal's reach paths. */
  reach: Set<string>;
  /** Edge IDs of this principal's forgery paths. */
  forgery: Set<string>;
}

export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  /** Principals with at least one finding, highest score first. */
  principals: Principal[];
  fleet: { devices: number; personal: number };
}

export const FLEET_ID = "fleet";

const forgeryKinds: Record<string, { kind: string; label: string }> = {
  "EXM-F-010": { kind: "CanAddMember", label: "can add members" },
  "EXM-F-012": { kind: "CanCreateApprover", label: "can create an approver" },
  "EXM-F-017": { kind: "CanResetApprover", label: "can reset an approver's credentials" },
};

/** Node kind of a step's target, from the edge kind that reaches it. */
function targetKind(edgeKind: string): NodeKind {
  switch (edgeKind) {
    case "MemberOf":
      return "Group";
    case "HasIntuneRole":
      return "IntuneRole";
    case "HasEntraRole":
    case "CanGrant":
      return "EntraRole";
    case "HasAppPermission":
      return "Resource";
    case "CanBecome":
      return "ServicePrincipal";
    default:
      return "Resource";
  }
}

const shortLabels: Record<string, string> = {
  MemberOf: "member of",
  HasIntuneRole: "Intune role",
  HasEntraRole: "Entra role",
  HasAppPermission: "app permission",
  CanBecome: "can become",
  CanGrant: "can grant",
};

/** A step's edge kind in a few words. */
export function shortLabel(kind: string): string {
  return shortLabels[kind] ?? kind;
}

function principalKind(kind: string | undefined): NodeKind {
  return kind === "ServicePrincipal" ? "ServicePrincipal" : "User";
}

function roleOf(kind: NodeKind): NodeRole {
  if (kind === "User" || kind === "ServicePrincipal") return "identity";
  if (kind === "ApproverGroup") return "approver";
  return "other";
}

function worse(a: Severity, b: Severity): Severity {
  return severityOrder.indexOf(a) <= severityOrder.indexOf(b) ? a : b;
}

export function buildGraph(report: Report): Graph {
  const nodes = new Map<string, GraphNode>();
  const edges = new Map<string, GraphEdge>();
  const principals = new Map<string, Principal>();

  const node = (id: string, label: string, kind: NodeKind): void => {
    const have = nodes.get(id);
    // The first kind seen wins, except that a principal's kind replaces a
    // kind guessed from an edge.
    if (have && (have.role === "identity" || roleOf(kind) !== "identity")) return;
    nodes.set(id, { id, label, kind, role: roleOf(kind) });
  };
  const edge = (source: string, target: string, kind: string, label: string, short: string, layer: EdgeLayer): string => {
    const id = `${layer}:${source}|${kind}|${target}`;
    if (!edges.has(id)) edges.set(id, { id, source, target, kind, label, short, layer });
    return id;
  };

  node(FLEET_ID, `${report.fleet.devices} managed devices`, "Fleet");

  const principal = (id: string, name: string, kind: NodeKind): Principal => {
    let p = principals.get(id);
    if (!p) {
      p = {
        id,
        name,
        kind,
        devices: 0,
        personal: 0,
        score: 0,
        capabilities: [],
        worst: "low",
        findings: [],
        paths: [],
        reach: new Set(),
        forgery: new Set(),
      };
      principals.set(id, p);
    }
    node(id, name, kind);
    return p;
  };

  const addPath = (p: Principal, path: Path): void => {
    const key = path.capability + "|" + path.steps.map((s) => `${s.from}>${s.kind}>${s.to}`).join("|");
    if (!p.paths.some((q) => q.capability + "|" + q.steps.map((s) => `${s.from}>${s.kind}>${s.to}`).join("|") === key)) {
      p.paths.push(path);
    }
    let last = p.id;
    for (const s of path.steps) {
      node(s.from, s.fromName, s.from === p.id ? p.kind : nodes.get(s.from)?.kind ?? "Resource");
      node(s.to, s.toName, targetKind(s.kind));
      p.reach.add(edge(s.from, s.to, s.kind, s.via ? `${s.kind} (${s.via})` : s.kind, shortLabel(s.kind), "reach"));
      last = s.to;
    }
    const can = `can ${path.capability}`;
    p.reach.add(edge(last, FLEET_ID, can, can, can, "reach"));
    if (!p.capabilities.includes(path.capability)) p.capabilities.push(path.capability);
    p.devices = Math.max(p.devices, path.devices);
    p.personal = Math.max(p.personal, path.personal);
  };

  for (const f of report.findings) {
    if (!f.principalId || !f.principal) continue;
    const p = principal(f.principalId, f.principal, principalKind(f.principalKind));
    p.findings.push(f);
    p.worst = p.findings.length === 1 ? f.severity : worse(p.worst, f.severity);
    p.score = Math.max(p.score, f.score ?? 0);
    for (const path of f.paths ?? []) addPath(p, path);
    const forge = forgeryKinds[f.id];
    if (forge && f.target) {
      const target = `approvers:${f.target}`;
      node(target, f.target, "ApproverGroup");
      p.forgery.add(edge(p.id, target, forge.kind, forge.label, forge.label, "forgery"));
    }
  }
  for (const d of report.doomsday) {
    const p = principal(d.principalId, d.principal, principalKind(d.principalKind));
    p.score = Math.max(p.score, d.score);
    addPath(p, d.best);
    for (const c of d.capabilities) if (!p.capabilities.includes(c)) p.capabilities.push(c);
  }

  const list = [...principals.values()].sort(
    (a, b) => b.score - a.score || b.devices - a.devices || a.name.localeCompare(b.name),
  );
  return { nodes: [...nodes.values()], edges: [...edges.values()], principals: list, fleet: report.fleet };
}

/** Node IDs touched by a set of edge IDs. */
export function nodesOf(g: Graph, edgeIDs: Set<string>): Set<string> {
  const out = new Set<string>();
  for (const e of g.edges) {
    if (edgeIDs.has(e.id)) {
      out.add(e.source);
      out.add(e.target);
    }
  }
  return out;
}
