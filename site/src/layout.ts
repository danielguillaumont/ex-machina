// Static layout for the explorer graph. Nodes sit in columns: MAA approver
// groups on the far left, then identities, then each further hop of a reach
// path, and managed devices on the right. Reach paths read left to right;
// forgery paths point left, at the second key. A D3 force simulation, run to rest
// once (no animation), spreads nodes within their column and pulls linked
// nodes level with each other. The result is deterministic.
import {
  forceCollide,
  forceLink,
  forceSimulation,
  forceX,
  forceY,
  type SimulationLinkDatum,
  type SimulationNodeDatum,
} from "d3";
import { FLEET_ID, type Graph, type GraphNode } from "./graph";

export interface Point {
  x: number;
  y: number;
}

export interface Layout {
  pos: Map<string, Point>;
  width: number;
  height: number;
}

type SimNode = GraphNode & SimulationNodeDatum & { col: number; ty: number };
type SimLink = SimulationLinkDatum<SimNode>;

export const ROW = 64; // vertical space per node in the busiest column
export const COL = 200; // horizontal space between columns
const PAD = 80;

/** Column of each node: approver groups, identities, then hops along reach edges. */
export function columns(g: Graph): Map<string, number> {
  const col = new Map<string, number>();
  const base = g.nodes.some((n) => n.role === "approver") ? 1 : 0;
  for (const n of g.nodes) if (n.role === "identity") col.set(n.id, base);
  const reach = g.edges.filter((e) => e.layer === "reach" && e.target !== FLEET_ID);
  // Relax until stable; paths are short, so this ends after a few passes.
  for (let changed = true, pass = 0; changed && pass < g.nodes.length; pass++) {
    changed = false;
    for (const e of reach) {
      const from = col.get(e.source);
      if (from === undefined || col.get(e.target) === base) continue;
      const have = col.get(e.target);
      if (have === undefined || from + 1 < have) {
        col.set(e.target, from + 1);
        changed = true;
      }
    }
  }
  // The fleet is always the last column.
  for (const n of g.nodes) if (n.role === "approver") col.set(n.id, 0);
  for (const n of g.nodes) if (!col.has(n.id) && n.id !== FLEET_ID) col.set(n.id, base + 1);
  let last = base + 1;
  for (const c of col.values()) last = Math.max(last, c); // no spread: it overflows on big graphs
  last += 1;
  col.set(FLEET_ID, last);
  return col;
}

export function layout(g: Graph): Layout {
  const col = columns(g);
  const last = col.get(FLEET_ID) ?? 2;
  // Order nodes in each column by label and give each an even starting
  // height; the forces then pull linked nodes level.
  const groups = new Map<number, GraphNode[]>();
  for (const n of g.nodes) {
    const c = col.get(n.id) ?? 1;
    groups.set(c, [...(groups.get(c) ?? []), n]);
  }
  let busiest = 0;
  for (const v of groups.values()) busiest = Math.max(busiest, v.length);
  const height = Math.max(busiest * ROW, 4 * ROW) + 2 * PAD;
  const width = last * COL + 2 * PAD;
  const nodes: SimNode[] = [];
  for (const [c, list] of groups) {
    list.sort((a, b) => a.label.localeCompare(b.label));
    const step = (height - 2 * PAD) / list.length;
    list.forEach((n, i) => {
      const ty = PAD + step * (i + 0.5);
      nodes.push({ ...n, col: c, ty, x: PAD + c * COL, y: ty });
    });
  }
  const links: SimLink[] = g.edges.map((e) => ({ source: e.source, target: e.target }));
  forceSimulation(nodes)
    .force("link", forceLink<SimNode, SimLink>(links).id((d) => d.id).strength(0.04))
    .force("collide", forceCollide(ROW / 2))
    .force("x", forceX<SimNode>((d) => PAD + d.col * COL).strength(1))
    .force("y", forceY<SimNode>((d) => d.ty).strength(0.25))
    .stop()
    .tick(300);
  const pos = new Map<string, Point>();
  for (const n of nodes) {
    pos.set(n.id, {
      x: Math.round(Math.min(width - PAD / 2, Math.max(PAD / 2, n.x ?? 0))),
      y: Math.round(Math.min(height - PAD / 2, Math.max(PAD / 2, n.y ?? 0))),
    });
  }
  return { pos, width, height };
}
