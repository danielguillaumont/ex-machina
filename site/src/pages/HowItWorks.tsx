import { repoURL } from "../site";

/** The pipeline, left to right. The ordered list below the diagram says the same in text. */
export const stages = [
  { title: "Microsoft Graph", sub: "GET only" },
  { title: "Collect", sub: "13 read-only collectors" },
  { title: "Snapshot", sub: ".exm.db, sealed" },
  { title: "Analyze", sub: "Reach + Four Eyes" },
  { title: "Report", sub: "HTML, JSON, SARIF, …" },
];

const W = 1000;
const boxW = 168;
const boxH = 84;
const gap = (W - 20 - stages.length * boxW) / (stages.length - 1);
const top = 24;

function Pipeline() {
  return (
    <svg className="pipeline" viewBox={`0 0 ${W} 200`} role="img" aria-labelledby="pipe-title" aria-describedby="pipe-desc">
      <title id="pipe-title">The Ex Machina pipeline</title>
      <desc id="pipe-desc">
        Microsoft Graph, read with GET requests only, feeds Collect, which writes a sealed snapshot file.
        Analyze runs Reach and Four Eyes on the snapshot using the YAML catalogs, and Report writes the
        results. The read-only guard sits between Graph and Collect.
      </desc>
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" className="pipe-arrowhead" />
        </marker>
      </defs>
      {stages.map((s, i) => {
        const x = 10 + i * (boxW + gap);
        return (
          <g key={s.title}>
            <rect x={x} y={top} width={boxW} height={boxH} rx={8} className={i === 0 ? "pipe-box pipe-external" : "pipe-box"} />
            <text x={x + boxW / 2} y={top + 36} textAnchor="middle" className="pipe-title">{s.title}</text>
            <text x={x + boxW / 2} y={top + 60} textAnchor="middle" className="pipe-sub">{s.sub}</text>
            {i < stages.length - 1 && (
              <line x1={x + boxW + 4} y1={top + boxH / 2} x2={x + boxW + gap - 6} y2={top + boxH / 2} className="pipe-line" markerEnd="url(#arrow)" />
            )}
          </g>
        );
      })}
      {/* The guard spans the Graph -> Collect arrow. */}
      <path d={`M ${10 + boxW / 2} ${top + boxH + 14} v 14 h ${boxW + gap} v -14`} className="pipe-bracket" />
      <text x={10 + boxW + gap / 2} y={top + boxH + 50} textAnchor="middle" className="pipe-note">read-only guard: every write is refused</text>
      <path d={`M ${10 + 3 * (boxW + gap) + boxW / 2} ${top + boxH + 14} v 14`} className="pipe-bracket" />
      <text x={10 + 3 * (boxW + gap) + boxW / 2} y={top + boxH + 50} textAnchor="middle" className="pipe-note">catalogs: permission → capability</text>
    </svg>
  );
}

export function HowItWorks() {
  return (
    <div className="page">
      <h1>How it works</h1>
      <p className="lede">
        One run reads your tenant, keeps what it read in a file, and analyzes that file offline. Nothing
        is ever written to the tenant.
      </p>
      <figure className="pipeline-figure">
        <Pipeline />
        <figcaption className="muted">
          <code>exmachina stryker-test</code> runs every step in one command. Each step is also its own
          command.
        </figcaption>
      </figure>

      <ol className="steps">
        <li>
          <h2>Read Microsoft Graph, read-only</h2>
          <p>
            The HTTP client refuses every request except <code>GET</code>, and <code>POST /$batch</code>{" "}
            whose inner requests are all <code>GET</code>. It sends its own re-encoding of the batch it
            checked, so nothing unchecked reaches Graph. Tests and fuzzing check this, and the
            permissions it needs are all read permissions (<a href="#/docs/permissions">Permissions</a>).
          </p>
        </li>
        <li>
          <h2>Collect: <code>exmachina collect</code></h2>
          <p>
            Collectors read users, groups and membership, Entra roles and PIM, apps and their Graph
            permissions, Intune roles and scope tags, managed devices, MAA access policies and
            authentication methods. They run one after another, batch their reads through a small worker pool, and respect Graph's{" "}
            <code>Retry-After</code>. A collector that fails is recorded, and the report says the
            collection is partial.
          </p>
        </li>
        <li>
          <h2>Snapshot: one <code>.exm.db</code> file</h2>
          <p>
            Everything collected goes into one SQLite file, written <code>0600</code> and sealed with a
            hash. Analysis, reports and diffs run on the file, offline, as often as you like. Keep it
            private: it holds your directory data.
          </p>
        </li>
        <li>
          <h2>Analyze: Reach and Four Eyes</h2>
          <p>
            <strong>Reach</strong> turns roles and permissions into capabilities (wipe, retire, delete,
            run scripts, deploy apps), counts the devices each identity reaches through scope groups and
            scope tags, and follows escalation paths such as joining a group or adding a secret to an
            app. <strong>Four Eyes</strong> checks which actions MAA covers, then the ways it models for the
            second key to be forged: adding approvers, creating one, resetting one, or using an excluded
            app (from an exclusions file you supply, because Graph does not expose them).
          </p>
          <p>
            Which permission grants which capability is data, not code: YAML catalogs with a source for
            every entry. The method is in the <a href="#/docs/methodology">methodology</a>.
          </p>
        </li>
        <li>
          <h2>Report, export, compare</h2>
          <p>
            <code>exmachina report</code> writes the terminal view, a self-contained HTML page, JSON (a
            versioned schema), Markdown and SARIF for GitHub code scanning.{" "}
            <code>exmachina export opengraph</code> writes the graph as OpenGraph JSON to upload to BloodHound CE, and{" "}
            <code>exmachina diff</code> shows what moved between two snapshots. Every finding has a stable
            ID and a page (<a href="#/docs/findings">Findings</a>).
          </p>
        </li>
      </ol>

      <p>
        The source is on <a href={repoURL}>GitHub</a>. The <a href="#/explorer">BlueBook explorer</a>{" "}
        shows the result on a synthetic tenant.
      </p>
    </div>
  );
}
