import { findingID, type Coverage, type Finding, type Report } from "../report";
import { repoURL } from "../site";

/** Forgery techniques, one column each in the matrix. */
export const techniques = [
  { id: "EXM-F-010", label: "Can add members to the approver group" },
  { id: "EXM-F-012", label: "Can create an account and make it an approver" },
  { id: "EXM-F-017", label: "Can reset an approver's credentials" },
] as const;

export interface ForgeryRow {
  principal: string;
  kind: string;
  /** Approver groups per technique ID. */
  cells: Record<string, string[]>;
  /** EXM-F-016: also destructive, so it can approve its own destructive action. */
  selfApproves: boolean;
}

/** One row per principal with a forgery path, ordered by how many techniques it has. */
export function forgeryMatrix(r: Report): ForgeryRow[] {
  const rows = new Map<string, ForgeryRow>();
  const row = (f: Finding): ForgeryRow => {
    const key = f.principalId ?? f.principal ?? "";
    let x = rows.get(key);
    if (!x) {
      x = { principal: f.principal ?? "", kind: f.principalKind ?? "", cells: {}, selfApproves: false };
      rows.set(key, x);
    }
    return x;
  };
  for (const f of r.findings) {
    if (!f.principal) continue;
    if (f.id === "EXM-F-016") row(f).selfApproves = true;
    if (techniques.some((t) => t.id === f.id) && f.target) {
      const x = row(f);
      const cell = (x.cells[f.id] ??= []);
      if (!cell.includes(f.target)) cell.push(f.target);
      cell.sort();
    }
  }
  const count = (x: ForgeryRow) => Object.keys(x.cells).length + (x.selfApproves ? 1 : 0);
  return [...rows.values()].sort((a, b) => count(b) - count(a) || a.principal.localeCompare(b.principal));
}

/** Approver-group hygiene findings: no principal path, but they weaken the key. */
const hygiene = new Set(["EXM-F-011", "EXM-F-013", "EXM-F-014", "EXM-F-015"]);

function Status({ c }: { c: Coverage }) {
  if (c.status === "covered") return <span className="status good"><span aria-hidden="true">✔ </span>covered</span>;
  if (c.status === "unproven") return <span className="status warn"><span aria-hidden="true">? </span>unproven</span>;
  return <span className="status bad"><span aria-hidden="true">✖ </span>no policy</span>;
}

function findingLink(id: string) {
  if (!findingID.test(id)) return <>{id}</>;
  return <a href={`${repoURL}/blob/main/docs/findings/${id}.md`}>{id}</a>;
}

export function FourEyes({ report }: { report: Report }) {
  const rows = forgeryMatrix(report);
  const others = report.findings.filter((f) => hygiene.has(f.id));
  return (
    <div className="page four-eyes">
      <h1>Four Eyes</h1>
      <p className="lede">
        Intune Multi Admin Approval (MAA) makes a second admin approve a destructive action. Four
        Eyes asks two questions: which actions does a policy cover, and can an attacker supply the
        second approval themselves?
      </p>
      <p>
        Every Four Eyes result is <strong>modelled</strong>: derived from the tenant's
        configuration and Microsoft's documentation, not tested in a live tenant. Where Microsoft
        does not document a behaviour, Ex Machina assumes the weaker protection and says so. The
        rules are in the <a href="#/docs/methodology">methodology</a>. The tables below are the
        CLI's results for the synthetic BlueBook "forged key" tenant.
      </p>

      <section aria-labelledby="coverage-title">
        <h2 id="coverage-title">1. Coverage: which actions need a second admin?</h2>
        <div className="table-wrap" tabIndex={0} role="region" aria-labelledby="coverage-title">
          <table>
            <caption>
              MAA access policies per destructive capability. <em>Unproven</em> means Microsoft does
              not document that the policy covers it, so it gets no protection credit
              ({findingLink("EXM-F-007")}).
            </caption>
            <thead>
              <tr>
                <th scope="col">Capability</th>
                <th scope="col">MAA</th>
                <th scope="col">Policies</th>
                <th scope="col">Excluded from the policy</th>
                <th scope="col">Identities that hold it</th>
              </tr>
            </thead>
            <tbody>
              {report.coverage.map((c) => (
                <tr key={c.capability}>
                  <th scope="row">{c.label}</th>
                  <td><Status c={c} /></td>
                  <td>{c.policies.length > 0 ? c.policies.join(", ") : c.unprovenBy?.length ? `not documented as covered by ${c.unprovenBy.join(", ")}` : "none"}</td>
                  <td>{c.excluded?.length ? c.excluded.join(", ") : "none"}</td>
                  <td className="num">{c.holders}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section aria-labelledby="forgery-title">
        <h2 id="forgery-title">2. Forgery: who can supply the second approval?</h2>
        <p>
          An approval is only as strong as the approver group. Anyone who can put an account they
          control into that group, or sign in as someone already in it, holds the second key. The
          last column marks identities that can also run the protected action, so they can approve
          their own destructive action ({findingLink("EXM-F-016")}).
        </p>
        <div className="table-wrap" tabIndex={0} role="region" aria-labelledby="forgery-title">
          <table>
            <caption>Forgery paths per identity, with the approver groups each path reaches.</caption>
            <thead>
              <tr>
                <th scope="col">Identity</th>
                {techniques.map((t) => (
                  <th scope="col" key={t.id}>{t.label} ({t.id})</th>
                ))}
                <th scope="col">Can approve its own destructive action (EXM-F-016)</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((x) => (
                <tr key={x.principal}>
                  <th scope="row">{x.principal}</th>
                  {techniques.map((t) => (
                    <td key={t.id}>{x.cells[t.id]?.join(", ") ?? <span className="muted">no</span>}</td>
                  ))}
                  <td>{x.selfApproves ? <strong>yes</strong> : <span className="muted">no</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {others.length > 0 && (
        <section aria-labelledby="hygiene-title">
          <h2 id="hygiene-title">3. Approver groups that weaken the key</h2>
          <ul className="findings">
            {others.map((f, i) => (
              <li key={`${f.id}-${i}`}>
                <span className={`sev sev-${f.severity}`}>{f.severity}</span> {findingLink(f.id)}
                <p>{f.detail}</p>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
