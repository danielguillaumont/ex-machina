import { checked, rows, sources, tools } from "../compare";

export function Compare() {
  return (
    <div className="page">
      <h1>How it compares</h1>
      <p className="lede">
        Ex Machina does one narrow job: device reach, and whether the Multi Admin Approval second key
        holds. The tools below do other jobs well, and most of them fit alongside it.
      </p>
      <div className="table-wrap" tabIndex={0} role="region" aria-labelledby="compare-caption">
        <table className="compare">
          <caption id="compare-caption">
            What each tool answers, from the sources below (read {checked}).
          </caption>
          <thead>
            <tr>
              <th scope="col"><span className="sr-only">Question</span></th>
              {tools.map((t) => (
                <th scope="col" key={t.name}>
                  <a href={t.url}>{t.name}</a>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.question}>
                <th scope="row">{r.question}</th>
                {r.cells.map((c, i) => (
                  <td key={i}>{c}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h2>Use them together</h2>
      <p>
        To see device reach next to the rest of your Entra attack paths,{" "}
        <code>exmachina export opengraph</code> writes Ex Machina's nodes and edges as OpenGraph JSON
        that you upload to BloodHound CE v8.0.0 or later (<a href="#/docs/bloodhound">BloodHound guide</a>). Ex Machina does not replace
        Multi Admin Approval. It checks whether the approval still holds when an identity can supply the
        second approval itself.
      </p>
      <p>
        Microsoft documents both halves of that question: &ldquo;An administrator can't approve their own
        requests, even if they're a member of the approver group&rdquo;, and &ldquo;Excluding an
        application bypasses MAA protection for the affected resource type&rdquo;.
      </p>

      <h2>Sources</h2>
      <ul className="sources">
        {sources.map((s) => (
          <li key={s.url}>
            <a href={s.url}>{s.label}</a> <span className="muted">({s.note})</span>
          </li>
        ))}
      </ul>
      <p className="muted">
        If a row is wrong or out of date, please open an issue. Other projects change; this page was
        checked on {checked}.
      </p>
    </div>
  );
}
