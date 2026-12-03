import { sessions } from "../roadmap";
import { repoURL } from "../site";

export function Roadmap() {
  return (
    <div className="page">
      <h1>Roadmap</h1>
      <p className="lede">
        Ex Machina grows in five Sessions. Each one is a major version with one theme. The full plan
        is in <a href={`${repoURL}/blob/main/BUILD_PLAN.md`}>BUILD_PLAN.md</a>.
      </p>
      <ol className="sessions">
        {sessions.map((s) => (
          <li key={s.version} className={s.shipped ? "shipped" : undefined}>
            <h2>
              {s.name}: {s.theme} <span className="muted">({s.version})</span>
            </h2>
            <p className="session-status">
              <span aria-hidden="true">{s.shipped ? "✔ " : "○ "}</span>
              {s.status}
            </p>
            {s.note && <p>{s.note}</p>}
            <p>{s.modules}</p>
            <p className="muted">{s.showcase}</p>
          </li>
        ))}
      </ol>
    </div>
  );
}
