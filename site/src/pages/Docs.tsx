import { useEffect, useMemo } from "react";
import { docs, docSource, renderMarkdown } from "../docs";
import { repoURL } from "../site";

export function DocsIndex() {
  return (
    <div className="page">
      <h1>Docs</h1>
      <p className="lede">
        The project's own documentation, rendered from <a href={`${repoURL}/tree/main/docs`}>docs/</a> in
        the repository when the site is built.
      </p>
      <ul className="doc-list">
        {docs.map((d) => (
          <li key={d.slug}>
            <a href={`#/docs/${d.slug}`}>{d.title}</a>
            <p>{d.summary}</p>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function DocPage({ slug, anchor }: { slug: string; anchor: string | null }) {
  const doc = docs.find((d) => d.slug === slug);
  const html = useMemo(() => {
    const md = doc && docSource(doc);
    return md ? renderMarkdown(md, doc.file) : null;
  }, [doc]);

  useEffect(() => {
    if (anchor) document.getElementById(anchor)?.scrollIntoView();
  }, [anchor, html]);

  if (!doc || html === null) {
    return (
      <div className="page">
        <h1>Page not found</h1>
        <p><a href="#/docs">See all docs</a>.</p>
      </div>
    );
  }
  return (
    <div className="page doc">
      <p className="breadcrumb">
        <a href="#/docs">Docs</a> / <a href={`${repoURL}/blob/main/docs/${doc.file}`}>source on GitHub</a>
      </p>
      {/* Our own Markdown, from docs/ in this repository (see docs.ts). */}
      <article dangerouslySetInnerHTML={{ __html: html }} />
    </div>
  );
}
