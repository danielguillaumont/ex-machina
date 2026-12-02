// Docs pages: the repository's own Markdown under docs/, rendered at build
// time into the bundle, so the site and the repo never disagree. The content
// is ours (reviewed in pull requests), so the HTML is trusted.
//
// Links are rewritten for the site:
//   - a link to another doc on the site opens that page (#/docs/<slug>);
//   - "#section" opens the section on the same page (#/docs/<slug>?a=section),
//     because the hash is already the route;
//   - any other relative link opens the file on GitHub;
//   - images are bundled, so nothing loads from outside the site.
import { Marked, Renderer, type Tokens } from "marked";
import { repoURL } from "./site";

export interface Doc {
  slug: string;
  title: string;
  /** Path under docs/. */
  file: string;
  summary: string;
}

export const docs: Doc[] = [
  { slug: "methodology", title: "Methodology", file: "methodology.md", summary: "The graph model, device counting, escalation paths, scoring and the Four Eyes rules." },
  { slug: "threat-model", title: "Threat model", file: "threat-model.md", summary: "What Ex Machina defends against, and the risks of running it." },
  { slug: "permissions", title: "Permissions", file: "permissions.md", summary: "The read-only permissions the collecting identity needs, and why." },
  { slug: "bloodhound", title: "BloodHound guide", file: "bloodhound.md", summary: "Exporting to BloodHound OpenGraph and querying it next to AzureHound." },
  { slug: "findings", title: "Findings", file: "findings/README.md", summary: "Every finding ID, its severity and what it means." },
];

const sources = import.meta.glob<string>(
  ["../../docs/{methodology,threat-model,permissions,bloodhound}.md", "../../docs/findings/README.md"],
  { query: "?raw", import: "default", eager: true },
);
const images = import.meta.glob<string>("../../docs/img/**/*.{png,svg}", {
  query: "?url",
  import: "default",
  eager: true,
});

/** GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens. */
export function slugify(text: string): string {
  return text
    .toLowerCase()
    .trim()
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .replace(/\s/g, "-");
}

/** Repository path of href, relative to docs/<file>. */
function resolvePath(href: string, file: string): string {
  return new URL(href, `https://repo.invalid/docs/${file}`).pathname.replace(/^\//, "");
}

const hasScheme = /^[a-z][a-z0-9+.-]*:/i;

/** Only https: and mailto: links leave the site; any other scheme
 * (javascript:, data:, vbscript:) becomes a dead "#" link. */
function safeAbsolute(href: string, schemes: RegExp): string {
  return schemes.test(href) ? href : "#";
}

/** Site or GitHub URL for a link in docs/<file>. */
export function rewriteLink(href: string, file: string, docList: Doc[] = docs): string {
  if (hasScheme.test(href)) return safeAbsolute(href, /^(https|mailto):/i);
  const self = docList.find((d) => d.file === file);
  if (href.startsWith("#")) return self ? `#/docs/${self.slug}?a=${encodeURIComponent(href.slice(1))}` : href;
  const [path = "", anchor] = href.split("#");
  const target = resolvePath(path, file);
  const doc = docList.find((d) => `docs/${d.file}` === target);
  if (doc) return `#/docs/${doc.slug}${anchor ? `?a=${encodeURIComponent(anchor)}` : ""}`;
  const kind = path.endsWith("/") ? "tree" : "blob";
  return `${repoURL}/${kind}/main/${target}${anchor ? `#${anchor}` : ""}`;
}

/** Bundled URL for an image in docs/<file>, or the GitHub URL if it is not bundled. */
function rewriteImage(href: string, file: string): string {
  if (hasScheme.test(href)) return safeAbsolute(href, /^https:/i);
  const target = resolvePath(href, file);
  return images[`../../${target}`] ?? `${repoURL}/raw/main/${target}`;
}

export function renderMarkdown(md: string, file: string): string {
  const seen = new Map<string, number>();
  const renderer = new Renderer();
  renderer.heading = function ({ tokens, depth, text }: Tokens.Heading) {
    const base = slugify(text.replace(/`/g, ""));
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    const id = n === 0 ? base : `${base}-${n}`;
    return `<h${depth} id="${id}">${this.parser.parseInline(tokens)}</h${depth}>\n`;
  };
  // Raw HTML in a doc is shown as text, never parsed: the output goes into
  // innerHTML, so an <img onerror> or <script> would otherwise run.
  renderer.html = function ({ text }: Tokens.HTML | Tokens.Tag) {
    return escapeHTML(text);
  };
  // Wide tables scroll inside a focusable region, so keyboard users can scroll.
  renderer.table = function (token: Tokens.Table) {
    return `<div class="table-wrap" tabindex="0" role="region" aria-label="Table">${Renderer.prototype.table.call(this, token)}</div>\n`;
  };
  const marked = new Marked({
    gfm: true,
    renderer,
    walkTokens(token) {
      if (token.type === "link") token.href = rewriteLink(token.href, file);
      if (token.type === "image") token.href = rewriteImage(token.href, file);
    },
  });
  return marked.parse(md, { async: false });
}

function escapeHTML(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

export function docSource(d: Doc): string | undefined {
  return sources[`../../docs/${d.file}`];
}
