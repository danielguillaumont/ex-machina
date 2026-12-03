import { describe, expect, it } from "vitest";
import { docs, docSource, renderMarkdown, rewriteLink, slugify } from "./docs";

const repo = "https://github.com/danielguillaumont/ex-machina";

describe("unsafe markdown", () => {
  it("turns links with other schemes into dead links", () => {
    expect(rewriteLink("javascript:alert(1)", "methodology.md")).toBe("#");
    expect(rewriteLink("JaVaScRiPt:alert(1)", "methodology.md")).toBe("#");
    expect(rewriteLink("data:text/html,x", "methodology.md")).toBe("#");
    const html = renderMarkdown("[x](javascript:alert(1)) ![i](data:image/svg+xml,x)", "methodology.md");
    expect(html).not.toMatch(/javascript:|data:/i);
  });
  it("shows raw HTML as text", () => {
    const html = renderMarkdown('<img src=x onerror="alert(1)">\n\nText <b onclick="x()">bold</b>', "methodology.md");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<b ");
    expect(html).toContain("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
  });
});

describe("rewriteLink", () => {
  it("keeps absolute URLs", () => {
    expect(rewriteLink("https://learn.microsoft.com/x", "methodology.md")).toBe("https://learn.microsoft.com/x");
    expect(rewriteLink("mailto:a@b.test", "methodology.md")).toBe("mailto:a@b.test");
  });
  it("opens a section of the same page as a route with an anchor", () => {
    expect(rewriteLink("#6-four-eyes", "methodology.md")).toBe("#/docs/methodology?a=6-four-eyes");
  });
  it("opens another doc on the site", () => {
    expect(rewriteLink("methodology.md", "bloodhound.md")).toBe("#/docs/methodology");
    expect(rewriteLink("../methodology.md#5-scoring", "findings/README.md")).toBe("#/docs/methodology?a=5-scoring");
    expect(rewriteLink("findings/README.md", "methodology.md")).toBe("#/docs/findings");
  });
  it("sends every other relative link to GitHub", () => {
    expect(rewriteLink("adr/008-four-eyes-model.md", "methodology.md")).toBe(`${repo}/blob/main/docs/adr/008-four-eyes-model.md`);
    expect(rewriteLink("../../catalogs/findings.yaml", "findings/README.md")).toBe(`${repo}/blob/main/catalogs/findings.yaml`);
    expect(rewriteLink("EXM-F-016.md", "findings/README.md")).toBe(`${repo}/blob/main/docs/findings/EXM-F-016.md`);
    expect(rewriteLink("../fixtures/", "methodology.md")).toBe(`${repo}/tree/main/fixtures/`);
    expect(rewriteLink("verify-list.md#v-021", "methodology.md")).toBe(`${repo}/blob/main/docs/verify-list.md#v-021`);
  });
});

describe("slugify", () => {
  it("matches GitHub's heading anchors", () => {
    expect(slugify("6. Four Eyes")).toBe("6-four-eyes");
    expect(slugify("How this was tested (V-027)")).toBe("how-this-was-tested-v-027");
    expect(slugify("Ex Machina in BloodHound (OpenGraph)")).toBe("ex-machina-in-bloodhound-opengraph");
  });
});

describe("renderMarkdown", () => {
  it("gives headings unique IDs and wraps tables in a focusable region", () => {
    const html = renderMarkdown("# A\n\n## Same\n\n## Same\n\n| a | b |\n|---|---|\n| 1 | 2 |\n", "methodology.md");
    expect(html).toContain('<h1 id="a">A</h1>');
    expect(html).toContain('<h2 id="same">Same</h2>');
    expect(html).toContain('<h2 id="same-1">Same</h2>');
    expect(html).toMatch(/<div class="table-wrap" tabindex="0" role="region" aria-label="Table"><table>/);
  });

  it("bundles the BloodHound screenshots instead of linking out", () => {
    const html = renderMarkdown("![alt text](img/bloodhound/01-shortest-path-to-wipe.png)", "bloodhound.md");
    expect(html).toContain('alt="alt text"');
    expect(html).not.toContain("github.com");
  });
});

describe("docs", () => {
  it("has the source of every doc page", () => {
    for (const d of docs) expect(docSource(d), d.file).toBeTruthy();
  });

  it("renders every doc page, and every link is to the site, GitHub or the web", () => {
    for (const d of docs) {
      const html = renderMarkdown(docSource(d)!, d.file);
      for (const [, href] of html.matchAll(/<a href="([^"]*)"/g)) {
        expect(href, `${d.file}: ${href}`).toMatch(/^(#\/|https:\/\/|mailto:)/);
      }
      for (const [, src] of html.matchAll(/<img src="([^"]*)"/g)) {
        expect(src, `${d.file}: ${src}`).not.toMatch(/^https?:/);
      }
    }
  });
});
