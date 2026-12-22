import { useId, useState } from "react";
import { checkReport, type Report } from "../report";

/** Largest report file the page will read: a 100,000-device tenant's
 * report is a few megabytes, so this leaves plenty of room. */
export const maxReportBytes = 64 * 1024 * 1024;

/** readReport parses and checks a report file picked by the user. It runs
 * in the browser only: the file is never sent anywhere. */
export async function readReport(file: File): Promise<Report> {
  if (file.size > maxReportBytes) {
    throw new Error(`${file.name} is ${Math.round(file.size / 1024 / 1024)} MB; the limit is 64 MB`);
  }
  let data: unknown;
  try {
    data = JSON.parse(await file.text());
  } catch {
    throw new Error(`${file.name} is not JSON. Write one with: exmachina report <snapshot> --format json`);
  }
  return checkReport(data);
}

/** OpenReport lets a visitor view their own exmachina JSON report in the
 * explorer and Four Eyes pages, without uploading it. */
export function OpenReport({ current, onOpen, onReset }: {
  current: string | null;
  onOpen: (r: Report, name: string) => void;
  onReset: () => void;
}) {
  const id = useId();
  const [error, setError] = useState<string | null>(null);
  return (
    <section className="open-report" aria-labelledby={`${id}-h`}>
      <h2 id={`${id}-h`} className="sr-only">Your own report</h2>
      {current ? (
        <p role="status">
          Showing your report <strong>{current}</strong>. It stays in this browser tab: nothing was
          uploaded, and it is gone when you close or reload the page.{" "}
          <button type="button" onClick={() => { setError(null); onReset(); }}>Back to the BlueBook demo</button>
        </p>
      ) : (
        <p>
          <label htmlFor={`${id}-file`}>Open your own report</label>{" "}
          <input
            id={`${id}-file`}
            type="file"
            accept=".json,application/json"
            onChange={(e) => {
              const file = e.currentTarget.files?.[0];
              e.currentTarget.value = "";
              if (!file) return;
              readReport(file).then(
                (r) => { setError(null); onOpen(r, file.name); },
                (err: unknown) => setError(err instanceof Error ? err.message : String(err)),
              );
            }}
          />{" "}
          <span className="muted">
            (<code>exmachina report &lt;snapshot&gt; --format json</code>). It is read in this browser
            and never uploaded.
          </span>
        </p>
      )}
      {error && <p role="alert">{error}</p>}
    </section>
  );
}
