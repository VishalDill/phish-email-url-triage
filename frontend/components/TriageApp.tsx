"use client";

import { AlertTriangle, CheckCircle2, ClipboardList, Loader2, Search, ShieldAlert } from "lucide-react";
import type React from "react";
import { FormEvent, useEffect, useMemo, useState } from "react";

import { analyzeMessage, fetchSamples } from "@/lib/api";
import { fallbackSamples } from "@/lib/fallbackSamples";
import type { AnalysisRequest, AnalysisResponse, Sample, Verdict } from "@/lib/types";

const emptyRequest: AnalysisRequest = {
  headers: "",
  sender: "",
  reply_to: "",
  subject: "",
  body: "",
  urls: [],
};

const verdictTone: Record<Verdict, string> = {
  "low risk": "text-moss bg-moss/10 border-moss/20",
  suspicious: "text-amber bg-amber/10 border-amber/30",
  "likely phishing": "text-rust bg-rust/10 border-rust/25",
};

export function TriageApp() {
  const [form, setForm] = useState<AnalysisRequest>(emptyRequest);
  const [urlText, setUrlText] = useState("");
  const [samples, setSamples] = useState<Sample[]>(fallbackSamples);
  const [result, setResult] = useState<AnalysisResponse | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    fetchSamples()
      .then(setSamples)
      .catch(() => setSamples(fallbackSamples));
  }, []);

  const hasContent = useMemo(
    () =>
      Boolean(
        form.headers.trim() ||
          form.sender.trim() ||
          form.reply_to.trim() ||
          form.subject.trim() ||
          form.body.trim() ||
          urlText.trim(),
      ),
    [form, urlText],
  );

  function updateField(field: keyof AnalysisRequest, value: string) {
    setForm((current) => ({ ...current, [field]: value }));
  }

  function loadSample(sample: Sample) {
    setForm(sample.request);
    setUrlText(sample.request.urls.join("\n"));
    setResult(null);
    setError("");
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setIsLoading(true);
    setError("");
    setResult(null);
    try {
      const urls = urlText
        .split(/\r?\n/)
        .map((url) => url.trim())
        .filter(Boolean);
      const response = await analyzeMessage({ ...form, urls });
      setResult(response);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to analyze this message.");
    } finally {
      setIsLoading(false);
    }
  }

  return (
    <main className="min-h-screen px-4 py-6 sm:px-6 lg:px-8">
      <div className="mx-auto flex max-w-7xl flex-col gap-5">
        <header className="flex flex-col gap-3 border-b border-line pb-5 md:flex-row md:items-end md:justify-between">
          <div>
            <p className="text-sm font-semibold uppercase tracking-wide text-moss">Offline heuristic triage</p>
            <h1 className="mt-1 text-3xl font-semibold text-ink sm:text-4xl">Phishing Email & URL Triage</h1>
          </div>
          <div className="flex items-center gap-2 rounded border border-line bg-panel px-3 py-2 text-sm text-ink shadow-soft">
            <ShieldAlert className="h-4 w-4 text-moss" aria-hidden="true" />
            <span>Rule-based assessment</span>
          </div>
        </header>

        <div className="grid gap-5 lg:grid-cols-[minmax(0,1.12fr)_minmax(360px,0.88fr)]">
          <section className="rounded border border-line bg-panel p-4 shadow-soft">
            <form className="grid gap-4" onSubmit={submit}>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field
                  label="Sender"
                  value={form.sender}
                  onChange={(value) => updateField("sender", value)}
                  placeholder="Security <security@example.com>"
                />
                <Field
                  label="Reply-To"
                  value={form.reply_to}
                  onChange={(value) => updateField("reply_to", value)}
                  placeholder="support@example.com"
                />
              </div>
              <Field
                label="Subject"
                value={form.subject}
                onChange={(value) => updateField("subject", value)}
                placeholder="Message subject"
              />
              <TextArea
                label="Headers"
                value={form.headers}
                onChange={(value) => updateField("headers", value)}
                rows={6}
                placeholder="Paste raw email headers, including Authentication-Results when available"
              />
              <TextArea
                label="Body"
                value={form.body}
                onChange={(value) => updateField("body", value)}
                rows={9}
                placeholder="Paste suspicious email content"
              />
              <TextArea
                label="URLs"
                value={urlText}
                onChange={setUrlText}
                rows={4}
                placeholder="One URL per line"
              />
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex flex-wrap gap-2">
                  {samples.map((sample) => (
                    <button
                      className="rounded border border-line bg-paper px-3 py-2 text-sm font-medium text-ink transition hover:border-moss hover:text-moss"
                      key={sample.id}
                      onClick={() => loadSample(sample)}
                      type="button"
                    >
                      {sample.label}
                    </button>
                  ))}
                </div>
                <button
                  className="inline-flex min-h-11 items-center justify-center gap-2 rounded bg-ink px-5 py-2.5 font-semibold text-white transition hover:bg-moss disabled:cursor-not-allowed disabled:opacity-50"
                  disabled={isLoading || !hasContent}
                  type="submit"
                >
                  {isLoading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Search className="h-4 w-4" aria-hidden="true" />}
                  Analyze
                </button>
              </div>
            </form>
          </section>

          <section className="rounded border border-line bg-panel p-4 shadow-soft">
            {error ? <ErrorState message={error} /> : null}
            {!error && result ? <ResultPanel result={result} /> : null}
            {!error && !result ? <EmptyState /> : null}
          </section>
        </div>
      </div>
    </main>
  );
}

function Field({
  label,
  value,
  onChange,
  placeholder,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
}) {
  return (
    <label className="grid gap-1.5 text-sm font-semibold text-ink">
      {label}
      <input
        className="min-h-11 rounded border border-line bg-white px-3 py-2 font-normal outline-none transition focus:border-moss focus:ring-2 focus:ring-moss/15"
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        value={value}
      />
    </label>
  );
}

function TextArea({
  label,
  value,
  onChange,
  placeholder,
  rows,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  rows: number;
}) {
  return (
    <label className="grid gap-1.5 text-sm font-semibold text-ink">
      {label}
      <textarea
        className="rounded border border-line bg-white px-3 py-2 font-mono text-sm font-normal leading-6 outline-none transition focus:border-moss focus:ring-2 focus:ring-moss/15"
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        rows={rows}
        value={value}
      />
    </label>
  );
}

function ResultPanel({ result }: { result: AnalysisResponse }) {
  return (
    <div className="grid gap-5">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-sm font-semibold uppercase tracking-wide text-moss">Risk score</p>
          <div className="mt-1 flex items-end gap-2">
            <span className="text-5xl font-semibold text-ink">{result.score}</span>
            <span className="pb-1 text-sm font-medium text-ink/60">/ 100</span>
          </div>
        </div>
        <span className={`rounded border px-3 py-1.5 text-sm font-semibold ${verdictTone[result.verdict]}`}>
          {result.verdict}
        </span>
      </div>

      <div className="h-3 overflow-hidden rounded bg-paper">
        <div
          aria-label={`Risk score ${result.score}`}
          className="h-full rounded bg-rust transition-all"
          style={{ width: `${result.score}%` }}
        />
      </div>

      <Panel title="Findings" empty="No notable findings detected.">
        {result.findings.map((finding) => (
          <article className="rounded border border-line bg-paper p-3" key={`${finding.id}-${finding.evidence}`}>
            <div className="flex items-start justify-between gap-3">
              <h3 className="font-semibold text-ink">{finding.title}</h3>
              <span className="rounded bg-white px-2 py-1 text-xs font-semibold uppercase text-ink/70">
                {finding.severity} +{finding.weight}
              </span>
            </div>
            <p className="mt-2 text-sm text-ink/75">{finding.explanation}</p>
            <p className="mt-2 break-words rounded bg-white px-2 py-1.5 font-mono text-xs text-ink/70">{finding.evidence}</p>
          </article>
        ))}
      </Panel>

      <Panel title="Extracted indicators" empty="No indicators extracted.">
        <IndicatorGroup label="Domains" values={result.indicators.domains} />
        <IndicatorGroup label="URLs" values={result.indicators.urls} />
        <IndicatorGroup label="Auth" values={Object.entries(result.indicators.auth_results).map(([key, value]) => `${key}=${value}`)} />
        <IndicatorGroup label="Keywords" values={result.indicators.keywords} />
      </Panel>

      <Panel title="Recommended next steps" empty="No recommendations available.">
        <ul className="grid gap-2">
          {result.recommended_steps.map((step) => (
            <li className="flex gap-2 text-sm text-ink/80" key={step}>
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-moss" aria-hidden="true" />
              <span>{step}</span>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  );
}

function Panel({ title, empty, children }: { title: string; empty: string; children: React.ReactNode }) {
  const content = Array.isArray(children) ? children.filter(Boolean) : children;
  const isEmpty = Array.isArray(content) ? content.length === 0 : !content;
  return (
    <div className="grid gap-3 border-t border-line pt-4">
      <h2 className="text-lg font-semibold text-ink">{title}</h2>
      {isEmpty ? <p className="text-sm text-ink/60">{empty}</p> : content}
    </div>
  );
}

function IndicatorGroup({ label, values }: { label: string; values: string[] }) {
  if (!values.length) {
    return null;
  }
  return (
    <div>
      <h3 className="mb-2 text-sm font-semibold text-ink/70">{label}</h3>
      <div className="flex flex-wrap gap-2">
        {values.map((value) => (
          <span className="max-w-full break-words rounded border border-line bg-paper px-2 py-1 font-mono text-xs text-ink/75" key={value}>
            {value}
          </span>
        ))}
      </div>
    </div>
  );
}

function EmptyState() {
  return (
    <div className="flex min-h-[520px] flex-col items-center justify-center gap-3 text-center">
      <ClipboardList className="h-10 w-10 text-moss" aria-hidden="true" />
      <h2 className="text-xl font-semibold text-ink">Ready for triage</h2>
      <p className="max-w-sm text-sm leading-6 text-ink/65">
        Paste headers, sender details, message text, or URLs to produce a transparent local heuristic assessment.
      </p>
    </div>
  );
}

function ErrorState({ message }: { message: string }) {
  return (
    <div className="rounded border border-rust/25 bg-rust/10 p-4 text-rust">
      <div className="flex items-center gap-2 font-semibold">
        <AlertTriangle className="h-4 w-4" aria-hidden="true" />
        Analysis failed
      </div>
      <p className="mt-2 text-sm">{message}</p>
    </div>
  );
}
