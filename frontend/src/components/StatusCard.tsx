import type { ReactNode } from "react";

type Tone = "ok" | "warn" | "bad" | "neutral";

const toneClasses: Record<Tone, string> = {
  ok: "border-emerald-500/40 text-emerald-300",
  warn: "border-amber-500/40 text-amber-300",
  bad: "border-red-500/40 text-red-300",
  neutral: "border-slate-700 text-slate-300",
};

interface Props {
  title: string;
  tone: Tone;
  headline: string;
  children?: ReactNode;
}

export function StatusCard({ title, tone, headline, children }: Props) {
  return (
    <section
      className={`rounded-lg border bg-slate-900 p-4 ${toneClasses[tone]}`}
      aria-label={title}
    >
      <h2 className="text-sm font-medium uppercase tracking-wide text-slate-400">{title}</h2>
      <p className="mt-2 text-xl font-semibold">{headline}</p>
      {children ? <div className="mt-2 text-sm text-slate-400">{children}</div> : null}
    </section>
  );
}
